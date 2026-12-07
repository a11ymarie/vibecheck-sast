#!/usr/bin/env python3
"""Tests that secrets never reach a report, whichever check copied the line.

Run: python3 -m unittest discover tests   (the end-to-end test needs semgrep installed)
"""
import os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)
from vibecheck_sast import configcheck, secrets  # noqa: E402
from vibecheck_sast.model import Finding, assign_ids  # noqa: E402
from vibecheck_sast.redact import MAX_SNIPPET, redact  # noqa: E402

# Made up, and assembled at run time so secret scanners don't flag this file.
OPENAI = "sk-" + "proj-" + "q7Lm2Vx9Rt4Kp8Wz3Bn6Yc1Hd5Gs0Fa"
GROQ = "gsk" + "_" + "Rq7Lm2Vx9Rt4Kp8Wz3Bn6Yc1Hd5Gs0FaQ7Lm2Vx9R"
PEM = "-----BEGIN " + "PRIVATE KEY-----"
PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQ"
FALLBACK = "blue-" + "harbor-lantern"
SHORT = "hunt" + "er22"


def F(code, rule="r", cwe="", source="custom", path="a.ts", **kw):
    return Finding(source=source, rule=rule, severity="high", title=rule, path=path, line=1,
                   snippet=code.splitlines()[0], match_text=code, cwe=cwe, **kw)


class Redact(unittest.TestCase):
    def shown(self, code, **kw):
        f = F(code, **kw)
        redact([f])
        return f.snippet

    def test_hard_coded_secret_rule(self):
        s = self.shown(f"const S = process.env.JWT_SECRET || '{FALLBACK}'", cwe="CWE-798: x")
        self.assertNotIn(FALLBACK, s)
        self.assertIn("process.env.JWT_SECRET", s, "the line should still be recognizable")

    def test_secret_on_a_line_another_rule_flagged(self):
        self.assertNotIn(SHORT, self.shown(f"connect({{ password: '{SHORT}', tls: false }})"))
        self.assertNotIn(OPENAI, self.shown(f"eval(run('{OPENAI}'))"))

    def test_secret_named_by_another_finding_in_the_file(self):
        a = F(f"jwt.sign(user, '{FALLBACK}')", cwe="CWE-798: x")
        b = F(f"log('{FALLBACK}')", rule="other")
        redact([a, b])
        self.assertNotIn(FALLBACK, a.snippet + b.snippet)

    def test_secret_cut_off_by_the_length_limit(self):
        s = self.shown("x" * (MAX_SNIPPET - 20) + f" '{OPENAI}'")
        self.assertNotIn(OPENAI[:12], s)
        self.assertLessEqual(len(s), MAX_SNIPPET)

    def test_project_rule_message_that_quotes_code(self):
        f = F("x", message=f"Found {OPENAI}", extra={"project_rule": True})
        redact([f])
        self.assertNotIn(OPENAI, f.message)

    def test_custom_secret_format(self):
        import re
        f = F("send('myapp_svc_12345')")
        redact([f], [secrets.Detector("mine", "Mine", "high", re.compile(r"myapp_svc_\d+"))])
        self.assertNotIn("myapp_svc_12345", f.snippet)

    def test_ordinary_code_is_left_alone(self):
        for code in ("db.query(`select * from users where id = ${req.query.id}`)",
                     "db.query(`select 1 from u where password = '${pw}'`)",
                     """db.query("select 1 from u where password = '" + pw + "'")""",
                     "res.redirect(req.query.next)",
                     "localStorage.setItem('token', session.token)"):
            self.assertEqual(self.shown(code), code)

    def test_crafted_line_cannot_hang_the_scan(self):
        # Run separately, so a slow pattern fails the test instead of hanging it.
        code = ("from vibecheck_sast.redact import STRING, NAMED\n"
                "bad = \"password = '\" + chr(92) * 2 * 1500 + 'a'\n"
                "bad2 = \"password = '\" + (chr(92) + 'a') * 1500\n"
                "[p.sub('', s) for p in (STRING, NAMED) for s in (bad, bad2)]\n")
        subprocess.run([sys.executable, "-c", code], cwd=ROOT, check=True, timeout=10)

    def test_ids_do_not_change(self):
        a, b = (F(f"jwt.sign(u, '{FALLBACK}')", cwe="CWE-798: x") for _ in range(2))
        redact([a])
        assign_ids([a])
        assign_ids([b])
        self.assertEqual(a.id, b.id)


class RedactScans(unittest.TestCase):
    def scan(self, name, line):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        with open(os.path.join(root, name), "w") as fh:
            fh.write(line + "\n")
        found = secrets.scan(root) + configcheck.scan(root)
        self.assertTrue(found)
        redact(found)
        return " ".join(f.snippet for f in found)

    def test_two_secrets_on_one_line(self):
        s = self.scan("a.ts", f"const keys = ['{OPENAI}', '{GROQ}']")
        self.assertNotIn(OPENAI, s)
        self.assertNotIn(GROQ, s)

    def test_private_key_on_one_line(self):
        self.assertNotIn(PEM_BODY, self.scan("a.ts", f'const k = "{PEM}\\n{PEM_BODY}"'))

    def test_public_variable_with_a_literal_value(self):
        self.assertNotIn(SHORT, self.scan("next.config.js", f"env: {{ NEXT_PUBLIC_DB_PASSWORD: '{SHORT}' }}"))


@unittest.skipUnless(shutil.which("semgrep"), "semgrep not installed")
class EndToEnd(unittest.TestCase):
    def test_no_output_contains_the_secret(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        app, out = os.path.join(tmp, "app"), os.path.join(tmp, "out")
        os.makedirs(app)
        with open(os.path.join(app, "auth.js"), "w") as fh:
            fh.write(f"const S = process.env.JWT_SECRET || '{FALLBACK}'\n"
                     f"const t = jwt.sign({{id: 1}}, '{SHORT}')\n")
        r = subprocess.run([os.path.join(ROOT, "vibecheck"), "--quick", "--out", out, app],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        texts = {"terminal": r.stdout + r.stderr}
        for here, _dirs, files in os.walk(out):      # includes raw/
            for name in files:
                with open(os.path.join(here, name)) as fh:
                    texts[name] = fh.read()
        self.assertIn("Hard-coded secret or secret fallback", texts["report.md"])
        for name, text in texts.items():
            for secret in (FALLBACK, SHORT):
                self.assertNotIn(secret, text, f"unmasked secret in {name}")


if __name__ == "__main__":
    unittest.main()
