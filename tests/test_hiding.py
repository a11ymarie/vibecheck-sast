#!/usr/bin/env python3
"""Tests that code being scanned can't hide its own findings from Semgrep."""
import json, os, shutil, subprocess, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
VC = os.path.join(ROOT, "vibecheck")
BAD = "app.post('/run', (req, res) => res.json(eval(req.body.code)))"


@unittest.skipUnless(shutil.which("semgrep"), "semgrep not installed")
class Hiding(unittest.TestCase):
    def scan(self, files):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        app, out = os.path.join(tmp, "app"), os.path.join(tmp, "out")
        for rel, text in files.items():
            path = os.path.join(app, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(text)
        r = subprocess.run([VC, "--quick", "--out", out, app], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(out, "findings.json")) as fh:
            doc = json.load(fh)
        return [f["path"] for f in doc["findings"] if f["rule"] == "vc-dynamic-code"], " ".join(doc["notes"])

    def test_nosemgrep_comments(self):
        for text in (f"{BAD} // nosemgrep\n", f"// nosemgrep: vc-dynamic-code\n{BAD}\n", f"{BAD} // nosem\n"):
            with self.subTest(text):
                found, notes = self.scan({"server.js": text})
                self.assertEqual(found, ["server.js"])
                self.assertIn("1 flagged line(s) have a `nosemgrep` comment", notes)

    def test_semgrepignore_files(self):
        found, notes = self.scan({"a.js": BAD, ".semgrepignore": "a.js\n",
                                  "src/b.js": BAD, "src/.semgrepignore": "*\n"})
        self.assertEqual(sorted(found), ["a.js", "src/b.js"])
        self.assertIn("`.semgrepignore`, `src/.semgrepignore`", notes)

    def test_only_top_level_test_folders_are_skipped(self):
        found, notes = self.scan({"app/api/test/route.js": BAD, "src/tests/x.js": BAD, "tests/y.js": BAD,
                                  "test/z.js": BAD, ".venv/lib/v.js": BAD})
        self.assertEqual(sorted(found), ["app/api/test/route.js", "src/tests/x.js"])
        self.assertEqual(notes, "")

    def test_oversized_code_is_called_out(self):
        found, notes = self.scan({"server.js": BAD + "\n" + " " * 2_100_000, "dist/bundle.js": " " * 2_100_000})
        self.assertEqual(found, [])
        self.assertIn("Not scanned, over 2 MB: `server.js`.", notes)


if __name__ == "__main__":
    unittest.main()
