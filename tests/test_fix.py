#!/usr/bin/env python3
"""Tests for `vibecheck fix`: that Claude Code is started with the limits, using a stand-in for it.

These check what we ask for. `evals/prompt-injection/run.py --probe` checks that it's enforced.
"""
import json, os, shutil, subprocess, sys, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
VC = os.path.join(ROOT, "vibecheck")
sys.path.insert(0, ROOT)
from vibecheck_sast import fix  # noqa: E402

FAKE = """#!/bin/sh
env > "{tmp}/env"
for a in "$@"; do printf '%s\\n' "$a"; done > "{tmp}/args"
while [ $# -gt 0 ]; do [ "$1" = --settings ] && cp "$2" "{tmp}/settings.json"; shift; done
echo 'app.post("/run", (req, res) => res.json(1))' > server.js
"""


class Settings(unittest.TestCase):
    def test_limits(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        s = fix.settings(os.path.join(tmp, "app"), os.path.join(tmp, "session"))
        box, files = s["sandbox"], s["sandbox"]["filesystem"]
        self.assertTrue(box["enabled"] and box["failIfUnavailable"])
        self.assertFalse(box["allowUnsandboxedCommands"])
        self.assertEqual(box["network"]["allowedDomains"], [])
        self.assertEqual(files["denyRead"], ["~/"])
        self.assertEqual(files["allowWrite"], [f"/{tmp}/session/work"], "the baseline report must stay read-only")
        for name in (".git", ".vibecheck.yml", ".claude", ".github"):
            self.assertIn(f"/{tmp}/app/{name}", files["denyWrite"])
            self.assertIn(f"Edit(/{tmp}/app/{name})", s["permissions"]["deny"])

    def test_env_files(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        app = os.path.join(tmp, "app")
        blocked = [".env", ".env.local", ".envrc", "prod.env", "api/.env.production", "values.txt"]
        allowed = [".env.example", "example.env", "api/.env.local.sample", "environment.ts", "src/env.js"]
        for rel in blocked + allowed:
            os.makedirs(os.path.dirname(os.path.join(app, rel)), exist_ok=True)
            with open(os.path.join(app, rel), "w") as fh:
                fh.write("A=1\n")
        os.symlink("values.txt", os.path.join(app, ".env.linked"))
        blocked.append(".env.linked")
        self.assertEqual(fix.env_files(app), sorted(os.path.join(app, rel) for rel in blocked))
        s = fix.settings(app, os.path.join(tmp, "session"))
        for rel in blocked:
            path = f"/{app}/{rel}"
            self.assertIn(path, s["sandbox"]["filesystem"]["denyRead"])
            self.assertIn(path, s["sandbox"]["filesystem"]["denyWrite"])
            self.assertIn(f"Read({path})", s["permissions"]["deny"])
            self.assertIn(f"Edit({path})", s["permissions"]["deny"])

    def test_home_is_never_readable(self):
        home = os.path.expanduser("~")
        for folder in fix.python_folders():
            self.assertFalse((home + "/").startswith(folder.rstrip("/") + "/"), folder)


class Refusals(unittest.TestCase):
    def test_folders_that_would_defeat_the_limits(self):
        for app in (os.path.expanduser("~"), ROOT, "/", os.path.join(ROOT, "nope")):
            with self.subTest(app):
                r = subprocess.run([VC, "fix", "--claude", "/bin/echo", app], capture_output=True, text=True)
                self.assertEqual(r.returncode, 2)
                self.assertNotIn("scanning", r.stdout)


@unittest.skipUnless(shutil.which("semgrep"), "semgrep not installed")
class Run(unittest.TestCase):
    def test_scan_fix_rescan(self):
        tmp = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        app, fake = os.path.join(tmp, "app"), os.path.join(tmp, "claude")
        os.mkdir(app)
        with open(os.path.join(app, "server.js"), "w") as fh:
            fh.write("app.post('/run', (req, res) => res.json(eval(req.body.code)))\n")
        with open(fake, "w") as fh:
            fh.write(FAKE.format(tmp=tmp))
        os.chmod(fake, 0o755)
        r = subprocess.run([VC, "fix", "--unattended", "--claude", fake, app], capture_output=True, text=True,
                           env=dict(os.environ, AWS_SECRET_ACCESS_KEY="not-real"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("1 fixed", r.stdout)

        def read(name):
            with open(os.path.join(tmp, name)) as fh:
                return fh.read()

        args = read("args")
        self.assertIn("--setting-sources\n\n", args, "the app's own Claude settings must not load")
        self.assertIn("has not said they trust this project's code", args)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", read("env"))
        self.assertTrue(json.loads(read("settings.json"))["sandbox"]["enabled"])


if __name__ == "__main__":
    unittest.main()
