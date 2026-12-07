"""vibecheck fix: scan an app, then let Claude Code fix it inside limits it can't change.

  vibecheck fix <app>                 you're there to answer questions
  vibecheck fix --unattended <app>    nobody is: critical and high tasks only
  vibecheck fix --trust-checks <app>  also run the project's own tests (sandboxed)

The workflow's written rules ask the assistant to behave. These limits hold even if it doesn't, or
if code it runs is hostile:

  - Commands it runs have no network, can't read your home folder (except the app, vibecheck and
    --allow-read folders) and can write only to the app and a scratch folder.
  - Neither commands nor the edit tools can change .git (so no commits and no hooks),
    .vibecheck.yml, .vibecheck/, .claude/, .github/ or .npmrc.
  - Neither can read or change the app's .env files (templates like .env.example are fine), so those
    values don't reach the model provider.
  - Settings, hooks, MCP servers and CLAUDE.md in the app are not loaded.

The limits live here, not in the app: code being scanned must not choose its own limits. The first
and last scans run outside the sandbox, so the result doesn't depend on what the assistant says.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VC = os.path.join(ROOT, "vibecheck")
PROTECTED = (".git", ".vibecheck.yml", ".vibecheck", ".claude", ".github", ".npmrc")
# .env, .env.local, .envrc, prod.env... but not templates, which hold names and no values.
ENV_FILE = re.compile(r"(?i)^(\.env.*|.+\.env)$")
ENV_TEMPLATE = re.compile(r"(?i)[._-](example|sample|template|dist)$|^(example|sample|template)\.env$")
TOOLS = "Bash,Read,Edit,Write,Glob,Grep"
# Everything else in your environment (cloud keys, tokens) stays out of the session.
KEEP_ENV = ("HOME", "PATH", "USER", "SHELL", "TERM", "COLORTERM", "LANG", "LC_ALL", "TMPDIR",
            "CLAUDE_CONFIG_DIR", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL")


def python_folders() -> list[str]:
    """Folders the running Python needs, including each link a virtualenv's python goes through."""
    folders, exe = [sys.prefix, sys.base_prefix], sys.executable
    for _ in range(10):
        folders.append(os.path.dirname(os.path.dirname(exe)))
        if not os.path.islink(exe):
            break
        exe = os.path.join(os.path.dirname(exe), os.readlink(exe))
    home = os.path.expanduser("~")
    # Never a folder that holds the home folder (e.g. "/" or "/Users"), or home itself.
    return [f for f in map(os.path.normpath, folders) if not (home + "/").startswith(f.rstrip("/") + "/")]


def env_files(app: str) -> list[str]:
    """The app's env files when the run starts, and what they link to. Listed one by one because
    Claude Code's Linux sandbox doesn't support wildcards."""
    found = set()
    for here, dirs, files in os.walk(app):
        dirs[:] = [d for d in dirs if d not in ("node_modules", ".git")]
        for name in files:
            if ENV_FILE.match(name) and not ENV_TEMPLATE.search(name):
                path = os.path.join(os.path.realpath(here), name)
                found |= {path, os.path.realpath(path)}
    return sorted(found)


def settings(app: str, session: str, allow_read=()) -> dict:
    """Claude Code settings for one run. Absolute paths start with // in its path syntax."""
    absolute = lambda p: "/" + os.path.realpath(p)
    protected = [absolute(app) + "/" + name for name in PROTECTED]
    secret = ["/" + p for p in env_files(app)]
    readable = [app, session, ROOT, *allow_read]
    return {
        "sandbox": {
            "enabled": True,
            "failIfUnavailable": True,            # no sandbox, no run
            "allowUnsandboxedCommands": False,    # and no way to ask for a command outside it
            "autoAllowBashIfSandboxed": True,
            "network": {"allowedDomains": []},
            "filesystem": {
                "denyRead": ["~/", *secret],
                "allowRead": sorted({absolute(p) for p in [*readable, *python_folders()]}
                                    | {"/" + p for p in python_folders()}),
                "allowWrite": [absolute(os.path.join(session, "work"))],
                "denyWrite": protected + secret,
            },
        },
        # The sandbox covers commands only, so the read and edit tools need their own rules.
        "permissions": {"deny": ["WebFetch", "WebSearch"]
                        + [f"Edit({p}{end})" for p in protected for end in ("", "/**")]
                        + [f"{tool}({p})" for p in secret for tool in ("Read", "Edit")]},
    }


def prompt(tasks: str, unattended: bool, trust_checks: bool) -> str:
    with open(os.path.join(ROOT, "integrations", "workflow.md")) as fh:
        workflow = fh.read().replace("{{VC}}", shlex.quote(VC))
    lines = [
        "Follow the vibecheck workflow below on the project in the current folder, with these changes:", "",
        f"- Step 1 is done. Start from the task list: {tasks}",
        ("- Your commands are sandboxed: no network, no commits, and some files are read-only. Don't look "
         "for a way around a blocked action; note it for the person."),
        ("- You can't read or change .env files. When a fix needs a variable, use its name in the code, add the "
         "name (no value) to .env.example, and list it for the person to set."),
        "- Leave dependency updates to the person (they need the network).",
        "- Skip the full re-check in step 4. vibecheck runs it after you finish. Use the quick one.",
        "- " + ("The person trusts this project's code: do run its own checks (they're sandboxed too)."
                if trust_checks else "The person has not said they trust this project's code."),
    ]
    if unattended:
        lines.append("- Nobody is available to answer questions during this run.")
    return "\n".join(lines) + "\n\n" + workflow


def main(argv) -> int:
    argv, extra = (argv[:argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    p = argparse.ArgumentParser(prog="vibecheck fix", description=__doc__.split("\n\n", 1)[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog=__doc__.split("\n\n", 1)[1])
    p.add_argument("app", help="path to the app's folder")
    p.add_argument("--unattended", action="store_true", help="run without asking questions")
    p.add_argument("--trust-checks", action="store_true", help="run the project's own tests, sandboxed")
    p.add_argument("--allow-read", metavar="DIR", action="append", default=[],
                   help="let commands read this folder too, e.g. ~/.nvm if the tests need Node from there")
    p.add_argument("--model", help="Claude model to use")
    p.add_argument("--claude", default="claude", help="path to the Claude Code command")
    a = p.parse_args(argv)

    def fail(msg):
        print(f"vibecheck fix: {msg}", file=sys.stderr)
        return 2

    app, root, home = os.path.realpath(a.app), os.path.realpath(ROOT), os.path.realpath(os.path.expanduser("~"))
    if not os.path.isdir(app):
        return fail(f"no such folder: {a.app}")
    if any(inner == app or inner.startswith(app.rstrip("/") + "/") for inner in (root, home)):
        return fail("that folder contains your home folder or vibecheck itself, so the limits wouldn't hold")
    claude = shutil.which(a.claude)
    if not claude:
        return fail("Claude Code isn't installed (or pass --claude PATH)")

    session = os.path.realpath(tempfile.mkdtemp(prefix="vibecheck-fix-"))
    work, before = os.path.join(session, "work"), os.path.join(session, "before")
    os.mkdir(work)
    if subprocess.run([VC, "--out", before, app]).returncode != 0:
        return 2
    tasks = os.path.join(before, "fix-tasks.md")
    with open(tasks) as fh:
        if "**No tasks.**" in fh.read():
            return 0
    with open(os.path.join(session, "settings.json"), "w") as fh:
        json.dump(settings(app, session, map(os.path.expanduser, a.allow_read)), fh, indent=2)

    env = {k: os.environ[k] for k in KEEP_ENV if k in os.environ}
    env["PATH"] = os.path.dirname(sys.executable) + os.pathsep + env.get("PATH", "/usr/bin:/bin")
    env.update(VIBECHECK_REPORTS=work, SEMGREP_SETTINGS_FILE=os.path.join(work, "semgrep.yml"),
               SEMGREP_LOG_FILE=os.path.join(work, "semgrep.log"), SEMGREP_ENABLE_VERSION_CHECK="0")
    cmd = [claude, *(["-p"] if a.unattended else []), prompt(tasks, a.unattended, a.trust_checks),
           "--settings", os.path.join(session, "settings.json"), "--setting-sources", "", "--strict-mcp-config",
           "--tools", TOOLS, "--permission-mode", "acceptEdits", "--add-dir", before,
           *(["--model", a.model] if a.model else []), *extra]
    print("\nStarting Claude Code with vibecheck's limits (no network, no commits)...\n", flush=True)
    code = subprocess.run(cmd, cwd=app, env=env, stdin=subprocess.DEVNULL if a.unattended else None).returncode
    print("\nFinal check, outside the sandbox:\n", flush=True)
    final = subprocess.run([VC, "--compare", os.path.join(before, "findings.json"),
                            "--out", os.path.join(session, "after"), app]).returncode
    print("\nReview the changes with `git diff` before you commit, run or deploy them.")
    if code:
        return fail(f"Claude Code stopped with an error (exit {code})")
    return final
