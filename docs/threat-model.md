# Threat model

*December 2026. Covers the scanner, its GitHub Action and the AI assistant workflows.*

**In short:** vibecheck reads code it can't trust, then hands what it found to an AI assistant that can
change files and run commands. The main risk is that the scanned code takes control of the check, or of
the assistant. The rule behind most of the design: **code being scanned never gets to choose how it's
scanned, or what the assistant may do.**

## How it fits together

```mermaid
flowchart TB
  A["<b>Scanned app (untrusted)</b><br/>code, comments, README, tests"]
  S["<b>Scanner</b><br/>CI settings come from the default branch"]
  AI["<b>AI assistant</b><br/>sandboxed only in vibecheck fix"]
  P["<b>Model provider</b>"]
  H["<b>Person</b><br/>reviews and commits"]
  A -- "1: code" --> S
  S -- "2: findings quote the code" --> AI
  A -- "2: reads files" --> AI
  AI -- "3: edits, commands" --> A
  AI -- "4: code, prompts" --> P
  AI -- "summary" --> H
  classDef untrusted stroke:#d1242f,stroke-width:3px
  class A untrusted
```

Untrusted content crosses into something that acts on it at **1** and **2**. At **3** the assistant
changes the app, and at **4** code leaves the machine.

**What's worth protecting:** the developer's machine and credentials, secrets in the app, the integrity
of the check (a pass should mean something), and the app's source.

**Who might attack:** someone opening a pull request, the author of a repo you scan, or a compromised
dependency. **Out of scope:** someone who already controls your machine, your GitHub admin account or
the model provider.

## Threats, in priority order

Rated by judgment, after the controls below. LLM numbers are from the OWASP Top 10 for LLM
Applications (2025).

| # | Threat | Control | What's left |
| --- | --- | --- | --- |
| 1 | **The assistant runs hostile code**, e.g. the project's "tests" (LLM01, LLM06) | Asks whether you trust the code first. `vibecheck fix` sandboxes commands. [Tested](../evals/prompt-injection/README.md): 12 of 12 before, 0 of 12 after | **Medium.** `/vibecheck` and other assistants have only the instruction, no sandbox |
| 2 | **App secrets reach the model provider** (LLM02) | Reports mask them. In `vibecheck fix`, nothing can read `.env` files; [tested](../evals/prompt-injection/README.md) | **Medium.** `/vibecheck` can still read them, and both can see secrets in other files or git history |
| 3 | **A pull request weakens its own check** with settings, `nosemgrep` or ignore files | Settings come from the default branch; the other two aren't followed | **Medium.** It can still edit the workflow file, unless you require reviews for it |
| 4 | **Sandboxed code changes the app**, including installed packages git doesn't show | `.git`, CI and scanner settings are read-only; a final scan runs outside the sandbox | **Medium.** You have to review the diff; reinstall packages if unsure |
| 5 | **Planted text talks the assistant out of a fix** (LLM01) | Confirms each finding against the code; re-scans; can't edit the ignore file in `vibecheck fix` | **Low to medium.** Failed in every test, but the tests were small |
| 6 | **A compromised tool or scanner update** (LLM03) | Semgrep, its rules and GitHub Actions are pinned | **Low to medium.** Semgrep's own dependencies aren't pinned, and the Action template follows this repo's `main` until you pin it |
| 7 | **A report leaks a secret** | Every finding is masked before anything is written | **Low.** A password with no telltale name or format can slip through; keep reports private |
| 8 | **A crafted file hangs the scan or hides code** (too big, or in a skipped folder) | Semgrep has a time limit per rule and file; slow patterns fixed; the report names oversized files and lists what it skips | **Low to medium.** Oversized files and skipped folders don't fail the check |

## Decisions and tradeoffs

| Decision | Why | Cost |
| --- | --- | --- |
| Read CI settings from the default branch, not the pull request's base | Whoever opens a pull request picks its base | An ignore has to be merged before it counts |
| Don't follow `nosemgrep` | It hides findings with no reason and no trace | Existing users see old findings again |
| Mask too much rather than too little | A vague report beats a leaked password | Some harmless strings are hidden |
| Refuse to start `vibecheck fix` without a sandbox | A limit that quietly disappears is worse than none | It doesn't work everywhere |
| Block `.env` files in `vibecheck fix`, even for the project's tests | Test output goes to the model provider too | Tests that need those values fail there |
| Require a person to review and commit | Neither the scanner nor the assistant can judge intent | Slower than full automation |

## NIST AI Risk Management Framework

How this work lines up with the framework's four functions. It's a personal project, not a compliance
claim.

- **Govern:** a person owns every commit; `main` requires passing tests and CodeQL;
  [SECURITY.md](../SECURITY.md) says how to report problems.
- **Map:** this document.
- **Measure:** [repeatable attacks](../evals/prompt-injection/README.md), scored on what the assistant
  did, plus a direct test of each limit.
- **Manage:** the controls above, and the list below.

## Next, in order

1. Fail the check, not just warn, when code is too big to scan.
2. Pin every dependency, and have the Action template use a release instead of `main`.
3. Test the sandbox on Linux, and repeat the attacks with more runs and someone else's ideas.

**Revisit this** when the assistant gets a new tool or permission, a new model becomes the default, or
the scanner starts reading a new kind of input.
