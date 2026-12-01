# Contributing to Memento Vivere

Start with [README.md](README.md), [SECURITY.md](SECURITY.md) and
[PRIVACY.md](PRIVACY.md). Source contributions and binary releases are separate review scopes.
The [release notes](https://github.com/pdxvoiceteacher/memento-vivere-community/releases/tag/v0.8.0a1)
describe the current limited alpha and its qualification boundaries.

## Make a reviewable change

1. Record the base commit and inspect current branches and pull requests. Use a
   separate branch or worktree. Coordinate ownership before changing shared files.
2. Reproduce the problem on disposable local state. Preserve original records,
   installed applications, approvals, settings and spent attempts. Never use an
   owner's live database as a fixture or rewrite already-applied migrations.
3. Follow the actual producer, saved state and consumer. Reuse the maintained
   approval, cadence, LocalPull and model transport instead of creating a parallel
   workflow to make a demonstration pass.
4. Run focused checks for the changed behavior, then applicable regressions.
   Record exact commands, revision, failures, results and unrun boundaries.
5. Request independent review of the final candidate. A passing fake callback,
   HTTP response or copied prompt is not evidence of real assistant receipt.

## Preserve the product contract

- Saving a draft does not approve content, activate delivery or grant access.
  New reminders default to off. Existing unchanged approvals must survive an update.
- Bind delivery to the exact approved record, timing and destination. Recheck
  current authority at the maintained admission and body-write boundaries.
- Preserve cancellation, revocation and UNKNOWN outcomes. Do not overwrite,
  automatically retry or replay an uncertain attempted occurrence after restart.
  Cancellation v2 is a retained proposal, not an adopted guarantee.
- Keep source references inert without the applicable approval. Do not borrow
  browser sessions, another application's grants, or a broad Site bearer to add
  a private source reader. Do not silently substitute extracted text for an
  original-file attachment or partial snippets for a complete supported source.
- Separate source bytes supplied, model response, checked quotations, receiver
  self-report and independently observed behavior. None proves future adherence.

## Local checks

Use Python 3.12 and a fresh virtual environment. These commands download test
dependencies; they do not authorize paid services, models, credentials or live
delivery. Preserve an existing environment instead of replacing it.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-test.txt
.\.venv\Scripts\python.exe -I -B tests/run_journey_checks.py
```

On a qualified POSIX system, use `python3.12 -m venv .venv` and the corresponding
`.venv/bin/python` paths. The smaller listener-free source lane is
`python -I -B tests/run_checks.py` on POSIX. Windows uses the journey runner's
explicit allowance for standard-library event-loop wakeup sockets. For a
focused local-model change, `python -I -B tests/run_ollama_checks.py` selects the
fake-model consumer cases instead of repeating the full journey suite.
These commands do not qualify native Windows security, a real provider grant,
logout, reboot, a cloud destination or a model's reasoning. Do not dispatch
hosted CI, download a model or run an external integration merely because a PR
exists.

## Imports, licenses and reports

Preserve [LICENSE](LICENSE), [LICENSE_SCOPE.md](LICENSE_SCOPE.md),
[NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
For copied code, data, schemas, assets or documentation, identify the upstream
repository, exact revision, selected paths, changes and applicable notices. Do
not assume the root software license covers papers or third-party components.
Disclose AI assistance and verify generated code and citations; an AI system is
not the rightsholder or an independent source of clearance.

Use fake examples and sanitized diagnostics in issues and PRs. Include only the
minimum evidence needed for review; omit user stores, private operational logs,
provider identifiers, account details, credentials and unrelated documents.
Report vulnerabilities through [SECURITY.md](SECURITY.md). Deployment,
subscription, credential custody, installation and paid execution require their
own applicable authority; a source contribution does not grant it.
