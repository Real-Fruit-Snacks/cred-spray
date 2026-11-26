# AGENTS.md — Repository Guardrails (Real-Fruit-Snacks)

This repository follows `Real-Fruit-Snacks/rfs-brand` Cyclorama Dawn v2.1.0.

1. Keep the tool local-first with zero telemetry, accounts, and third-party CDN calls.
2. Use plain, specific, honest language. Never claim dry-run, timeouts, or lockout controls do more than the implementation and tests prove.
3. CLIs respect non-empty `NO_COLOR`, `TERM=dumb`, and non-TTY stdout. Keep `[i]`, `[ok]`, `[x]`, and `[!]` meaningful without color. Exit `0` after a completed run, `1` on runtime failure, and `2` on invalid usage.
4. Never print credentials, hashes, or unredacted command lines in diagnostics. Valid-credential output is intentional; `--mask-creds` must redact both passwords and NT hashes everywhere.
5. Dry-run must not scan, discover domains, authenticate, or open network connections.
6. Preserve distinct host/service/port endpoints. Sequence credentials per endpoint and never represent connection errors as rejected credentials.
7. Before publishing, run `python -m pytest -q -W error`, `python -m ruff check .`, `python -m build`, and the documentation/artwork checks.
8. Web assets use self-hosted Big Shoulders Stencil, Albert Sans, and Azeret Mono; load `rfs.css` followed by `rfs-components.css`. Dark `#050507` is the default, light `#F5F7F9` is opt-in.
