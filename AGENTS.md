# AGENTS.md — Repository Guardrails (Real-Fruit-Snacks)

This repository is part of **Real-Fruit-Snacks** (**RFS**) and follows the **Cyclorama Dawn — Steel & Beacon Orange** brand system (`Real-Fruit-Snacks/rfs-brand`, v2.1.0).

## Core Commitments
1. **Local-first by default:** Operate directly on the user's machine with zero accounts, zero telemetry, and zero third-party CDN calls.
2. **Plain, specific, honest voice:** No emoji, no hype copy, no exclamation marks in headings or descriptions. Never claim dry-run, timeouts, or lockout controls do more than the implementation and tests prove.
3. **Verifiable outputs:** Every command and UI state displays plain inputs, outputs, and explicit status words (`[ok]`, `[!]`, `[x]`, `[i]`).

## Brand & UI Rules (Summary of `rfs-brand/brand/BRAND-RULES.md`)
- **Theme & Motion:** Dark mode (`#050507`, `LX 263`) is the explicit default on every page (`<meta name="color-scheme" content="dark">`); Light (`#F5F7F9`, `LX 512`) is an opt-in toggle. Keep browser animations and transitions enabled by default (do not turn them off by default).
- **Palette:** Glacial Steel `#1F547A` + Maritime Beacon Orange `#F06E2B`. Always interpolate gradients in Cartesian `in oklab` (never polar `in oklch`).
- **Typography:** Self-hosted `Big Shoulders Stencil` (display), `Albert Sans` (UI/prose), `Azeret Mono` (code/CLI).
- **Web UIs & Icons:** Load `rfs.css` then `rfs-components.css`; use the 60-icon Precision Silkscreen sprite `rfs-icons.svg` (`24×24`, `1.75px` `square`/`miter`, recolorable via `.rfs-icon-{steel,beacon,ok,warn,fail,horizon}`).
- **Code Blocks:** Always display a language header + syntax coloring (`.rfs-code-card` + `.rfs-tok-*`) and wrap by default (`pre-wrap`, `overflow-wrap: anywhere`; `.rfs-code-scroll` opt-in).
- **Badges & Chips:** `D · Terminal Token` (`4px` recessed `code-bg`, `1px` border, bracketed `.k` prefix) — zero `99px` capsule pills or status dots.
- **Scrollbars:** Never extend a vertical scrollbar to the top edge alongside a top header — use `.rfs-shell` + `.rfs-shell-header` + `.rfs-scroll-region`.
- **Modals & Toasts:** Strictly forbid `window.alert()`, `window.confirm()`, and `window.prompt()`. Use branded native `<dialog class="rfs-dialog">` modals, and always prompt destructive actions (delete/clear/reset/overwrite) with `<dialog class="rfs-dialog is-destructive">`, `autofocus` on **Cancel**, and `.rfs-btn-fault` confirm. Tint toasts by semantic status (`.rfs-toast.is-{ok,warn,fail,info}`).
- **CLIs:** Respect non-empty `NO_COLOR`, `TERM=dumb`, and non-TTY stdout, keep bracketed ASCII prefixes (`[ok]`, `[!]`, `[x]`, `[i]`) meaningful without color, and exit `0` (completed run), `1` (runtime failure or `--fail-on-error`), `2` (invalid usage).
- **README & Docs (`BRAND.md §14`):** Keep `README.md` ultra-minimal (40–60 lines: title, `≤ 60`-char one-liner, cover, quick install/run, 3–5 bullets, `docs/` links, license). Move full usage, configuration, architecture, troubleshooting, and dev/build docs into versioned `docs/*.md` files (never GitHub Wiki).

## Repository Guardrails (`cred-spray`)
1. Never print credentials, hashes, or unredacted command lines in diagnostics. Valid-credential output is intentional; `--mask-creds` must redact both passwords and NT hashes everywhere and suppress connect commands.
2. Dry-run must not scan, discover domains, authenticate, or open network connections.
3. Preserve distinct host/service/port endpoints. Sequence credentials per endpoint and never represent connection errors as rejected credentials.
4. Before publishing, run `python -m pytest -q -W error`, `python -m ruff check .`, `python -m ruff format --check .`, `python -m build`, `python scripts/check_dist.py`, and `python scripts/check_docs.py`.
