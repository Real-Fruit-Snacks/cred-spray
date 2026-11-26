# Contributing

Contributions should preserve explicit scope, honest result classification, credential redaction, and dry-run network isolation. Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Set up

```bash
git clone https://github.com/Real-Fruit-Snacks/cred-spray.git
cd cred-spray
python -m venv .venv
# Activate .venv for your platform, then:
python -m pip install -e ".[dev]"
```

## Required checks

Run all checks before submitting a pull request:

```bash
python -m ruff format .
python -m pytest -q -W error
python -m ruff check .
python -m ruff format --check .
python -m build
python scripts/check_docs.py
```

Do not weaken warning handling or delete a failing test to obtain a green run. Update documentation when behavior, protocol support, prerequisites, or limitations change.

## Tests and fixtures

- Add regression coverage for every bug fix and behavior change.
- Use mocked backends or local fixtures by default. Never run tests against third-party or production systems.
- Keep credentials and hashes synthetic. Test both raw and URL-encoded secret redaction where relevant.
- Test target host, service, and port preservation, especially for non-default ports and IPv6.
- Distinguish rejected authentication from timeouts, connection errors, lockouts, skipped attempts, and unauthenticated access.
- Prove that dry-run cannot reach network discovery or authentication paths.

Live integration tests require an isolated lab, explicit authorization, and separate documentation of the exact backend versions and results. A unit test is not a live compatibility claim.

## Documentation and artwork

The project page uses self-hosted RFS fonts and local assets with no third-party CDN. Keep dark `#050507` as the default and light `#F5F7F9` as opt-in. After editing the page, verify desktop and mobile layouts, dark and light themes, navigation, copy controls, console errors, and failed requests in a real browser.

Cover sources live in `docs/assets/cover.toml`. Generated SVG and PNG variants must be inspected before release; do not assume valid SVG syntax means the composition is correct.

## Pull requests

Use a concise imperative title. Describe the behavior change, test evidence, documentation updates, and any remaining integration gaps. Never attach unredacted credential files, live reports, or sensitive target data.
