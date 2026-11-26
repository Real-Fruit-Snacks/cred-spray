## Change

Describe the operator-facing behavior and link any related issue.

## Verification

- [ ] `python -m pytest -q -W error`
- [ ] `python -m ruff check .`
- [ ] `python -m ruff format --check .`
- [ ] `python -m build`
- [ ] `python scripts/check_docs.py`
- [ ] Added or updated regression tests and documentation

List actual test evidence and distinguish mocks/local fixtures from authorized live-lab testing:

## Safety and disclosure

- [ ] Dry-run remains network-isolated
- [ ] Passwords and NT hashes remain redacted in diagnostics and masked output
- [ ] Connection errors are not reclassified as rejected credentials
- [ ] No real credentials, sensitive target data, or unauthorized live testing is included
- [ ] Remaining limitations are documented
