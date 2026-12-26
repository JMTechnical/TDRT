# Contributing

Thank you for helping. This is forensic software: a wrong answer can mislead an investigation, so
the bar for changes is "demonstrably correct and honest about its limits".

## Never commit

- Genuine dashcam or Sentry footage, in whole or in part, encrypted or not.
- VINs, GPS positions or routes, licence plates, event locations.
- Tesla tokens, passwords, decryption keys, key stores.
- Disk images of real media, or case folders.
- Paths, user names or machine names from your own computer.

The same applies to issues, pull requests and screenshots. `.gitignore` blocks the usual file
types, and `python scripts/check_repo.py` looks for these accidents by name and by content; it
runs in CI and as part of the test suite. Neither replaces reading your diff. If something does
get committed, deleting it in a later commit is not enough: it stays in the history, so tell the
maintainers (see SECURITY.md) and treat any token or key as exposed.

If you need to describe real media, describe its *structure* ("firmware 2026.26, HW4: `ftyp` is
32 bytes, `free` 8 bytes ...") and redact identifiers. Test data must be generated; see
`tests/forensic_fixtures/`.

## Rules the code must keep

1. **Read-only sources.** Nothing may add a write path to `acquisition/source.py`.
2. **No fabrication.** Missing data is zero-filled and listed. Unknown values are reported as
   unresolved. Anything reconstructed goes to a separate file with the operation recorded.
3. **Assumptions are labelled.** If a result depends on an assumption (contiguity, a borrowed
   parameter set, a nominal duration), the method or notes say so and confidence is reduced.
4. **Unknown formats are refused, not guessed.**
5. **Secrets stay out of logs, the database and reports.** Register new secrets with `SecretFilter`.
6. **CLI and GUI share the engine.** New behaviour goes in the engine or `workflow.py`, then both
   front ends call it.

## Development

```bash
git clone https://github.com/JMTechnical/TDRT.git
cd TDRT
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest
python scripts/evaluate.py --noise
python scripts/check_repo.py
```

- Python 3.10 or later; standard library plus NumPy and cryptography in the core.
- Keep the virtual environment on a local disk (see "Long runs" in docs/usage.md).
- A change in behaviour needs a test that fails without it. For recovery behaviour, add an object
  to the reference scenario with its expected outcome (see docs/testing.md).
- Fixture writers must stay independent of the parsers they test: do not import `tdrt` parsing
  code into `tests/forensic_fixtures/` to build test data.
- Keep the acceptance criteria in docs/testing.md green.

## Format findings

Observations from real media are the most valuable contribution. Please open an issue with the
firmware version, hardware generation, what you observed and how, mapped to the relevant item in
docs/open-questions.md. No footage or identifiers.

## Licensing

Contributions are accepted under the MIT licence. Do not copy code from projects under GPL or
with no licence; see docs/references.md.
