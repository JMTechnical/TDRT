**What this changes, and why**


**How it was verified**


**Checklist**
- [ ] No footage, disk image, case data, VIN, position, token or key is in this pull request, its
      commits, or anything attached to it (`python scripts/check_repo.py` passes).
- [ ] A change in behaviour has a test that fails without it; recovery behaviour is covered by an
      object in the reference scenario with its expected outcome.
- [ ] `python -m pytest` passes. FFmpeg-dependent tests were run, or it is stated that they were not.
- [ ] Any assumption the result depends on is labelled in the method or notes, and nothing is
      presented as recovered that is not on the medium.
- [ ] Documentation is updated, including docs/open-questions.md and CHANGELOG.md where relevant.
