# Testing

## Principle

Recovery accuracy can only be measured against known ground truth, and genuine footage cannot be
published. So the test suite builds its own evidence: a synthetic Tesla USB image in which every
object, its location, its state and the expected outcome are known exactly.

The fixture writers in `tests/forensic_fixtures/` are **independent implementations**. They share
no code with the parsers in `src/tdrt/`: the exFAT writer, the MP4 muxer, the protobuf encoder and
the container encryptor are written separately from the published specifications. A test that
passes therefore shows two implementations of the same documented layout agree. It does not show
either agrees with a real vehicle.

That gap is real. The first run against a genuine drive ([genuine-media-review.md](genuine-media-review.md))
found ten defects the synthetic suite had passed, the worst of which reported 64 live files as
deleted. Each now has a regression test, and the fixtures were changed to write what the car
actually writes (timestamps, parameter sets once per file, slack). Expect more such findings from
other vehicles and firmware; see [open-questions.md](open-questions.md).

No genuine footage, VIN, position history, token or key is in the repository. The VIN used is
syntactically valid but invented; keys are generated from a seed. `scripts/check_repo.py` checks
the tree (and, in CI, its whole history) for footage, images, case data, tokens, keys, VIN-shaped
strings, positions and personal paths, and the test suite runs it on the repository itself.

## The reference scenario

`tests/forensic_fixtures/scenario.py` builds one exFAT volume (behind an MBR by default) holding:

| Situation | Objects | A correct recovery must |
|---|---|---|
| Active recordings, four cameras | 4 + saved event folder with sidecars | list them, read in place |
| Active, fragmented (FAT chain, 3 runs) | 1 | follow the runs exactly |
| Deleted, contiguous, data intact | 1 | recover bit-exact |
| Deleted, fragmented, FAT chain intact | 1 | recover bit-exact through the chain |
| Deleted, middle reused by a newer file | 1 | report exactly the reused range; zero-fill it; salvage the rest |
| Deleted, head reused | 1 | classify partial; salvage frames after the damage |
| Active but truncated (no index) | 1 | classify truncated; salvage complete frames |
| Deleted directory with clips and sidecars | 4 | keep original paths |
| Orphaned entries (parent directory entry gone) | 2 | find them by raw scan; keep name, time, camera; claim no folder |
| No directory entry, complete plain clip | 1 | carve and validate in place |
| No directory entry, head overwritten | 1 | find by its surviving index; rebuild the head |
| Headless video, with and without parameter sets | 2 | carve; borrow parameter sets only when needed, and say so |
| Encrypted: active, deleted, carved | 5 | decrypt to the exact plaintext |
| Encrypted, stored outside `EncryptedClips/` | 1 | recognise by content |
| Encrypted, deleted, partly overwritten | 1 | decrypt what survives; report lost pages |
| Encrypted, key withheld by the service | 1 | leave encrypted; report the key as unavailable / not requested |
| Encrypted sidecars with in-vehicle key | 2 | report as vehicle-only |
| Byte-identical copy; entry left behind by a move | 2 | link as duplicate / alias, not count as a lost recording |
| Conflicting timestamps | 1 | flag the disagreement |
| Damaged directory entry checksum | 1 | still list it; count it |

Separate images cover a renamed directory (stale entry for the old name), video left in file slack
on 128 KiB clusters, and irregular frame timestamps.

Variants: destroyed main boot region (backup used), no partition table, free space filled with
random noise, and decodable H.264 produced by FFmpeg instead of placeholder video.

## Acceptance criteria

Asserted by `tests/integration/test_reference_scenario.py` and reported by `scripts/evaluate.py`,
from the same scoring code (`tests/forensic_fixtures/evaluate.py`):

1. Every planted object is found with the correct origin.
2. Every object whose data fully survives is recovered **bit-exact** (SHA-256 equal to ground truth).
3. Every damaged object is reported with **exactly** the lost byte ranges, and the recovered copy
   equals the original with those ranges zero-filled: no foreign data, nothing invented.
4. Final classification matches ground truth for every object.
5. Nothing is presented as a confirmed recording that was not planted, and there are no spurious
   candidate recordings.
6. Start times derived from file names are exact; estimates without a name are labelled with
   their basis and a lower confidence.
7. Telemetry decoded from recovered clips equals the embedded values, frame for frame.
8. The source image hash is unchanged after the whole workflow.
9. No key or token appears outside the key store.

## What else is covered

| Area | Tests |
|---|---|
| Imaging | hash and verification, tamper detection with the differing range, resume after interruption, unreadable sectors zero-filled and logged, refusal to overwrite |
| Scan | interrupted scan resumes to an identical result, targeted region, unallocated-only |
| Filesystem | MBR / GPT / bare volume, 4 KiB and 128 KiB clusters, boot-region fallback, deleted trees, extent heuristics |
| Decryption | header parsing, page independence, truncated and overwritten containers, unknown layout refused, damaged VIN with manual VIN, mock key service (metadata only, batching, refusal, rejected token), host restricted to `*.tesla.com` |
| Video | each damage class, salvage, parameter-set borrowing; with FFmpeg: decode of recovered, decrypted and repaired output |
| Timeline, export, reports, audit | time-source identity, window query, gap analysis wording, Tesla tree, `Partial/` and `Unresolved/`, manifest hashes, provenance fields, VIN masking |
| CLI and GUI | whole workflow through each; the GUI is driven programmatically with its window hidden |
| Repository hygiene | `check_repo.py` reports private material by name and content without echoing it, passes what the project legitimately contains, and finds the repository itself clean |

## Running

```bash
python -m pip install -e ".[dev]"
python -m pytest                 # everything; FFmpeg tests are skipped if no FFmpeg is found
python -m pytest -m "not ffmpeg" # without decode-level tests
python scripts/evaluate.py --size-mib 512 --noise --real-video
```

CI (`.github/workflows/ci.yml`) runs the suite on Linux, Windows and macOS, once without the
optional FFmpeg and Pillow packages, and checks the tree and its history with `check_repo.py`.

## Measured results

Development machine, Windows, Python 3.11, `scripts/evaluate.py --size-mib 512 --noise --real-video`:

| Metric | Result |
|---|---|
| Objects found | 37 / 37 |
| Bit-exact recovery of fully surviving objects | 30 / 30 |
| Partial recoveries with exactly the right lost ranges | 4 / 4 |
| Classification correct | 37 / 37 |
| False confirmations / spurious candidates | 0 / 0 |
| Start time from file name | 26 / 26 exact |
| Start time estimated without a name (error) | 0 s, 0 s, 0 s |
| Telemetry frames | 690 / 690 |
| Raw scan throughput, 4 workers | 380 to 490 MiB/s across runs |
| Peak memory of the workflow process | about 170 MiB |

The suite (117 tests) also passes on Linux (Ubuntu 20.04 under WSL2, Python 3.11), where the five
sign-in window tests are skipped for want of a Chromium-based browser.

On the genuine 115 GiB image the raw scan ran at about 141 MiB/s with 8 workers: the synthetic
throughput figure above is flattered by a small image held in the file cache.

These are properties of the tool on synthetic data. Real media differs in ways a generator
cannot anticipate: treat the figures as a regression baseline, not a recovery-rate claim.

## Cross-checking against The Sleuth Kit

`scripts/compare_tsk.py image.dd` runs TSK's `fls -r -p` and TDRT's directory walk on each exFAT
volume and lists the differences. TSK is run as an external program and must be installed
separately. The script's parsing and comparison are unit-tested against a listing in fls's output
format; **it has not yet been run against a live TSK install**, so treat its first results with
care and report mismatches.

## Adding a scenario

Add the object in `scenario.py` with `record(...)`, stating its expected origin, outcome
(`exact`, `partial`, `duplicate`, `no_key`, `vehicle_only`) and final status. The scoring code
picks it up; no new assertions are needed for the acceptance criteria above.
