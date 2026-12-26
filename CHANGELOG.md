# Changelog

All notable changes are recorded here. The format follows Keep a Changelog; versions follow
Semantic Versioning once 1.0 is reached.

## [0.1.0] - unreleased

First complete pass over all seven phases. Verified against synthetic media with known ground
truth on Windows and Linux, and reviewed against one genuine drive, including decryption against
Tesla's live key service (see docs/genuine-media-review.md and docs/open-questions.md).

### Added
- **Acquisition:** device listing (Windows, Linux, macOS); read-only sources; hashed, resumable
  raw imaging to `.dd` / `.raw` / `.img` with unreadable-sector logging and a verification pass.
- **Filesystem:** MBR / GPT parsing; exFAT boot region (main and backup), FAT, allocation bitmap,
  active and deleted entry sets, deleted directory trees, extent resolution with labelled assumptions.
- **Raw scan:** filesystem-independent, parallel, resumable signature scan for encrypted
  containers, MP4, `moov`, exFAT entry sets, `event.json`, PNG and headless H.264; targeted and
  unallocated-only modes.
- **Recovery:** recordings from active entries, deleted and orphaned entries, and carved
  candidates, with overwritten ranges identified and zero-filled; aliases of moved files recognised.
- **Decryption:** container header parsing; owner-authorised key retrieval restricted to
  `*.tesla.com`; local page decryption tolerant of truncated and overwritten containers; key store;
  key, decryption and validation outcomes reported separately.
- **Video:** MP4 structural validation; optional FFmpeg decode tests and thumbnails; duplicate
  detection; repair by head reconstruction, elementary-stream salvage and parameter-set borrowing.
- **Telemetry:** SEI decoding per Tesla's `dashcam.proto`; CSV, JSON, GPX and map output.
- **Timeline:** unified index keeping each timestamp source distinct; UTC offset derivation;
  period search; discrepancy, gap and missing-camera analysis.
- **Export:** Tesla-compatible, by-date and flat layouts; `Partial/` and `Unresolved/` kept apart;
  multi-camera mosaics; hashed manifests.
- **Reporting:** provenance per recording as JSON / CSV / HTML; integrity and leaked-secret audit.
- **Interfaces:** `tdrt` command line (`devices`, `image`, `inspect`, `scan`, `recover`,
  `decrypt`, `validate`, `repair`, `metadata`, `timeline`, `export`, `report`, `audit`, `run`,
  `gui`); Tk graphical interface sharing the same workflow engine.
- **Testing:** independent synthetic fixture writers (exFAT, MP4, telemetry, encrypted
  containers); reference scenario with ground truth; unit and integration tests; evaluation
  script; Sleuth Kit comparison script; GitHub Actions workflow.

### Fixed after the first run against a genuine drive
See docs/genuine-media-review.md. None of these was caught by the synthetic tests.
- **Live files in a renamed folder were reported as deleted under the folder's old name.** A
  deleted directory entry is no longer followed into a cluster owned by a live directory.
- Intact genuine clips failed the FFmpeg decode test: output-stage timestamp warnings were
  counted as decode errors.
- "Modified before created" was flagged on nearly every recording; it is how the car writes
  directory times.
- Video after a damaged region was dropped, because parameter sets were expected at every
  keyframe; genuine clips carry them once.
- Video left in file slack was found by the scan and then zeroed as belonging to the live file.
- Telemetry in headless fragments was not read.
- A file with unrecognisable content in the encrypted tree was labelled encrypted.
- A salvaged stream could end in a telemetry packet with no picture; a fragment with no complete
  keyframe was given the wrong explanation.
- Incomplete, zero-filled recordings could be linked as duplicates of each other.
- **A token pasted into the GUI with its `Bearer ` prefix was rejected by Tesla (HTTP 401).**
  Tokens are now normalised wherever they come from, and an expired or wrong-audience token is
  explained before any request is made.

### Added after the first genuine use
- **Sign-in window** (`tdrt decrypt --sign-in`, `tdrt run --sign-in`, "Sign in to Tesla" in the
  GUI): Tesla's own sign-in page in a separate browser with a throwaway profile; only the
  short-lived access token is taken from it.
- `--keys-only`: fetch and store keys now, decrypt later with no token.
- Decryption checks free space first and says how much is needed.
- Tests can no longer reach the network (one GUI test had been sending a dummy request to Tesla).

### Documentation and repository
- README restructured: install steps per platform, a section on the graphical interface, and
  "Performance and known limitations" with timings from the genuine drive.
- docs/usage.md: the graphical interface tab by tab, the options of `tdrt run`, "Long runs: time,
  disk space, sleep", and a troubleshooting table.
- The original project brief is kept as docs/requirements.md.
- `scripts/check_repo.py` checks the tree for footage, images, case data, tokens, keys and
  VIN-shaped strings; it runs in CI and is unit-tested.
- Issue and pull-request templates that say what must never be attached.

### Known limitations
- **Coverage.** Reviewed against one genuine drive only. Decryption is verified there against
  Tesla's live key service; a real sign-in through the sign-in window, in-car playback of exports
  and a live Sleuth Kit comparison are not.
- **Platforms and formats.** macOS untested; only exFAT is analysed at the filesystem level;
  H.265 salvage not implemented; containers with no directory entry are assumed contiguous; the
  largest image analysed is 115 GiB.
- **Long runs** (see docs/usage.md):
  - Progress, rate and time remaining are reported for imaging and the raw scan only; the
    graphical interface's status line is not updated by the other steps.
  - Only the raw scan and decryption run in parallel. Validation, repair, telemetry extraction,
    export and the audit process one recording at a time, and thumbnails and decode tests start
    FFmpeg once per clip.
  - The computer is not kept awake during a run.
  - Only imaging and the raw scan can be cancelled part-way; validation saves its results only
    when it finishes; `recover` rewrites its recovered copies on every run; the export does not
    check free space.
