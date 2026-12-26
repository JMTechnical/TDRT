# Requirements: the original project brief

This is the brief TDRT was built from, kept word for word as the yardstick the project is
measured against. It is a statement of intent, not a description of the current state: what is
implemented, what is verified and what is still open is recorded in [roadmap.md](roadmap.md),
[testing.md](testing.md) and [open-questions.md](open-questions.md).

---

**Tesla Dashcam Recovery Toolkit (TDRT)**

## 1. Project objective

Develop a comprehensive, open-source forensic data recovery toolkit specifically for Tesla Dashcam and Sentry Mode recordings.

The application shall support both encrypted and unencrypted recordings, including existing, deleted, fragmented, corrupted and partially overwritten files.

The primary objective is to maximise the recovery of surviving footage from Tesla USB storage devices, including recordings no longer visible within the vehicle's Dashcam Viewer or the USB filesystem.

The project should be publicly available on GitHub and designed as a modular, maintainable Python application supporting Windows and Linux, with macOS compatibility where practical.

## 2. Core functionality

### 2.1 USB device imaging

Develop a forensic imaging module capable of:

Automatically detecting connected USB storage devices.

Identifying disk capacity, partition layout, sector size and filesystem type.

Creating complete byte-for-byte raw disk images, including unallocated space.

Supporting DD, RAW and IMG image formats.

Calculating SHA-256 hashes during acquisition.

Verifying completed disk images against the source.

Logging unreadable sectors and acquisition errors.

Supporting resumable acquisition where practical.

Displaying progress, transfer speed and estimated completion time.

The original storage device must never be intentionally modified. Enforce read-only access wherever possible and recommend hardware write blocking for formal forensic investigations.

### 2.2 Filesystem forensic analysis

Implement comprehensive exFAT filesystem analysis, with support for additional Tesla-compatible filesystems over time.

The module shall:

Parse partition tables and filesystem boot records.

Analyse filesystem directory entries.

Identify active and deleted files.

Recover deleted filenames and timestamps.

Scan orphaned directory entries.

Analyse allocation bitmaps and FAT cluster chains.

Identify fragmented files.

Reconstruct non-contiguous files where sufficient allocation information survives.

Analyse allocated, unallocated and partially overwritten clusters.

Recover files whose directory entries have been lost but whose data remains identifiable.

Compare findings against established forensic implementations, particularly The Sleuth Kit.

### 2.3 Raw disk scanning and file carving

Implement a raw-sector scanning engine operating independently of the filesystem.

The scanner shall identify:

Tesla encrypted recording containers.

Unencrypted MP4 recordings.

Surviving Tesla filenames.

Tesla vehicle identifiers embedded in recognised file structures.

Encryption identifiers and associated header metadata.

MP4 container structures, including ftyp, moov and mdat.

Fragmented MP4 structures.

H.264 and H.265 video data where identifiable.

Embedded vehicle telemetry.

JSON event metadata and thumbnail images.

The scanner must support both full-device scanning and targeted scanning of selected disk regions.

Develop mechanisms for identifying partial files, estimating candidate file boundaries and reconstructing surviving fragments without presenting missing or fabricated footage as genuine evidence.

Do not assume that every file is stored contiguously or that every recognised byte signature represents a valid recording.

### 2.4 Tesla recording encryption and decryption

Implement support for Tesla's encrypted dashcam formats, including the encryption introduced in firmware 2026.20.

The module shall:

Detect encrypted versus unencrypted recordings.

Extract available encryption metadata.

Automatically identify VIN information from recognised recording headers.

Allow VIN entry manually if required.

Retrieve authorised decryption keys using the vehicle owner's Tesla account.

Decrypt recordings locally.

Support parallel and batch decryption.

Handle incomplete or damaged encrypted containers where technically possible.

Report separately whether a key is available, decryption succeeds and decrypted video passes structural validation.

Tesla authentication tokens, passwords and encryption keys must never be written to ordinary logs, committed to GitHub or transmitted to unrelated third parties.

Verify the encryption format against reference implementations and genuine test samples. Do not assume that a single encryption layout applies to every firmware version.

### 2.5 Video validation and repair

Develop a video analysis and repair module using established tools such as FFmpeg, FFprobe and suitable MP4 parsing libraries.

Support:

MP4 container validation.

Video decoding and integrity testing.

Detection of truncated recordings.

Recovery of decodable video frames.

Reconstruction of damaged container structures where possible.

Recovery of surviving sections from partially overwritten recordings.

Extraction of preview thumbnails.

Identification of camera orientation from reliable metadata.

Detection of duplicate recordings.

Preserve original recovered files separately from repaired or reconstructed versions.

### 2.6 Tesla vehicle telemetry extraction

Integrate Tesla's official dashcam metadata specification and SEI metadata extraction tools.

Extract all supported embedded metadata, including where available:

Recording timestamps.

GPS coordinates.

Vehicle speed.

Accelerator position.

Brake application.

Steering wheel angle.

Heading.

Acceleration.

Gear selection.

Driver assistance and self-driving state.

Turn indicator status.

Camera identification.

Export telemetry into CSV, JSON and GPX formats where applicable.

Provide support for synchronising telemetry with recovered video and visualising vehicle movement on a map.

Do not fabricate missing telemetry or assume that unsupported vehicles or firmware versions contain these data fields.

### 2.7 Recording timeline and event reconstruction

Create a unified temporal index of all identified recordings.

Cross-reference:

Original filenames.

Filesystem timestamps.

Encrypted header timestamps.

Internal MP4 timestamps.

Embedded telemetry.

Event JSON metadata.

Recording duration.

Camera orientation.

Physical disk locations.

Allow the user to specify a date and time range, such as an accident investigation window, and locate all overlapping candidate recordings.

Identify timestamp discrepancies, recording gaps, missing cameras and unresolved candidates.

Distinguish between recording creation time, recording completion time, event time and filesystem modification time.

### 2.8 Export and Tesla-compatible reconstruction

Support exporting recovered recordings into:

Individual playable MP4 files.

Chronologically organised recording folders.

Tesla-compatible directory structures.

Synchronized multi-camera video layouts.

CSV and JSON investigation reports.

Telemetry datasets and GPS traces.

Reconstruct Tesla directory structures where reliable metadata is available:

```text
TeslaCam/
    SavedClips/
        YYYY-MM-DD_HH-MM-SS/
    SentryClips/
    RecentClips/
    EncryptedClips/
        SavedClips/
        SentryClips/
        RecentClips/
```

Support all recognised Tesla camera naming conventions, including front, back, left_repeater, right_repeater, left_pillar and right_pillar.

Retain original encrypted containers where possible.

Unknown timestamps and camera orientations must be clearly identified as unresolved rather than assigned fabricated values.

Tesla in-car playback compatibility must be independently tested.

## 3. User interface

Initially develop a fully functional command-line interface suitable for scripting and automated forensic investigation.

Example commands:

```text
tdrt devices
tdrt image
tdrt inspect
tdrt scan
tdrt recover
tdrt decrypt
tdrt repair
tdrt metadata
tdrt timeline
tdrt export
tdrt audit
```

Subsequently develop a graphical interface providing:

USB device selection.

Disk imaging.

Recovery progress.

Date and time filtering.

Video previews.

Camera selection.

Recording timeline.

GPS map and telemetry visualisation.

Recovery confidence indicators.

Export management.

Forensic reporting.

The GUI and CLI shall share the same underlying recovery engine.

## 4. Reference GitHub repositories

Research the following existing projects before implementing functionality from scratch:

Tesla official dashcam tools:
https://github.com/teslamotors/dashcam

Tesla encryption reverse engineering and Python decryptor:
https://github.com/XGxF3/tesla-dashcam-decrypt

TeslaCam filesystem and recording format documentation:
https://github.com/QloudLTD/teslacam-format

The Sleuth Kit forensic filesystem toolkit:
https://github.com/sleuthkit/sleuthkit

RecoverExFAT:
https://github.com/GreatEmerald/RecoverExFAT

TestDisk and PhotoRec:
https://github.com/cgsecurity/testdisk

TeslaCam Hub:
https://github.com/umstandsheini/te_camhub

FFmpeg:
https://github.com/FFmpeg/FFmpeg

Review dependency licences before incorporating or distributing third-party source code.

Reuse established libraries where appropriate rather than unnecessarily reimplementing mature functionality.

## 5. Proposed repository architecture

```text
tesla-dashcam-recovery/
    src/
        tdrt/
            acquisition/
            filesystems/
            carving/
            encryption/
            decryption/
            video/
            telemetry/
            timeline/
            export/
            reporting/
            database/
            cli/
            gui/
    tests/
        unit/
        integration/
        forensic_fixtures/
    docs/
    examples/
    scripts/
    README.md
    LICENSE
    CONTRIBUTING.md
    SECURITY.md
    pyproject.toml
    CHANGELOG.md
```

Use SQLite for persistent indexing, scan results, candidate tracking and resumable recovery sessions.

## 6. Performance requirements

The toolkit should efficiently process large storage devices, including 128 GB, 256 GB, 512 GB and multi-terabyte disk images.

Implement:

Buffered sequential scanning.

Memory-mapped access where suitable.

Configurable parallel processing.

Chunk-based processing.

Low memory consumption.

Persistent scan checkpoints.

Resumable investigations.

Deduplication using physical offsets and file hashes.

Avoid performing repeated full-device scans unnecessarily. Build a reusable forensic index during initial acquisition and analysis.

## 7. Forensic integrity and reporting

Every recovered recording should have a traceable provenance record containing:

Source disk image identifier and hash.

Physical byte offset.

Associated cluster locations.

Original filename, if known.

Recovery method.

Original and recovered file sizes.

Encryption status.

Decryption status.

Video validation status.

Recovered file hash.

Timestamp sources and confidence.

Missing or overwritten regions.

Any repair operations undertaken.

Provide clear distinctions between confirmed recordings, partially recovered recordings, unverified candidates and unrecoverable files.

Never treat the absence of recoverable evidence as proof that a recording was never made or was deliberately deleted.

## 8. Testing requirements

Create reproducible synthetic forensic test images containing:

Active recordings.

Deleted recordings.

Fragmented recordings.

Deleted directory entries.

Partially overwritten files.

Truncated MP4 containers.

Encrypted test containers.

Damaged filesystem structures.

Conflicting timestamps.

Test recovery accuracy against known ground truth.

Measure recovery rates, false positives, timestamp accuracy, processing speed and memory utilisation.

Do not commit genuine customer footage, VINs, GPS histories or authentication credentials to the public repository.

Configure automated tests and GitHub Actions for supported operating systems.

## 9. Development strategy

Before starting implementation:

Review the reference repositories and existing technical documentation.

Document Tesla's known storage, encryption and telemetry formats.

Identify functionality that can be reused from existing libraries.

Establish the internal architecture and data model.

Produce a phased implementation roadmap.

Establish a testing methodology and acceptance criteria.

Identify unresolved technical questions requiring genuine Tesla recording samples.

Prioritise development in the following order:

Phase 1: Forensic disk imaging and filesystem analysis.

Phase 2: Raw disk scanning and fragmented-file recovery.

Phase 3: Tesla encryption detection and authorised decryption.

Phase 4: Video validation and repair.

Phase 5: Telemetry extraction and temporal indexing.

Phase 6: Export, reporting and Tesla-compatible folder reconstruction.

Phase 7: Graphical interface and distribution.

The ultimate objective is to provide a single, independently verifiable open-source toolkit covering the entire Tesla dashcam forensic recovery workflow, from physical USB acquisition through to recovered videos, driving telemetry and investigation reports.
