# Architecture

One engine, two front ends. Everything the CLI or GUI does goes through `tdrt.workflow` and the
phase modules below; a result exists only as rows in the case database and files in the case folder.

```mermaid
graph TD
    CLI[cli/ : tdrt commands] --> WF[workflow.py : run_workflow, acquire_image]
    GUI[gui/ : Tk window] --> WF
    WF --> ENG[engine.py : Case]
    ENG --> ACQ[acquisition/ : devices, read-only sources, imager]
    ENG --> FS[filesystems/ : partition tables, exFAT]
    ENG --> SCAN[carving/scanner : raw signature scan]
    WF --> REC[carving/recover : entries + candidates -> recordings]
    WF --> DEC[decryption/ : keys, key service, page decryption]
    DEC --> ENC[encryption/container : header parsing]
    WF --> VID[video/ : MP4 validation, H.264 salvage, FFmpeg wrapper]
    WF --> TEL[telemetry/ : SEI decoding, CSV / JSON / GPX / map]
    WF --> TL[timeline/ : time index, window query, gap analysis]
    WF --> EXP[export/ : Tesla tree, by date, flat, manifests]
    WF --> REP[reporting/ : provenance, HTML, audit]
    ENG --> DB[(database/ : case.sqlite)]
    REC --> DB
    DEC --> DB
    VID --> DB
    TEL --> DB
```

| Package | Responsibility |
|---|---|
| `acquisition` | List devices; `ByteSource` (read-only, no write path); hashed, resumable imaging; verification |
| `filesystems` | MBR / GPT; exFAT boot region, FAT, bitmap, active and deleted entry sets, extent resolution |
| `carving` | `scanner`: vectorised signature tests over large chunks. `recover`: merge entries and hits into recordings |
| `encryption` | Container header parsing only; no key material is ever stored from it |
| `decryption` | Key store, Tesla key client, page decryption, batch workflow |
| `video` | Dependency-free MP4 parsing and validation; NAL walking and salvage; optional FFmpeg wrapper |
| `telemetry` | SEI / protobuf decoding and exports |
| `timeline` | Unified time index with per-source identity |
| `export`, `reporting` | Output trees with manifests; provenance records; audit |
| `database` | SQLite schema and helpers |
| `recordio` | Reading a recording's bytes wherever they are: source extents, recovered copy or decrypted copy |

## Phases and data flow

```mermaid
flowchart LR
    D[device] -- image: read-only, SHA-256 --> I[image + sidecar]
    I -- inspect --> E[fs_entries: active + deleted]
    I -- scan --> C[candidates: signature hits]
    E -- recover --> R[recordings]
    C -- recover --> R
    R -- decrypt --> R
    R -- validate / repair --> R
    R -- metadata --> R
    R -- timeline --> T[timeline.csv / json]
    R -- export --> X[export tree + manifest]
    R -- report / audit --> P[provenance + report.html]
```

Each phase reads what earlier phases recorded and adds to it. Phases are resumable (imaging and
scanning checkpoint) or idempotent (the rest), so an interrupted investigation continues where it
stopped and repeated full-device scans are avoided: the scan runs once and its candidates are
reused by every later step.

## Data model (`case.sqlite`)

```mermaid
erDiagram
    sources ||--o{ volumes : contains
    volumes ||--o{ fs_entries : lists
    sources ||--o{ candidates : "raw scan hits"
    sources ||--o{ recordings : yields
    fs_entries |o--o{ recordings : "origin: active / deleted / orphan_dirent"
    candidates |o--o{ recordings : "origin: carved"
    recordings |o--o{ recordings : duplicate_of
    sources { int id text path text sha256 int size }
    volumes { int offset int size text fs_type }
    fs_entries { text path int deleted int orphan text extents text extent_method text created }
    candidates { int offset text kind int est_size }
    recordings { text origin text status real confidence int offset text extents text method text missing int encrypted text key_status text decrypt_status text validation text repair text telemetry text times }
```

Also: `checkpoints` (resume state for the scan) and `audit_log` (every phase run, with its counts).

A **recording** row is the unit of provenance. Its important columns:

| Column | Meaning |
|---|---|
| `origin` | `active`, `deleted`, `orphan_dirent` (entry set found only by the raw scan), `carved` (no entry at all) |
| `status`, `confidence` | `confirmed`, `partial`, `unverified`, `unrecoverable`; confidence is capped when cluster runs are an assumption |
| `offset`, `extents`, `method` | where the bytes are in the source and how that was derived (`fat_chain`, `deleted_contiguous_flag`, `deleted_contiguous_assumed`, `ftyp_carve`, `moov_tail_carve`, `nal_chain_carve`, ...) |
| `missing` | file-relative ranges known to be overwritten, with the reason |
| `encrypted`, `key_status`, `decrypt_status`, `validation` | the three decryption outcomes, kept separate, plus structural / decode validation |
| `times` | every timestamp source, each under its own name |
| `repair` | operations performed, outputs, timing basis |
| `duplicate_of` | same clusters as another entry (a moved file) or byte-identical content |

## How a recording's status is decided

```mermaid
flowchart TD
    A[directory entry or signature hit] --> B{listed by the filesystem?}
    B -- yes --> C[confirmed, unless it is a clip that does not start like one: unverified]
    B -- no --> D{first bytes survive and are recognised?}
    D -- no --> E{any range still unclaimed?}
    E -- yes, plain tree --> F[partial: video may be salvageable]
    E -- no / encrypted tree --> G[unrecoverable]
    D -- yes --> H{ranges reused by other files?}
    H -- yes --> F2[partial, ranges listed]
    H -- no --> I{plain MP4?}
    I -- yes --> J[validate in place: valid = confirmed, else partial]
    I -- encrypted --> K[unverified until decrypted]
    K -- decrypted and valid --> L[confirmed]
    K -- pages lost or invalid --> F3[partial]
```

For a deleted directory entry, a cluster that now belongs to another file is lost in full. For a
candidate identified by its own content (a carved fragment, a surviving index), the unused tail of
a live file's last cluster (slack) is not counted as overwritten, and the note names that file.

An overwritten range is identified from three independent facts: clusters now owned by an active
file, clusters claimed by a more recently deleted file, and another file's header found inside
the range by the raw scan.

## Performance design

- **Sequential, chunked I/O.** The scanner reads 8 MiB chunks with a small overlap and tests
  signatures with NumPy over the whole chunk at once; chunks are scanned in parallel worker
  threads and their hits are committed in order together with the checkpoint.
- **What runs in parallel, and what does not.** The raw scan and decryption use a pool of worker
  threads (`--workers`); the work they do (NumPy, AES, SHA-256, file I/O) releases the interpreter
  lock. Every database write happens on the calling thread. Recovery, validation, repair,
  telemetry extraction, export and the audit are single loops over the recordings: correct, but
  they do not use spare cores, and only imaging and the scan report byte-level progress or accept
  a cancel part-way. Changing that is the first item on the [roadmap](roadmap.md).
- **FFmpeg is a separate process per clip.** Thumbnails, decode tests and remuxing each start it
  once, so its start-up time matters: keep the binary on a local disk.
- **Bounded memory.** Nothing loads a whole image or a whole clip; recordings are read through
  extent readers in blocks. Measured peak is about 170 MiB on a 512 MiB image. Memory does not grow
  with the bytes scanned, but it does grow with the number of clusters (the FAT, the bitmap and
  per-cluster ownership arrays are held in memory: roughly 13 bytes per cluster) and with the
  number of scan candidates. A 1 TB volume with 128 KiB clusters is about 8 million clusters.
  This has not been measured on multi-terabyte images.
- **One scan, reused.** Candidates and directory entries are indexed in SQLite once; recovery,
  repair and reporting query the index.
- **Deduplication** by physical offset (the same clusters under two names) and by content hash.
- Memory-mapped access is not used: positional reads on a file descriptor perform comparably,
  work identically for raw devices, and keep sector alignment under the tool's control.

## Secrets

The bearer token exists only in memory. Keys exist in memory and in `<case>/keys/keystore.json`.
Both are registered with a logging filter that masks them in every log record. `tdrt audit`
searches the database, logs and reports for key material.
