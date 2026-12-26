#!/usr/bin/env bash
# A complete investigation from the command line (Linux / macOS).
#
#   sudo ./investigate.sh /dev/sdb cases/A123 evidence/A123.dd "2026-11-03 17:40" "2026-11-03 18:10"
#
# Imaging a device needs root. Everything after imaging works on the image and needs no privileges.
# To decrypt encrypted clips, export the owner's token first:  export TDRT_TESLA_TOKEN=...
set -euo pipefail

DEVICE=${1:?device or image, e.g. /dev/sdb}
CASE=${2:?case directory}
IMAGE=${3:?image to create, ending in .dd, .raw or .img}
FROM=${4:-}
TO=${5:-}

export TDRT_CASE="$CASE"

# 1. Hashed image of the whole device, verified against the source. Never analyse the device itself.
tdrt image "$DEVICE" "$IMAGE"

# 2. Filesystem analysis, raw scan, recovery, validation, repair, telemetry, timeline, export, reports.
#    Decryption uses TDRT_TESLA_TOKEN when set; without it, encrypted clips are reported as not requested.
if [ -n "${TDRT_TESLA_TOKEN:-}" ]; then
  tdrt run --thumbs
else
  tdrt run --thumbs --offline
fi

# 3. What was recorded around the period of interest (vehicle local time)?
if [ -n "$FROM" ] && [ -n "$TO" ]; then
  tdrt timeline --from "$FROM" --to "$TO" --all
  tdrt export "$CASE/handover" --layout chrono --from "$FROM" --to "$TO"
fi

# 4. Re-verify every stored hash, including the source image, and check that no key leaked.
tdrt audit --rehash-image
echo "Report: $CASE/reports/report.html"
