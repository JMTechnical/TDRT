# A complete investigation from PowerShell (Windows). Run from an elevated prompt to image a device.
#
#   .\investigate.ps1 -Device '\\.\PhysicalDrive2' -Case cases\A123 -Image evidence\A123.dd `
#                     -From '2026-11-03 17:40' -To '2026-11-03 18:10'
#
# `tdrt devices` lists device paths. To decrypt encrypted clips set $env:TDRT_TESLA_TOKEN first.
param(
    [Parameter(Mandatory)] [string] $Device,
    [Parameter(Mandatory)] [string] $Case,
    [Parameter(Mandatory)] [string] $Image,
    [string] $From,
    [string] $To
)
$ErrorActionPreference = 'Stop'
$env:TDRT_CASE = $Case

function Invoke-Tdrt {
    & tdrt @args
    if ($LASTEXITCODE -ne 0) { throw "tdrt $($args[0]) exited with $LASTEXITCODE" }
}

# 1. Hashed image of the whole device, verified against the source. Never analyse the device itself.
Invoke-Tdrt image $Device $Image

# 2. The whole workflow on the image.
if ($env:TDRT_TESLA_TOKEN) { Invoke-Tdrt run --thumbs } else { Invoke-Tdrt run --thumbs --offline }

# 3. What was recorded around the period of interest (vehicle local time)?
if ($From -and $To) {
    Invoke-Tdrt timeline --from $From --to $To --all
    Invoke-Tdrt export (Join-Path $Case 'handover') --layout chrono --from $From --to $To
}

# 4. Re-verify every stored hash, including the source image, and check that no key leaked.
Invoke-Tdrt audit --rehash-image
Write-Host "Report: $(Join-Path $Case 'reports\report.html')"
