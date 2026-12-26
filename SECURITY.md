# Security

## Reporting a vulnerability

Please report security problems privately to the maintainers through GitHub's private
vulnerability reporting for this repository ("Security" tab, "Report a vulnerability"), rather than
in a public issue. Include the affected version, how to reproduce it, and the impact. Do not
attach genuine footage, VINs, tokens or keys.

Of particular interest:

- Any path by which a source device or image could be written to.
- A token or key reaching a log, the case database, a report, an export or a network peer other
  than Tesla's key service.
- A crafted disk image, container or MP4 that makes TDRT execute code, write outside the case or
  export folder, or exhaust memory.
- A result presented as confirmed that is not what is on the medium.

## How secrets are handled

| Secret | Where it may exist | Where it must never appear |
|---|---|---|
| Tesla access token | Process memory only. Obtained from the sign-in window, `TDRT_TESLA_TOKEN`, a file you name, or a hidden prompt | Command line, disk, logs, database, reports |
| Tesla password, second factor, refresh token | Never handled. Sign-in happens on Tesla's page in a separate browser; only the short-lived access token is read from it | Anywhere in this program |
| Per-file decryption keys | Memory and `<case>/keys/keystore.json` (created owner-readable where the OS supports it) | Logs, database, reports, exports |
| VIN | Case database and container metadata | Reports and console output show it masked unless `--show-vin` |

- Key requests go only to `https://*.tesla.com`. Another host is refused unless a testing flag is
  given explicitly. Only container header metadata is sent; video never leaves the machine.
- Tokens and keys are registered with a logging filter that masks them in every log record.
- The sign-in window is a normal browser started with a temporary profile and driven over the
  DevTools protocol on a random localhost port. The page is read only while it is on the expected
  Tesla host. While the window is open, other programs running as you could connect to that port.
  The profile is deleted when the window closes, which ends that session on the machine.
- Do not paste a token into chats, tickets or shell history. If you have, it stops working when it
  expires (about eight hours after it was issued).
- `tdrt audit` searches the case database, logs and reports for key material and bearer tokens.

## Your responsibilities

- A case folder contains recovered footage, positions and keys. Protect it like the evidence it is,
  and never commit one.
- Do not put a token in a shell history, script or CI variable you do not control.
- Use the toolkit only on media and accounts you are authorised to examine. TDRT does not bypass
  Tesla's authorisation: without the owner's token, encrypted recordings stay encrypted.

## Untrusted input

Disk images and recovered files are untrusted data. Parsers bound their reads and sizes, and
FFmpeg is run as a separate process with a timeout. FFmpeg itself has had vulnerabilities in
decoding malformed media: keep it updated, and consider running decode tests in a sandbox when
examining media from an adversarial source.

## Limits

Software read-only access is not a hardware write blocker. An operating system may write to a
mounted volume on its own (for example the exFAT dirty flag or last-access times) before TDRT is
ever started. For evidential work, use a write blocker and image the device.
