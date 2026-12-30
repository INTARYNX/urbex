# Code signing policy

**Releases of urbex are not signed yet.** Windows and macOS therefore warn before the first start.
This page says how releases are made, and how to check one.

- **Source.** Programs are built only by GitHub Actions, from this repository and
  [urbex-front](https://github.com/INTARYNX/urbex-front), with the workflow
  [portable.yml](../.github/workflows/portable.yml). Nothing built on a personal computer is published.
- **Check a download.** Every release has a `SHA256SUMS.txt`. Compare it with
  `Get-FileHash <file>` on Windows, `sha256sum <file>` on Linux or `shasum -a 256 <file>` on macOS.
- **Roles.** Author, reviewer and approver of releases: [INTARYNX](https://github.com/INTARYNX).
  Changes proposed by others are reviewed before they are merged.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested
by the user or the person installing or operating it. It has no telemetry and no update check. It
connects to another system only when a setting or an action asks for it: a database, an e-mail or
webhook alert, a forwarder, another server, a sign-in provider, or an installed module.
