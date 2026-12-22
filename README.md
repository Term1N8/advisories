# Security advisories

Vulnerability advisories for Windows kernel drivers and related research, by Nathan May
([Term1N8](https://github.com/Term1N8)).

Each advisory is a standalone markdown file under `advisories/`. Where a CVE ID exists it is listed
in the advisory header; where one is pending, the request number is given instead.

| Date | Advisory | Component | CVE |
|---|---|---|---|
| 2026-12-22 | [Arbitrary physical memory mapped into the calling process](advisories/2026-12-22-drhard64-physical-memory.md) | `DRHARD64.SYS` | pending, `CAN-2026-2058097` |

## Scope

These describe defects in signed third-party kernel drivers that expose authority to user mode:
physical memory access, port I/O, MSR access, and the IOCTL surfaces around them. The interest is
in what a driver hands to a caller that the operating system means to withhold, and in whether the
driver still loads on current Windows with Memory Integrity and the driver blocklist enabled.

Advisories describe interfaces and measured effects. They do not ship exploit code, and they do
not redistribute the affected binaries.

## Contact

Nathan May (Term1N8). Corrections, vendor replies and questions belong in this repository's
issues, which is the only contact route published here.
