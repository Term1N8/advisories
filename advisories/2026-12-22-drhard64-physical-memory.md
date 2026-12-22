# DRHARD64.SYS: arbitrary physical memory mapped into the calling process

**Advisory** T1N8-2026-001
**Published** 2026-12-22
**Vendor** Dr. Hardware, published by Peter A. Gebhard Softwareentwicklung
**Component** `DRHARD64.SYS`, x64 Windows kernel driver
**CVE ID** request pending, tracked as `CAN-2026-2058097`
**CWE** CWE-782, Exposed IOCTL with Insufficient Access Control
**CVSS 3.1** 6.0 MEDIUM, `AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N`

## Summary

`DRHARD64.SYS` creates `\Device\DRHARDDevice0` and answers IOCTL `0x80002008` by mapping a
caller-nominated physical page into the caller's own address space. It is a general-purpose
physical memory read oracle exposed to any local process that can open the device.

The driver is signed with a certificate that expired in 2010, and it still installs and starts on
current Windows 11 with Memory Integrity (HVCI) enforced and the Microsoft Vulnerable Driver
Blocklist enabled. It is not on that blocklist as of this advisory.

The effect that matters is not privilege escalation. Loading the driver requires administrator
rights, and no write primitive was demonstrated on this build. What the driver defeats is LSA
protection (PPL), an integrity level above Administrator and above SYSTEM.

## Affected

```
file     DRHARD64.SYS (x64)
size     22,216 bytes
SHA-256  779731783ada46563ba33e37f2cf58dcf3ee7aeedccdedb167623722cb57cdca
signer   CN=Peter A. Gebhard Softwareentwicklung
chain    GlobalSign ObjectSign, timestamped, certificate expired 2010
```

Any machine on which a Dr. Hardware release carrying this driver was installed and started. The
current release, Dr. Hardware 2027 (v27.0.0), ships no kernel component, but its `setup_64.inf`
still registers `DRHARD64` with `Type=1 Start=2`, `cpd64.exe` is present with nothing left to copy,
and `read_1st.txt` still asks the user to reboot "so that the kernel driver is installed by
Windows". On a machine upgraded from an earlier release the `.sys` therefore remains in
`System32\drivers` and loads at every boot; upgrading the application does not remove it.

A 2011 catalog shipped with one release names a different build of the same driver,
SHA-1 `939cdf8313a202b247a80baaf2e67476e8a6e15e`, which was not analysed here.

## The interface

The device is created with plain `IoCreateDevice`, not `IoCreateDeviceSecure`, and no explicit
security descriptor is attached. The dispatch routine installed at `DRIVER_OBJECT+0xE0` is shared
across majors and performs no access check: there is no `Se*` call, no `ProbeForRead`, no
`ProbeForWrite`, and no `Irp->RequestorMode` test anywhere in the path. `CreateFile` on the
symbolic link is the only gate, and it is the I/O manager's default rather than anything the
driver chose.

IOCTL `0x80002008` is METHOD_BUFFERED with an input buffer of at least `0x18` bytes:

```
u32  InterfaceType   @ 0x00
u32  AddressSpace    @ 0x04
u64  PhysicalAddress @ 0x08
     (unused)        @ 0x10
u32  Size            @ 0x14
```

The handler opens `\Device\PhysicalMemory` (`ZwOpenSection`, access `0xf001f`), translates the
supplied address with `HalTranslateBusAddress` using the caller's `InterfaceType` and
`AddressSpace`, and maps the page with `ZwMapViewOfSection` using process handle `-1`, that is, the
calling process. The protection is `0x204`, `PAGE_READWRITE | PAGE_NOCACHE`. The returned value is
the mapping's low 32 bits, with Information set to 4, so the caller reconstructs the full address
by combining it with the high 32 bits of an address it already owns.

Because `InterfaceType` and `AddressSpace` come from the caller, the HAL translate is also
caller-controlled: whatever the caller passes decides whether the physical address is translated
or passed through for the mapping.

The dispatch table carries 33 codes in total, most of them port I/O. Only `0x80002008` was
exercised, and nothing else in that table is claimed as a primitive here.

## Impact

A local process that has the driver loaded can read any physical page, which is all that is needed
to reach kernel memory that user mode is otherwise denied. Measured on Windows 11 with LSA
protection enforced:

- a SYSTEM token holding every privilege was refused every access mask when opening `lsass`;
- the same data, the MSV1_0 NTLM one-way functions of the logged-on accounts, was recovered through
  the driver;
- Memory Integrity and the driver blocklist were enabled and unchanged throughout.

The same primitive defeats the isolation that protects credential material from administrator-level
tooling. It does not grant write access, does not execute code, and does not raise a caller's
privileges, so the CVSS privileges-required value reflects the administrator rights needed to load
the driver rather than what the IOCTL itself checks.

## Evidence

![Memory Integrity enforced and the lsass result on DESKTOP-7J763HS](evidence/2026-12-22-drhard64-memory-integrity-lsass.png)

The run behind the Impact section was made on `DESKTOP-7J763HS`, a physical Dell XPS 15 running
Windows 11 Pro 26200.8457, not a lab guest, so the VirtualBox limitation that keeps VBS from
starting in a VM does not apply here. Measured state on that machine at the time:

```
VBS_STATUS=2                        SecurityServicesRunning={2}
RUNASPPL=2                          VulnerableDriverBlocklistEnable=1
PPL  level=0x41  signer=Lsa         (enforced, not audit)
```

Both the Core isolation toggle and the running-state query agreed, which is worth stating because
on 22H2 and later Windows Security will show LSA protection as on while lsass carries no protection
level at all. Here the level was read back as `0x41`, so the value in the screenshot is backed by
the enforcement state rather than by the checkbox alone.

The claim this supports is the narrow one. Memory Integrity was not disabled, not configured
around, and not bypassed. HVCI decides which kernel image may enter the kernel; it does not sit in
the path of a section view mapped against `\Device\PhysicalMemory` by a driver that already loaded.
The blocklist was enabled and simply did not contain this driver. Neither protection was defeated,
and none of this is evidence that a SYSTEM token can open `lsass`, which was refused every access
mask on the same machine.

## The unmap IOCTL does not work, and the mappings leak

The driver has a second IOCTL, `0x8000200c`, whose handler walks a list of 40-byte bookkeeping nodes
looking for one whose `+0x18` field equals the caller-supplied address, and only then calls
`ZwUnmapViewOfSection` and `ExFreePoolWithTag`. Nothing ever writes that field. The map path stores
the resulting address in the caller's buffer and never copies it into the node, so the comparison
can never succeed, the walk runs to the end of the list, and neither the unmap nor the free
executes.

Two consequences, both of which matter to anyone reproducing this:

1. Every `0x80002008` is a fresh mapping. There is no reuse and no deduplication, so a caller that
   maps and unmaps a page in a loop accumulates one live `PAGE_READWRITE | PAGE_NOCACHE` view of
   physical RAM per page, plus a 40-byte pool node, until the process exits.
2. Mapping live RAM uncached while the kernel addresses the same page with normal cache attributes
   is architecturally undefined. Sweeping a large physical range this way creates hundreds or
   thousands of simultaneous writable aliases of live memory, which is not survivable. Reading one
   chosen page at a time, in a process that exits afterwards, is.

This is a defect in the driver, reported here because a tester who assumes `0x8000200c` cleans up
will hang the machine and conclude the primitive is unreliable.

## Detection and mitigation

The mitigation that protects machines is the Microsoft Vulnerable Driver Blocklist. A submission
requesting inclusion has been filed with Microsoft.

To check a host:

```
Get-Service DRHARD64          # registered legacy service
Get-FileHash C:\Windows\System32\drivers\drhard64.sys -Algorithm SHA256
```

A SHA-256 of `779731783ada46563ba33e37f2cf58dcf3ee7aeedccdedb167623722cb57cdca` confirms the build
described here. If the host does not need the driver, removing the file and the service entry
removes the exposure; reinstalling an older Dr. Hardware release would put both back.

HVCI and the blocklist being enabled are not evidence of safety for this driver: both were on in
every test.

## Timeline

```
2026-12-22  vendor notified by e-mail, with technical detail offered on request
2026-12-22  CVE ID requested from the MITRE CNA-LR, tracked as CAN-2026-2058097
2026-12-22  blocklist inclusion requested from Microsoft
2026-12-22  advisory published
```

No response from the vendor had been received at the time of publication. If one arrives, this
notice will be updated rather than replaced.

## Notes

The driver binary is not distributed with this advisory and was not published anywhere, including
sample-submission services. Testing was carried out in a lab on systems I control or had installed
myself. No third-party system was accessed.

The screenshot in Evidence is from my own test machine and is included so that the hardware-backed
claim in Impact can be checked rather than taken on trust. It is the only binary asset in this
repository.

## Credit

Nathan May (Term1N8)
