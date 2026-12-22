# Runtime archive verification

The foundation verifier checks the complete pinned gVisor archive against the
installed files before running its version command. Current releases include
companion executables beneath `gvisor-bin`; checking only `runsc` and the
containerd shim is insufficient. See the [gVisor installation guide](https://gvisor.dev/docs/user_guide/install/).

The verifier accepts four exact layouts: the two primary executables alone,
or those executables with five, six, or seven companion files. The six-companion
layout adds `gvisor-bin/gvisor-proc-umounter`, present in
the official [20261102.0 release](https://github.com/google/gvisor/releases/tag/release-20261102.0).
The [20261123.2 release](https://github.com/gvisor/gvisor/releases/tag/release-20261123.2)
also contains `gvisor-bin/runsc-netgofer`. Its exact layout requires all earlier
companions as well as the new helper; a partially populated layout is refused.
A legacy two-file archive is accepted only when there is no installed companion
directory. Unknown archive members, incomplete layouts,
links, unexpected installed companion files, writable or privileged executable
modes, and content changes are rejected. A changed vendor layout requires a
reviewed verifier update.

The verifier opens the archive beneath protected directories and checks the
expected SHA512 while copying it into a sealed in-memory file. The decoder reads
that immutable copy. Original archive descriptors remain held and their bytes
and metadata are checked again before confirmation. Installed executable
descriptors remain held through final verification, including a second content
measurement. Descriptor cleanup failure prevents confirmation.

Native regression tests cover real Linux files, all four layouts, changed or missing
companions, traversal, links, permissions, late content changes, archive
replacement, digest mismatch, sealing and decoder failure. They run through the
public Linux controls workflow and company test runner.

On November 6, 2026, the original 17 native cases passed on Rocky Linux 10.2 and
Ubuntu 24.04 under WSL. After adding the current layout, all 23 native cases
passed under both WSL and fresh Rocky Linux 10.2, with no skips; the 61 foundation
controls also passed under WSL. The
actual checksum-pinned 20261005.0 and 20261102.0 archives passed seven-file and
eight-file verification respectively in private Linux fixtures. The latter
archive was fully checked before extraction and independently measured afterward.
The Rocky run preserved enforcing SELinux and the host mount table and left all
platform installation paths absent.

No gVisor executable was run by these checks. A separate fresh-feed scan of the
20261102.0 binaries reported 15 High and eight Medium package findings, plus
eight findings with unknown severity, across 18 distinct advisory identifiers.
That runtime candidate remains blocked; supporting its archive layout does not
approve its deployment. These results establish archive-verifier behavior;
they do not establish sandbox operation, vulnerability eligibility, complete
installation or reboot recovery.

On November 30, all 29 native archive-verifier cases passed under WSL, including
the nine-file layout and rejection of changed, missing, linked, privileged or
unexpected companion files. All 62 portable foundation cases also passed on
Windows, including the outer verifier accepting the complete nine-file result
and refusing an incomplete one before its version command. These use synthetic
file contents and execute no gVisor binaries. The official `20261123.2` archive
subsequently passed inert inspection of all nine executable entries. Its six Go
binaries report Go 1.27.3. A fresh scan checked each Go dependency inventory and
retained 31 Medium-or-higher occurrences (14 High and 17 Medium), two Low and one
Unknown. The blocking findings represent 19 distinct reported advisory IDs,
without collapsing aliases. An earlier scan had skipped binaries because the
inert input copies lacked executable metadata; the positive coverage check
refused that incomplete result. The corrected copies remain non-executable for
the scanner user, and the original failed result is preserved.

The latest upstream candidate therefore remains blocked. These binary dependency
checks do not cover the main gVisor source or establish security eligibility for
the three non-Go companions. Company patching, complete security coverage and
actual sandbox qualification remain open. All owned scan containers were removed
and the original build environment verified. No archived executable was run or
runtime catalog entry promoted.
