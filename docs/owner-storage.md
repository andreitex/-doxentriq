# Preparing encrypted storage on a fresh VM

This step is for IT operators on a dedicated Linux VM. It follows
[operating system prerequisites](owner-prerequisites.md). The
[owner storage command](../scripts/owner_storage.py) prepares one local
encrypted volume and its boot records. It does not install an engine,
configure the applications, start services or reboot the VM.

**Preparation changes the host.** It preallocates the requested space in
a new file, creates a 64-byte random key at `/etc/autosoft/storage.key`,
formats the new file as LUKS2, creates XFS inside it and mounts the new
volume. It appends records to `/etc/crypttab` and `/etc/fstab`. The unlock
key stays on the VM. Whole-VM theft can expose both key and data. Arrange
secure off-VM recovery material separately and never paste keys into chat.

## Guided setup

For a new VM, use the [interactive setup](../scripts/prepare-vm.sh) from
the trusted root-owned checkout. Check the requirements below first.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --guided
sudo /bin/bash -p scripts/prepare-vm.sh --status
```

In a root console without `sudo`, omit it. The guide handles missing system
packages separately. Type `INSTALL` only after reviewing all proposed package
additions. The guide then asks for the new mount, backing file and capacity,
then shows the full proposal. Type `CREATE` only if you accept the storage
change. Press Enter at the confirmation prompt to stop. Earlier approved
package operations remain in effect. The guide passes the reviewed digest
and timestamp to the same storage command described below.

## Before planning

- Use an independently reviewed checkout or protected copy of its scripts.
  The tools and parent directories must belong to `root:root`, with no
  symlinks or group or public write permission. Keep the system quiet during
  this operation.
- Finish the prerequisite step first. Existing engines, platform records,
  mount targets, backing files or mappings block fresh preparation.
- Choose a new mount immediately under `/srv` and a new `.luks` or `.luks2`
  file under `/var/lib`, `/srv`, `/mnt` or `/data`. The backing directory
  must already exist on the protected local ext4 or XFS root filesystem.
  Leave at least 4 GiB free beyond the requested 32–4096 GiB. Check the
  selected directory with `findmnt -n -o TARGET,FSTYPE --target /var/lib`,
  substituting your directory. The first field must be `/`. This preview
  refuses separate mounts because their availability at early boot has
  not been verified. This includes a separately mounted `/var` when using
  the default path. Choose another eligible directory on the root filesystem.
- Run the commands as Linux root using Python 3.11 or newer. Use
  `/usr/bin/python3.12` on Rocky Linux 9 and `/usr/bin/python3` on Debian
  12/13 and Rocky Linux 10. Keep the distribution package manager's own
  interpreter unchanged.

## Direct commands for IT

Skip this section if you used guided setup. The examples use a trusted
checkout at `/opt/doxentriq`. Run them from a
Bash session, adjusting the interpreter and paths for this VM.

```bash
python=/usr/bin/python3
storage=/opt/doxentriq/scripts/owner_storage.py
geometry=(--data-dir /srv/doxentriq --backing-file /var/lib/doxentriq.luks --capacity-gib 32)

sudo "$python" -I -B "$storage" status
sudo "$python" -I -B "$storage" plan "${geometry[@]}"
```

## Approve the exact change

Review the JSON plan. Check the paths, byte count, mapping, retained files
and both literal boot-table additions. The plan binds these settings to the
current boot, protected directory identities, tool hashes and boot-table
contents. It creates no key, volume, mount, journal or approval file.
Keep the plan with your change record. To accept it, set `ISSUED_AT` to
the integer `issuedAt` from the reviewed plan and `APPROVAL` to its
`approvalSha256`. These values select the proposed change. Root access
is still required.

```bash
sudo "$python" -I -B "$storage" prepare "${geometry[@]}" \
  --issued-at "$ISSUED_AT" --approve "$APPROVAL"
sudo "$python" -I -B "$storage" status
```

Fresh preparation rechecks the proposal and refuses a mismatch, reboot or
plan older than one hour. It checks expiry again after preflight and loads
the storage helpers directly from the protected source bytes covered by the
plan. It creates `/etc/autosoft` exclusively, records the
installation intent and saves the approved plan. The format command receives
descriptors for the exclusively created file and key. The existing storage
helpers record the actual LUKS UUID, check the loop device, create XFS
when no filesystem is found, and verify the mount. The installer creates
the mountpoint exclusively and flushes its parent directory before mounting.
It flushes the new marker and its XFS directory before appending either
boot record. A flush failure stops preparation. The helpers retain a copy of
the pending record as `installation.storage-receipt.json` before retiring
the pending filename. The command records completion after independently
checking the expected mapping, quota mount options and complete boot tables.
It records `<mount>/owner/source` as the intended source path. It does not
populate that path.

Both boot tables are checked against the approved file identities, contents
and additions before the first append. Both are checked again before the
second append, accounting for the first write. The two appends are separate
operations. A failure between them can leave one updated table. Preserve
the evidence and inspect both files before taking further action.

## Reading status and handling interruptions

| State | Exit | Action |
|---|---|---|
| `unprepared` | 0 | No host records or named mapping were found. Use the full plan to check the requested paths. |
| `ready` | 0 | The retained evidence and live encrypted mount agree. Check the rest of the installer separately. |
| `locked` | 3 | The retained evidence agrees and the volume is offline. Inspect boot and unlock diagnostics with IT. |
| `inspection-required` | 1 | Preserve evidence and inspect the interrupted or conflicting operation. Marker names only describe what was observed. |

Status never attempts an unlock or repairs a record. Repeating the original
approved command after completion performs a read-only check and reports
`changed: false`. It never replays partial writes. Existing or replaced keys,
changed boot records, missing markers and mismatched volume identities need
IT review. Status checks key metadata without printing or reading key bytes.
Even moving the original key aside and back changes its metadata. Do not
perform failure tests by replacing a live key. A passing status cannot prove
that the next automatic unlock will succeed.

For **locked** storage after a reboot, have IT review the host journal and
correct the unlock failure first. Keep services stopped. Verify the trusted
checkout, recorded paths and original key before attempting to open the
existing volume. From the checkout, run

```sh
sudo /bin/bash -p scripts/autosoft.sh recover-mount
sudo /bin/bash -p scripts/prepare-vm.sh --status
```

The recovery command opens the existing mapping if needed and mounts XFS.
It never formats the volume or starts services. The community preparation
step has not installed a global `autosoft` command. Use the checkout commands
above and check for the mounted and verified message. Stop for inspection
on any error. Do not use this sequence to resume a partial installation.
Schedule a controlled reboot with console access to verify normal unlocking.

If preparation failed or the session disconnected, keep the backing file,
key, boot tables and all records under `/etc/autosoft`. Start with `status`.
Do not erase evidence, run another format command or recreate the key.
The platform's full recovery and service startup checks remain separate.

## Development tests

Run `sudo python3 -I -B tests/test_owner_storage.py` from the trusted checkout.
The Linux tests use temporary root-only files, a reduced test allocation and
the real installation identity and retained receipt helpers. They simulate
native package, mapping, formatting and mounting commands. They never install
packages, change the live boot tables or mount filesystems.
