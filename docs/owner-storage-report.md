# Check owner-managed storage across boots

Use [owner_storage_report.py](../scripts/owner_storage_report.py) when testing a
fresh VM with owner-provisioned storage. It collects read-only evidence and
compares reports. It never requests an unlock key, formats a volume, changes boot
settings, starts services or initiates a reboot.

## Collect reports on the guest

Use the same trusted, root-owned scripts directory throughout a run. Keep
[owner_storage.py](../scripts/owner_storage.py) and all its dependencies beside
the report tool. Use Python 3.11 or newer. On Rocky Linux 9 use `python3.12`
when that is the supported installed interpreter.

After successful provisioning, run the following command as root on the guest.

```sh
python3 -I -B scripts/owner_storage_report.py capture --expect ready
```

Save only successful standard output on the **test controller** as
`before.json`. Use a trusted guest console or authenticated remote session and
a private evidence directory. Keep each result in a new file. The guest tool
does not create report files. Keep the scripts unchanged across the captures.

1. After an independently arranged normal reboot, run the same command.
   Save the result as `reboot.json`.
2. If a separate authorized recovery exercise has booted the VM with storage
   locked, run the following check and save its result as `locked.json`.

   ```sh
   python3 -I -B scripts/owner_storage_report.py capture --expect locked
   ```

3. After the operator has restored the mount, repeat the ready check and save
   the result as `recovered.json`.

For an optional content check, add `--probe` to **every ready capture**. This
requires an existing synthetic test file named `.doxentriq-reboot-probe` directly
under the encrypted mount. It must be a single regular file, owned by root
with group root and mode `0600`, between one byte and one MiB. Keep it
unchanged throughout the test. Never use business data, credentials or a key
as a probe. A locked capture never reads the filesystem or takes this option.

Exit code zero means the expected state was verified. If capture fails, preserve
the guest and its records for IT review. Do not retry provisioning over it.
A partial installation, missing key or changed boot table is insufficient
evidence of an intact locked volume.

## Compare off the guest

Run the command that matches the evidence collected. Comparison requires
Python 3.11+ and no administrator privileges or host access.

```sh
python3 -I -B scripts/owner_storage_report.py compare before.json reboot.json
python3 -I -B scripts/owner_storage_report.py compare before.json locked.json recovered.json
python3 -I -B scripts/owner_storage_report.py compare before.json reboot.json locked.json recovered.json
```

A successful comparison reports `matched: true`, the number of distinct boots,
the observed states and whether the synthetic probe was compared. Provisioning,
normal reboot and failed unlock must have distinct boot IDs. Recovery may take
place during the locked boot or on another new boot. A repeated earlier boot,
changed identity or incomplete report fails comparison.

## Scope of the evidence

Capture uses the owner's existing storage status checks before and after the
measurements. It requires active AppArmor on Debian 12/13 or enforcing SELinux
on Rocky Linux 9/10. Ready storage also requires the expected XFS mount with
project quota accounting and enforcement enabled. Locked storage requires no
active mapping and an empty unmounted target.

Reports contain the OS family and major version, state, policy, quota result
and SHA-256 fingerprints of the boot ID, tools, approval, installation and
volume identities, retained storage records, both boot tables and any selected
probe. The unlock key is checked by file metadata only. File contents, local
storage paths, raw identifiers and key material are excluded.

Keep reports private. Hashes allow comparisons across runs and do not
authenticate the guest. The controller must establish provenance and ordering.
These checks alone cannot prove application data integrity, the reason an
unlock failed, enforcement of a particular AppArmor profile, service startup
ordering or complete platform recovery.

Run the synthetic tests on a development machine with
`python3 -I -B scripts/test-owner-storage-report.py`. They mock guest access.
