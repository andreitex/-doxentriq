# Guarded platform boot persistence

The optional company-produced `boot_persistence` variant extends the existing
guided service installation with a ninth stage in the same live parent session.
The request cannot enable this capability itself. The stage requires a confirmed
public-service predecessor and fresh verification of its fifteen exact containers.
It installs the fixed `autosoft.service`, enables that unit plus the existing quota
service and build-workspace mount through three exact links, reloads systemd, and
independently verifies the result. It does not restart services, enable operational
timers, reboot, or write the installation-complete marker. An interrupted or
unconfirmed stage is preserved for IT inspection rather than automatically replayed.

The separate `autosoft boot-start` and `boot-stop` commands accept no caller
options. Their root-owned unit binds the installed source release, helper and tool
hashes, protected readiness inputs, daemon identity, and all fifteen container IDs,
image IDs and immutable configuration stamps. The complete generated unit is
validated before helper execution. Changed, missing or additional platform
containers are refused. On company installations `autosoft start` and
`autosoft stop` use the same guarded commands. A missing or damaged unit
blocks both commands, even during a partial installation. IT should check
`autosoft installation-status` and reconcile the saved installation records.
Initial service startup uses the installer's own verified stages.

Boot start only starts those existing containers from already local images. It
does not pull, build, create, recreate or repair anything. Dependencies are checked
in a fixed order and Caddy is started last by this command. Graceful boot stop stops
the exact running or restarting containers in reverse order; already stopped or
never-started containers need no stop command. An uncertain command is not retried.
These commands retain encrypted-mount and runtime-storage admission, but do not
apply fresh-install model-price age or certificate-renewal lead-time policy to an
already installed service. Actual TLS peer verification still applies to startup
readiness. Legacy Compose startup and fresh installation keep their existing checks.

For new installations, Caddy has Docker restart policy `no`. The other fourteen
services retain `unless-stopped` and may recover before systemd starts the
platform unit. Boot start verifies the saved Caddy policy before any start
command and checks that ingress stays stopped while dependencies become ready.
If Caddy is already running, the command only checks the entire running service
set. A partial or unhealthy set requires IT inspection. An older installation
keeps its existing containers and pinned helpers until it is upgraded. The new
shutdown path can stop an exactly recorded older configuration even if its
restart policy would block a new start.

If a guarded boot starts Caddy and a subsequent readiness or TLS check fails,
it makes one bounded attempt to close that listener. It verifies the retained
service identities again and checks Caddy's container ID, process ID and start
time before asking Docker to stop it. It then verifies that Caddy exited.
The original startup error remains visible. This cleanup leaves dependencies
and any previously running listener alone.

The listener can accept traffic during verification. An interrupted or
unconfirmed start, changed process or failed shutdown can leave it public.
Unless shutdown was confirmed, IT should check the live listener and system
journal before trying another start. Docker leaves Caddy stopped after a
process crash.

### Checking and recovering a stopped listener

`sudo autosoft status` and `sudo autosoft` show all fifteen expected services,
including any that are stopped or missing. A failed Docker query, incomplete
inventory, duplicate, unexpected, stopped or unhealthy container makes the
command exit nonzero. Status never starts services. A running container alone
does not confirm that HTTPS works.

Fresh foundation installations place a verified copy of the signed host script
at `/usr/local/sbin/autosoft`. Older guided installations may lack this copy.
With the encrypted volume mounted, IT can read the installed path and inspect
the protected boot command.

```bash
install_root=$(sudo python3 -I -B -c 'import json; print(json.load(open("/etc/autosoft/installation.json"))["install_root"])')
printf '%s\n' "$install_root"
sudo grep '^ExecStart=' /etc/systemd/system/autosoft.service
```

Confirm the root matches the installation record and the script path in
`ExecStart`. Stop if any record is absent or differs. Use the installed copy
for diagnosis in the same shell.

```bash
sudo /bin/bash "${install_root:?}/scripts/autosoft.sh" status
sudo journalctl -u autosoft.service -b --no-pager
```

If Caddy stopped unexpectedly, first inspect the listener and resolve the
cause. For a confirmed guarded installation, use `sudo autosoft boot-start`
or its full equivalent below, then check both public URLs.

```bash
sudo /bin/bash "${install_root:?}/scripts/autosoft.sh" boot-start
```

### If encrypted storage did not unlock

For new installations, the host requests a single noninteractive unlock
attempt. The encrypted device and its filesystem both use `nofail`, with a
60-second device wait. This lets the host continue booting if the key is
unavailable. The journal and engine units still require the encrypted mount.
See the systemd [crypttab options](https://man7.org/linux/man-pages/man5/crypttab.5.html)
and [mount dependencies](https://man7.org/linux/man-pages/man5/systemd.mount.5.html).
The installer refuses conflicting entries, including records from older
previews. It leaves them in place for IT to review.

Before either engine starts, the storage guard checks the protected Docker
and containerd configuration files, storage directories and journal binding.
It refuses a changed storage root, additional containerd configuration
imports, duplicate settings and unexpected mounts over those directories.
The engine check requires writable storage. The quota service has a separate
check because systemd presents the volume and journal as read-only to that
service. It requires writable encrypted directories at `quota` and
`runtime/storage`, and a writable socket directory at `/run/autosoft`.
Keep `ProtectSystem=strict` in place.
If an engine update replaces its configuration, compare the affected file
with the approved installation record before restarting. The guard requires
Python 3.11 or newer with `tomllib`. Debian 12/13 and Rocky 10 use
`/usr/bin/python3`. The [Rocky 9.4+ profile](company-prerequisites.md#rocky-9-interpreter-requirements)
uses a separate `/usr/bin/python3.12` and preserves the system Python 3.9 alias.
Engine setup, the startup guard and daily security checks use the same fixed
path for the OS. An unsupported version or missing interpreter stops the check.
These paths have fixture coverage. A clean Rocky 9 installation and reboot
remain unverified.

Use the VM console if remote login is unavailable. Leave Docker, containerd
and platform services stopped. Inspect the boot journal and confirm the
original backing file, storage key and installation records are present. Do
not create a replacement key, format a disk or start another installation.

On a host with a verified recovery command, correct the original fault first.
For example, restore the original key from the installation's protected recovery
material if it has been lost. Then run the command below.

```bash
sudo /usr/local/sbin/autosoft recover-mount
```

This command checks the recorded LUKS UUID, file-backed device, XFS mount
options and installation marker. It does not repair boot tables or start
services. If it refuses, keep the records and ask the installer to investigate.
Run `sudo autosoft installation-status` to see which stages have saved
confirmations. New host commands include this diagnostic so it also works
before unlocking the volume. An incomplete installation needs IT review.
For a completed installation, check the boot records, journal mount, quotas
and service dependencies before resuming the guarded startup procedure.
Run `sudo autosoft check` once the journal and build mounts are present
and Docker is running. It needs the Docker API to verify runtime settings.

### Boot acceptance

The first installation enables the unit without starting it.
The [Compose configuration check](company-public-services.md)
confirms the rendered policy for all fifteen services. Actual power-loss recovery
and listener timing still require a live reboot test.

Boot stop retains the exact unit, source, executable, daemon, container and image
authority but does not need TLS certificates or password inputs. This allows a
controlled shutdown during a failed renewal. Boot start still refuses changed
readiness inputs and any unfinished guarded renewal.

The guarded self-signed renewal path stages each certificate under a protected
operation record and keeps its existing key. OpenSSL receives sealed snapshots
of keys, CA certificates, CSRs and extensions through inherited descriptors. The
previous public and private certificates are preserved; keys are not copied into
the record. Configured hostnames, wildcard coverage, key match, private-CA trust,
expiry and actual local TLS peers are checked. Only the exact recorded service
containers may be restarted, using the retained Docker executable. No containers
are created, replaced or pulled.

The canonical boot unit retains its old authority until certificates and all
local service readiness checks succeed. Exclusive locking covers recorded
restarts and the final verification/commit, preventing a concurrent boot stop
from being overtaken by a restart or healthy confirmation. Only the public
certificate digest/length may change, followed by daemon reload and exact unit
readback. Manual and systemd boot commands take the same exclusive directory
lock as certificate publication. A competing operation fails closed
instead of racing. A durable pending marker blocks another renewal and boot start
until confirmation. Boot start also checks completed records for uncertainty
markers, including a failed final fsync after marker removal. A partial replacement,
uncertain restart or reload failure retains the record and does not retry or
roll back automatically. Credential rotation and source/tool changes are not
authorized by this workflow. These hashes contain no credential values and do
not renew installation or vulnerability qualification.

Guarded ACME renewal currently refuses before creating an operation or changing
any certificate. Its daemon-owned Lego lifecycle still needs separate bounded
execution and interruption reconciliation. Legacy installations can renew with
an absent unit or the exact legacy unit template. Company installations require
the guarded unit for renewal. The installer obtains initial certificates
independently during configuration.

IT can run `autosoft certificate-status` to read the protected renewal records.
An unfinished or malformed record requires reconciliation of the saved unit,
old certificates, verification and restart receipts. Do not remove the pending
marker or repeat the renewal to bypass this check. Recorded confirmation does
not prove current certificate validity, external reachability or service health.

The existing 2 MiB native-worker and 32 KiB companion limits are unchanged. Tests
use synthetic catalogs and service effects, plus isolated Linux filesystem/parent
fixtures. They do not qualify a real engine catalog, activate the platform, prove
external URL reachability or demonstrate a real reboot. Actual systemd ordering,
failed encrypted-mount recovery and service boot acceptance remain installation
acceptance tasks.

On 1 December 2026, 46 distinct component checks passed on the Rocky 10.3 test
VM with no skips: 19 portable runtime/producer checks, nine protected filesystem
and shell-dispatch checks, five original nine-stage parent cases, and 13 affected
delivery/parent regressions. The first run passed 16 checks before three parser
cases found a missing shell source in the test bundle. That failed record was
preserved; a fresh packet added the source and ran only the remaining 30 checks.
Both runs retained identical before/after observations of the 408 installed
software packages, key metadata, database files, tools, aliases, roots, boot ID
and running kernel. These were isolated fixtures; no real service was started,
no platform boot unit was enabled and no reboot occurred.

The subsequent renewal implementation passed 54 component checks on the same
Rocky 10.3 VM, with no skips: 17 authority/failure-path checks, 16 protected
filesystem and real OpenSSL/loopback TLS cases, 19 affected runtime/producer
checks, and two shell-dispatch checks. This includes real CSR/signing with sealed
inputs, verification of the generated TLS leaf, old-certificate preservation,
interrupted finalization, competing locks and an 80-record status history. All
162 source/probe records remained unchanged; before/after observations matched
the 408-package host, database, tools, aliases, roots, boot ID and kernel. The
fixture directory was empty afterward. No installed certificate, service or
boot unit was changed. Live rotation and ACME remain acceptance work; these
results do not prove external DNS or client reachability.

Run the portable contract tests with:

```text
python -I -B tests/test_company_boot_runtime.py
python -I -B tests/test_company_boot_package.py
python -I -B tests/test_boot_binding_refresh.py
python -I -B tests/test_storage_guard.py
```

The `test_company_boot_units_native.py` and `test_company_boot_entry_native.py`
fixtures require a protected `DOXENTRIQ_NATIVE_TEST_ROOT` on Linux and root for
private mount namespaces. Run parent methods separately with their bounded
fixture lifecycle; they do not act on the host's systemd or Docker daemon.
`test_boot_binding_refresh_native.py` also needs `/usr/bin/openssl`; it uses only
protected temporary files and loopback TLS listeners, without host service calls.
