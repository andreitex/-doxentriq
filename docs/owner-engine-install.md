# Install the lab engine on a prepared VM

IT can use this step on a **dedicated disposable Linux VM** to test a reviewed Docker,
containerd and gVisor build. The engine is privileged. Only continue with independently
reviewed binaries and trusted root-owned installer sources. You do not need a personal
signing key. This step does not authenticate a publisher, scan a build, grant production
approval or install the 15 platform services.

## Check host compatibility first

**Keep SELinux enforcing on Rocky 9 and 10.** Review the
[scoped gVisor exception](owner-engine-activation.md#rocky-linux-workload-limit)
for the three private data services. Preserve the original installer,
runtime and encrypted storage on any prepared VM.

Once the [prerequisites](owner-prerequisites.md) are present, including
Python 3.12 on Rocky 9, run this from the protected checkout before allocating
storage or installing the engine.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --engine status
```

On an empty VM, exit code 3 and `unprepared` are expected. Check
`serviceRuntime` even then. The check uses the OS and host security policy.
Guided installation repeats the warning before engine approval. The
subsequent engine and runtime checks remain mandatory.

## Before you start

1. Use a fresh x86_64 Debian 12/13 or Rocky 9/10 VM with console access. Follow
   [guided preparation](owner-storage.md) and check that the encrypted volume is ready.
   Leave swap disabled. Keep at least 2 GiB free under `/usr` and 4 GiB on the volume.
   Retain the operating system's access controls. Rocky must use enforcing SELinux.
2. Keep the entire trusted checkout in a protected location, including
   `deploy/installer/company_infrastructure_host.py`. Do not run installer scripts
   supplied by a generated application. Keep the exact installer version for status checks.
3. Obtain the [reviewed engine transport](owner-engine-pack.md) and its target-specific
   [manifest](owner-engine.md). Record the manifest SHA-256 from the independent review.
   A digest provided only by the download itself cannot establish trust. The source
   checkout does not include public prebuilt binaries. Check current security findings
   and license obligations before approving any payload.

## Run the installer

From the checkout, set the three shell variables to absolute paths and the independently
reviewed SHA-256. These values contain no credentials.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --engine guided \
  --bundle "$ENGINE_TAR" --manifest "$ENGINE_MANIFEST" --manifest-sha256 "$REVIEWED_SHA256"
sudo /bin/bash -p scripts/prepare-vm.sh --engine status
```

Check the changes and the full file list before typing `INSTALL ENGINE`. Press Enter
without typing to cancel. Leave the session open until it reports the result.

The command verifies all 27 host files, runtime archive and optional test fixture.
It reserves new paths, creates an empty locked Docker group and installs systemd
units with startup conditions. The Docker and containerd data directories, journal
and retained runtime archive live on the encrypted volume. The 2 GiB build workspace
uses memory. Docker can change host routing and firewall rules. The installer does
not add users to the Docker group, pull images, deploy applications or reboot.

The installer copies the current persistent journal before mounting the encrypted
journal at `/var/log/journal`. Earlier files remain on the host beneath this mount.
It restarts journald, sets seven-day retention and disables syslog forwarding.
If rsyslog is installed, it adds a platform log filter and restarts an active service.
On Debian 13 it recognizes one exact vendor `syslog.conf` and adds a
[local journald override](https://manpages.debian.org/trixie/systemd/journald.conf.5.en.html)
under `/etc/systemd/journald.conf.d`. A changed vendor file or an unexpected
override needs review. Rocky also installs the restricted engine policies and labels
encrypted data directories.

## Understand status and recovery

| Result | What IT should do |
|---|---|
| `running` (0) | The engine passed verification. Read `serviceRuntime` before planning any workloads. |
| `cancelled` (2) | No engine change was made. Review again when convenient. |
| `unprepared` or `uninstalled` (3) | Complete the missing preparation or engine step. |
| `locked` (3) | Unlock and verify the volume through the [storage recovery procedure](owner-storage.md). The engine check verifies that daemons and sockets are inactive. |
| `inspection-required` (1) | Preserve the host records, volume, journal and installer. Inspect the last confirmed step before any recovery attempt. |

The engine report always sets `activationAuthorized` to `false`. Its
`serviceRuntime.status` explains what remains after a successful engine check.

- **`blocked`** means keep platform services stopped. Check for missing
  enforcement on Rocky, active SELinux on Debian or an unverified OS.
- **`unqualified`** means further checks are required. Review
  [image availability](owner-images.md), security evidence and actual
  sandbox tests before considering service startup.

Startup remains gated until encrypted storage and the journal are ready. The first
start uses a temporary permission under `/run`. Future boots require the permanent
permission directory created after the engine passes verification and the completion
receipt is synchronized. An abrupt process kill can leave the trial active until
a reboot. Keep the machine isolated and check the socket and both services before
handling an interrupted setup. Do not remove records, create startup markers by hand
or reformat the volume. Repeating the same successful installation verifies the existing
files, configuration, guards and running services. It never replaces a prior build.
The standalone status command needs no copy of the input tar.

## Inspect the installed runtime declaration

After the engine reports `running`, the following optional diagnostic checks
the installed executable against the reviewed manifest again and runs only
`runsc features` as UID and GID 65534. It uses a ten-second timeout and an
anonymous output buffer limited to 64 KiB. It starts no container.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --engine status --runtime-features
```

Review `runtimeFeatures.runscSha256` and `runtimeFeatures.selinuxEnabled`.
A missing or invalid declaration on an installed engine stops the check.
Keep services stopped and inspect the reviewed bundle with IT. This
declaration alone cannot authorize startup. Ordinary status and recovery
skip this probe. The approved build reports `false`. On Rocky the engine
identifies the separate policy as `scoped-runsc-label-exception`.

The [gVisor FAQ](https://gvisor.dev/docs/user_guide/faq/) documents the
limitation. The [runtime validation code](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/specutils/specutils.go#L169-L176)
rejects a process label before the sandbox runs. The
[feature declaration](https://github.com/gvisor/gvisor/blob/release-20261222.0/runsc/specutils/specutils.go#L1241-L1246)
reports SELinux support as disabled. Changing the sandbox platform cannot
resolve this validation failure.

A future build requires review of process and mount label enforcement
throughout the sandbox and its filesystem helpers. Test on both Rocky
versions with SELinux enforcing and the usual Docker labels. Prove matching
access succeeds and cross-container access fails for distinct category
pairs. Verify read-only and writable mounts, restarts, reboot and recovery,
then repeat the security checks against the exact runtime and companions.
Changing the gate requires a separate reviewed installer update. Preserve
the original installer for existing installations, whose approvals include
the installer source digests.

## Recover after successful activation and a lost completion receipt

This procedure covers one interruption window. The installer activated the
engine, verified it and saved `/etc/autosoft/owner-engine-activated.json`.
The session ended before the final startup permission was recorded. The
completion receipt might already exist. Recovery preserves it in that case.

If the last confirmed step is `approved`, `gated` or `placed`, activation
is unconfirmed. Stop and preserve the VM for IT. This includes earlier
installer versions without an activation record. **Never repeat installation
or activation to fill in missing records.**

1. Keep the VM isolated. Review the system journal with IT and arrange
   console access for a controlled reboot. Rebooting interrupts current
   sessions and clears the temporary trial permission. The recovery command
   does not reboot the host.
2. Verify encrypted storage with `sudo /bin/bash -p scripts/prepare-vm.sh --status`.
   If it is locked, use the [storage recovery procedure](owner-storage.md)
   first. Keep both engine services and the Docker socket stopped. Do not
   query Docker manually because a socket can start its daemon.
3. Use the same trusted checkout and the original independently reviewed
   manifest digest. The retained files are checked directly. No download
   or original input tar is required.

   ```sh
   sudo /bin/bash -p scripts/prepare-vm.sh --engine recover \
     --manifest-sha256 "$REVIEWED_SHA256"
   ```

4. Check the original approval, installation identity, manifest digest,
   encrypted volume and planned effects. Press Enter to cancel. Type
   `RECOVER ENGINE` to allow a fresh trial. Docker can change host networking
   and firewall rules. A successful trial grants startup permission for
   subsequent boots. No packages, applications or replacement settings
   are installed.
5. After success, run `sudo /bin/bash -p scripts/prepare-vm.sh --engine status`
   and confirm `running`. If recovery stops, keep the host and records intact
   for IT. A recorded recovery attempt cannot be repeated.

The command checks the prior receipts, installed engine files, gVisor archive
and executable bytes, storage, startup guards, security policy and effective
unit settings before and after the review. The trial requires a new boot
with no observed engine starts, pending jobs or retained Docker containers.
The new approval lasts one hour and covers the current boot. The installer
records it under `/etc/autosoft/owner-engine-recovery-approved.json` before
starting the existing services. It checks the running engine again before
recording `owner-engine-recovery-complete.json` and granting permanent startup
permission. A detected trial failure triggers an attempt to stop the socket
and both services. An abrupt shutdown can interrupt that cleanup.

## Scripted first installation

For scripted review, replace `guided` with `plan` and retain the JSON output.
Inspect `plan.changes` and `plan.manifest`. Use `install` with the same inputs
plus `--issued-at` from `plan.issuedAt` and `--approve` from `approvalSha256`.
Approval lasts one hour and covers one boot, storage identity, platform, installer
and payload. Never automatically approve an unreviewed digest.

The separate [placement](owner-engine-files.md) and [activation](owner-engine-activation.md)
helpers are implementation details. Use the reviewed entry point above.
