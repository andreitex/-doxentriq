# Preparing a fresh VM with distribution packages

This **community preview** is for IT operators preparing an empty, dedicated
x86-64 VM. It lets you review an exact list of missing OS packages, including
dependencies, before installing them. It runs on stock Bash with the VM's
existing package manager. You can run it before installing a newer Python.

This step leaves the container engine, gVisor, encrypted storage, credentials
and platform services for the installer. It grants no company installation
approval. A successful package check does not demonstrate a secure deployment,
a reboot test, a current vulnerability scan or a production-ready machine.

## Review and install

Use a trusted copy of [the command](../scripts/owner-prerequisites.sh) from
the source tree. The one script runs on its own. If the guest has no Git,
copy it from the reviewed checkout on your IT workstation using your normal
file transfer method. On the guest, work in a directory controlled by root
with the file at `scripts/owner-prerequisites.sh`. Compare its hash with
the independently verified copy on the workstation before using it.

```sh
sha256sum scripts/owner-prerequisites.sh
```

In a root console on a minimal image without `sudo`, omit `sudo` from the
commands below. Keep `/bin/bash -p`. The proposal hash identifies your local
transaction. It does not authenticate the command or the distribution.

1. Start on Debian 12 or 13, Rocky Linux 9.4 or later in the 9 series, or
   Rocky 10.1 or later in the 10 series. These are the versions recognized by
   this command. Use an up-to-date vendor image with its original package
   keys, package manager, systemd and standard repositories. Allow the VM
   clock to synchronize and cloud initialization to finish. Reserve enough
   space in `/var/cache` for repository metadata, downloads and, on Rocky,
   a temporary RPM database. Keep other administrators and automatic package
   transactions out of the installation window.
2. Check which packages are missing. This command makes no network requests.

   ```sh
   sudo /bin/bash -p scripts/owner-prerequisites.sh --status
   ```

   Exit code **3** means packages are missing. Exit code **0** means all
   requested package names are present for the guest architecture. In that case
   skip the remaining package steps. Stop on any other code and inspect
   the diagnostic. An existing engine, installation or runtime storage
   requires separate IT review. This tool cannot adopt an existing server.
3. For missing packages, download a proposed transaction.

   ```sh
   sudo /bin/bash -p scripts/owner-prerequisites.sh --plan
   ```

   This writes a fresh local cache and requests no installation. Read each
   `add` line. The columns give the package, exact version, architecture,
   bytes, SHA256 and cached filename. Check the dependencies as well as the
   requested tools. Vendor package installation scripts and triggers can
   register services, update caches and install SELinux policy modules. The
   command does not switch off SELinux or AppArmor, change firewall rules,
   format disks, start Docker or reboot. If you decline, stop here.
4. If the proposal is acceptable, copy the exact final command printed by
   `--plan`. In an IT deployment job pass the approved 64-character digest
   explicitly. Do not pipe a new plan straight into the install step.

   ```sh
   sudo /bin/bash -p scripts/owner-prerequisites.sh --install "$APPROVED_SHA256"
   sudo /bin/bash -p scripts/owner-prerequisites.sh --status
   ```

   Each proposal is valid once for one hour. Rechecking includes the
   installed package inventory, script, source selection, distribution key
   and all proposed files. Installation uses the reviewed local files. The
   command compares the resulting full inventory with the approved projection.
   Installation retains a root-owned transaction record under
   `/var/lib/doxentriq-prerequisites` independently of downloaded packages.
   A subsequent successful `--plan` with no missing packages does nothing.

## What the command accepts

- **Debian** uses the configured release's main and security repositories on
  Debian's official servers. It accepts ordinary `deb` entries, standard
  deb822 entries and the stock cloud image's single-URL Debian mirror lists.
  It includes the release's updates pocket when configured. It omits backports.
  Private APT indexes and a fixed Debian archive keyring authenticate the
  downloaded packages via signed repository metadata. Debian 13 adds
  `systemd-cryptsetup`. Debian 12's Git may lack the option required for
  [protected Git operations](git-producer-prerequisites.md).
- **Rocky** requires enabled, signature-checked BaseOS and AppStream pointing
  to Rocky's standard mirror list or primary download server. The staged
  configuration uses the corresponding Rocky HTTPS origin directly. DNF
  resolves packages with a private copy of the guest's RPM database. The tool
  verifies each RPM using the installed Rocky key in a private keyring. It
  does not import keys into the host. On Rocky 9, Python 3.12 and its library
  package are added alongside the distribution interpreter.
- **Rocky 10** also checks whether the running kernel provides
  `xt_addrtype`, which the engine needs when setting up networking. Minimal
  images may omit that module. If missing, the proposal requests
  `kernel-modules-extra-$(uname -r)` and allows the matching `kernel-modules`
  dependency if required. The exact build, architecture and running kernel
  are part of the approval. Other installed kernel builds stay in place.
  Distribution package hooks may refresh module indexes and the initial
  boot image. There is no kernel upgrade or reboot. After installation the
  command uses `modinfo` to verify the module for the running kernel without
  loading it or modifying firewall rules.
- Both platforms include the Git, compression, cryptsetup, XFS, networking
  and other tools required by the host installation steps. The command
  refuses proposed package replacements, duplicate identities, new engine
  packages and unexpected architectures. IT must handle OS upgrades, custom
  repositories, missing vendor keys and any required conflict resolution
  separately. Do not bypass signature checks to solve a repository error.

## Interruption or refusal

If Rocky 10 no longer publishes the exact module build for the running
kernel, ask IT to schedule a separate system update and reboot. Check the
active build with `uname -r` and start again at `--status`. Use a new
proposal. Do not mix modules from a different kernel build. If the matching
package is already installed but the module is missing, IT should inspect
the module files and indexes before continuing.

If the plan was interrupted before installation, run `--status` and prepare a
fresh plan. Each job has a separate directory under
`/var/cache/doxentriq-prerequisites`. Keep the job and digest-named proposal
for review. Failed jobs and downloads take space until IT retires their
cache. No cleanup or rollback is automatic.

Before invoking the native installer, the command writes and flushes a
private job record under `/var/lib/doxentriq-prerequisites/job.*`. Its
`attempt` file contains the approved proposal digest and the projected
inventory digest. A separate marker stays with the cache. Only successful
installation and verification of the full package inventory produce a
`confirmed` file containing the digest of that job's attempt record.

Missing or inconsistent confirmation blocks `--status`, fresh plans and
installation, even if all package names are present. This also applies to
older previews with a cached attempt and no durable confirmation. A vendor
script or trigger may have failed after installing files. Keep the journal,
cached proposal, downloads and package manager logs. IT should inspect
`dpkg --audit` on Debian or `rpm -qa` and the vendor script results on Rocky,
then verify the projected inventory. Never delete or manufacture records to
retry. This preview has no automated reconciliation command. If the outcome
cannot be established, preserve the affected host and prepare a separate
fresh guest.

The company path still uses its separate
[prerequisite policy](company-prerequisites.md) and
[runtime bootstrap](company-runtime-bootstrap.md). This community command
does not issue, replace or sign either artifact.
