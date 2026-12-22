# Prepare a Doxentriq lab VM in one session

**Development preview for IT.** Use a disposable VM, a trusted root-owned
checkout and synthetic credentials. Both setup modes can start Docker and
containerd. They leave platform services stopped. There is no admin login
or app publishing yet. Keep real customer data off this VM.

**Keep SELinux enforcing on Rocky Linux.** Only the approved MySQL, Redis
and RabbitMQ containers use the [scoped gVisor exception](owner-engine-activation.md#rocky-linux-workload-limit).
They run without SELinux label confinement. Review the trade-off before
accepting the engine plan. This preview still stops before service startup.

## Check the VM before gathering credentials

Run this from the source directory. No root access, network or installation
files are needed beyond the script.

```sh
/bin/bash -p scripts/setup-vm.sh --check-host
```

| Exit code | Next step |
|---|---|
| 0 | This VM is a candidate for sandbox tests. Continue with the resource and package checks. |
| 3 | Workload checks are blocked. Verify host enforcement on Rocky or use the standard Debian security policy. |
| 1 | Check the OS, release metadata and CPU architecture before trying again. |

Both interactive modes repeat the check before requesting file paths.
On a blocked host they warn and allow preparation tests to continue.
The final live check still stops initialization. After engine installation,
IT can inspect [the runtime feature declaration](owner-engine-install.md)
without creating a workload.

## What to have ready

- Use a dedicated amd64 VM with Debian 12 or 13, Rocky Linux 9.4 or later
  in the 9 series, or Rocky Linux 10.1 or later in the 10 series.
  Allow at least 4 vCPU, 16 GiB RAM and space for the encrypted volume,
  system packages, lab files and filesystem overhead. Review the
  [host requirements](owner-prerequisites.md) and [storage choices](owner-storage.md).
- Get the [engine transport and target manifest](owner-engine-pack.md)
  and the [schema-4 platform bundle](owner-source.md). The source checkout
  alone is insufficient. Verify their provenance and review security findings
  first. No complete public set of approved images is available yet.
- Plan image delivery before starting. Step 3 uses an empty Docker client
  configuration. It cannot use the builder's registry login. If a download
  needs authentication, press Enter at the `FETCH IMAGES` prompt to cancel.
  Have IT deliver the exact approved images to the local engine through
  a controlled process, then rerun setup with the same inputs. Keep registry
  access restricted.
- Confirm the [monitoring profile](owner-source.md#choose-monitoring) with
  the builder. Core plans 14 services without Grafana. Full plans 15 with
  Grafana. The reviewed release fixes this choice before setup.
- Keep all inputs in separate protected root-owned local paths, outside the
  planned data directory. Bring the independently reviewed SHA-256 digests of
  the engine manifest and the platform bundle's `release.json`. Check the
  operating system target. Never approve a digest solely because it appeared
  alongside a download.
- Reserve an admin hostname outside the apps domain. Plan client DNS for
  the admin host, the portal at the apps domain, `auth.<apps-domain>` for
  identity and `*.<apps-domain>` for apps and previews. The wildcard does
  not cover the portal itself. Setup creates no DNS records.
- Reserve an unused private IPv4 range for app networks. Choose explicit
  per-job and monthly model spending limits.
  See [settings and credentials](owner-platform.md#save-the-installation-settings)
  for optional DNS, SSO, backup and notification inputs.

## Run preparation

Choose one mode in a private administrator terminal from the checkout.

| Command | Where it stops |
|---|---|
| `sudo /bin/bash -p scripts/setup-vm.sh --prepare` | After step 4, with settings sealed under the local host key. |
| `sudo /bin/bash -p scripts/setup-vm.sh --initialize` | After step 8, with private service files, initial storage and a read-only runtime check. |

**Steps 5, 6 and 7 each require approval.** Step 5 writes readable copies
of passwords and keys. To continue after `--prepare`, run `--initialize`
with the same checkout and inputs. See the status checks below.

Enter the tar path, manifest path, manifest digest, platform release directory
and release digest. Neither digest is a password. The installer checks the
two document hashes before requesting any host changes. It verifies the
actual payloads at their individual stages.

| Step | Review before you agree |
|---|---|
| 1. Host | The exact vendor package changes, then creation of a new preallocated LUKS2 volume. Keep the local key recoverable. |
| 2. Engine | Placement of privileged files, changes to startup, logging and networking, and startup of Docker and containerd. |
| 3. Release | Copying source to the encrypted volume, then downloading any missing images by digest. |
| 4. Settings | Check the services, ports and certificate names. Approval generates local certificates, passwords and keys. The installer seals them with your settings and may create a system host key. Enter credentials only at hidden prompts. |
| 5. [Service files](owner-platform.md#stage-private-service-inputs) | Review the destinations and owners, including database credentials, the Keycloak import, monitoring and gateway configuration. Type `STAGE INPUTS` to write the files. |
| 6. [Service storage](owner-platform.md#prepare-service-storage) | Review 19 directories for core or 20 for full, including the empty `registry/docker` folder, and the first Redis access file. Type `PREPARE DATA` to create them. |
| 7. [Broker storage](owner-platform.md#prepare-broker-storage) | Review the empty directories for app source, build artifacts and permissions. Check the existing 2 GiB temporary build mount. Type `PREPARE BROKER` to create the remaining directories and record the layout. |
| 8. Runtime check | The installer checks the engine and host security policy. A failure leaves the prepared files in place. No service starts. |

Press Enter at a confirmation to cancel. A refusal stops further steps. Earlier
completed changes remain in place. The command never attempts automatic
rollback, overwrite or a reboot.

Check that `servicePlan.identityAlias` matches `auth` beneath the apps
domain. The planned alias points to the HTTPS gateway on the private
identity network. Setup does not change client DNS or prove that lookups
or login work. IT can separately [export the public installation CA](owner-platform.md#export-the-public-ca-for-private-https)
for private HTTPS.

## Check the VM after an interruption

```sh
sudo /bin/bash -p scripts/setup-vm.sh --status "${PIN:?Set the reviewed release digest}"
```

On a fresh VM the first check covers capacity and prerequisite packages.
Once `/etc/autosoft` exists it checks encrypted storage instead. Review
capacity and OS packages separately on a prepared VM. The prerequisite
script is for fresh hosts only. If storage is ready, setup checks the engine.
Supply the digest to continue through release, local image and settings checks.

Exit 3 means preparation is incomplete, the full check needs a digest,
or the host cannot run workloads under its current security policy.
Exit 2 means cancellation. With exit 1, keep all recorded files
and inspect the reported issue. A successful status covers the release
and settings. Repeat the [live service preflight](owner-platform.md)
separately. `settings-saved` can appear after either mode. To confirm the first seven
steps, check that `serviceInputsVerified`, `serviceDataVerified` and
`brokerStorageVerified` are all true. Step 6 reports `data-prepared`.
Step 7 reports `broker-prepared`. Before the first startup, a rerun verifies
the empty workspace and reports `brokerStorageChanged` as false. If setup
finds partial records or a populated workspace, stop and preserve the volume
for IT review. Never empty the directories to make a check pass.
Verify that the reported CA fingerprint is unchanged on reruns.
The [service credential count](owner-platform.md#service-credentials)
should stay at 24 for core or 25 for full. There is no login yet.
The [certificate checks](owner-platform.md#local-certificates) cover the private
installation identities. Live provider access, security acceptance and service health are
separate checks.

Keep the same checkout and inputs for a rerun. Use the instructions for
[storage recovery](owner-storage.md), [engine recovery](owner-engine-install.md)
or [download recovery](owner-platform.md) if a stage requires attention.
Never remove protected state to force a fresh run on a used VM. An
unconfirmed activation requires IT inspection. The local unlock and system
keys cannot protect against theft of the complete VM.

## Step 8 and next steps

The installer runs the [read-only runtime preflight](owner-platform.md#check-the-runtime-before-any-first-start)
using the reviewed release digest. Look for `service-preflight`. A successful result does not make the portal
available. If the check reports an incompatible security policy, stop there.
Keep SELinux, AppArmor and the sandbox enabled.
