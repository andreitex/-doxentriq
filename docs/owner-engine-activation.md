# Engine activation on a prepared lab VM

This is an internal stage of the [offline engine installer](../scripts/owner_engine_install.py).
IT operators should use that installer from a trusted root-owned checkout.
It handles the approved manifest, installation lock, exact hashes, progress
records and file placement. Running the [activation script](../scripts/owner-engine-activate.sh)
directly skips those checks.

The community preview uses an independently trusted bundle digest. It does
not require a personal signing key. A matching digest establishes which
bytes were used. A qualified runtime, vulnerability review and an actual
sandbox workload test remain separate requirements for production use.

## Before installation

Use a dedicated Debian or Rocky Linux VM with the
[prerequisites](owner-prerequisites.md) installed and
[encrypted storage](owner-storage.md) reporting **ready**. Keep the
original source checkout available. Run with swap disabled and resolve any
swap entries in the boot configuration separately. The installer leaves
swap settings, SELinux enforcement and AppArmor policy in place. Rocky
requires enforcing SELinux.

## Rocky Linux workload limit

Keep SELinux enforcing on Rocky 9 and 10. The pinned gVisor build rejects
Docker's SELinux labels. Following the [gVisor FAQ](https://gvisor.dev/docs/user_guide/faq/),
the private data service runner adds `--security-opt=label=disable` to
the three approved gVisor containers for MySQL, Redis and RabbitMQ.
These containers lose SELinux label confinement, including per-container
category separation. Review that trade-off before approving the engine.
If your security requirements mandate labels for every container, stop
before approving this setup.

The exception does not change host enforcement, Docker defaults, native
containers, generated application launchers or other Compose services.
Those other launchers still need their own Rocky compatibility checks.
Debian with active SELinux remains blocked. Never apply the option to
the daemon or replace gVisor with the native runtime.

An installer component preparing to start services must call
`owner_engine_install.require_service_runtime(host)` with the trusted
`Installer` instance while holding the engine lock. The check repeats
engine verification and reads security options through the local Docker
socket on eligible hosts. It requires the built-in seccomp profile. On Rocky
it also requires host enforcement, Docker SELinux and the tested runsc
digest in the approved installation. The runner checks the actual runtime,
security options, empty process label and the expected reserved mount
label (`system_u:object_r:container_file_t:s0:c1022,c1023`). Missing or ambiguous
evidence blocks startup. The engine check
raises `Halt` on failure and returns no approval on success. A separate
sandbox test, image review and startup authorization are still required.

Keep the original installer with any existing encrypted installation.
The updated Docker setting, startup guard and review inputs change the
engine approval. Previously saved settings need their matching installer
or an explicitly reviewed migration.

## Dedicated VM checks

The installer refuses existing engine configuration, services, engine
storage, gVisor installations and an existing Docker group. A second
installation attempt after an interruption requires IT inspection.

## What changes

1. The installer checks the VM without applying settings. After approval,
   it adds startup conditions for Docker, the Docker socket and containerd.
   Startup stays blocked during file placement. A volatile trial permission
   allows the first startup. A persistent permission is created only after
   the outer installer verifies the engine and records completion.
2. The outer installer places 27 reviewed files under `/usr` and stores
   the runtime archive at `<encrypted mount>/engine-bundle/gvisor.tar.zstd`.
   Activation validates its SHA-512 digest and layout before installing
   gVisor under `/usr/local/bin`.
3. Activation creates an empty, locked system Docker group. Keep it empty.
   Membership gives broad control over the host. On SELinux hosts it
   installs the reviewed Docker deny policies, registers file contexts and
   restores labels. It also enables SELinux in Docker and checks the active
   daemon's security options. At boot the community storage guard checks
   enforcement and the Docker setting before starting the engine.
   Existing AppArmor profiles remain in effect.
4. Docker and containerd use their own directories on the encrypted mount.
   The installer writes their local configurations and registers gVisor
   with the systrap platform. It copies `storage-guard.sh` and `lib.sh`
   to `/etc/autosoft/engine/scripts` so early boot can check the mount
   independently of a later application checkout.
5. The system journal is copied to encrypted storage and bound at
   `/var/log/journal`. This hides any old journal files beneath that
   mount and leaves them on their original filesystem. Journald restarts.
   An active rsyslog service also restarts. New journal configuration
   sets a seven-day retention ceiling and a 2 GiB size limit. Heavy log
   traffic can shorten the available history.
6. A systemd mount provides a bounded 2 GiB temporary build directory
   owned by UID and GID 10001. Docker must wait for that mount. Both
   daemons and the Docker socket must wait for encrypted storage and its
   journal. Activation verifies the dependencies before opening the gate.
7. The installer enables and starts containerd and Docker. Docker can
   change host networking and firewall rules. Platform services and
   generated applications are outside this stage.

## Verification and interruptions

Use the outer installer's status operation after installation and after
a controlled reboot. Keep console access available during reboot testing.
The verification phase checks retained configuration, installed gVisor
bytes, guards, service state, effective storage and logging, runtime
registration and systemd cgroups. It checks daemon activity before
querying Docker to avoid waking a stopped service through its socket.
This verification neither installs files nor starts a sandbox workload.

An activation error before the gate opens leaves it closed. On a detected
failure during startup or live checks, the installer attempts to preserve
the readiness marker and stop the gated units. A power loss can interrupt
any of those steps. Preserve the host records, engine bundle, unit files
and data. Check `systemctl status docker.socket containerd docker` and
`journalctl -b -u docker -u containerd -u var-log-journal.mount` with IT.
Never create a readiness marker manually or remove a gate to restart a
partial install. Resolve storage failures first. This stage never formats
the volume or deletes an earlier installation.

## Developer checks

`python3 -I -B tests/test_owner_engine_activation.py` exercises the embedded
checks with temporary files and simulated host commands on Linux. It does
not install engine files, alter services, mount filesystems or modify
security policy.
