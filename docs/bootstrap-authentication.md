# Authenticating the first Doxentriq installer programs

IT can use [verify-bootstrap.sh](../scripts/verify-bootstrap.sh) on an x86-64
Linux VM before Python or OpenSSL is installed. It authenticates and runs one
of two company-generated Bash programs. The runtime program can add the
approved prerequisites. The placement program copies the guided delivery.
The complete platform installer is still under development.

## Establish trust first

Obtain the launcher separately through your organization's trusted software
distribution channel. For example, an administrator can put a verified copy at
`/root/verify-bootstrap.sh` with owner `root:root` and permissions `0400`.
Trust the base OS, GNU utilities, Bash, procfs and the launcher's exact bytes
before using root. A source checkout or a downloaded SHA-256 file alone
cannot provide this assurance.

Your company release team must supply the **approved hashes** for this VM
independently of the candidate delivery. Ask for the current authorized
release and host profile. Do not copy hashes from the downloaded directory,
a local checksum of its files or this guide.

The existing [guided package producer](../deploy/installer/build-guided-private-package.py)
reports these fields. The release team reviews and approves them separately.

| IT variable | Producer output | Needed for |
|---|---|---|
| `RUNTIME_SHA` | `files["doxentriq-runtime-bootstrap.sh"].sha256` | Optional additive runtime package |
| `PLACER_SHA` | `placementFiles["doxentriq-place-guided.sh"].sha256` | Guided placement program |
| `RECEIPT_SHA` | `deliveryReceiptSha256` | Exact matching guided delivery |

Each value is 64 lowercase hexadecimal characters. Never put API keys,
private signing keys, passwords or recovery material in these variables.
The runtime and guided packages are produced separately. Only obtain the
guided package after the host has its final prerequisites and a matching
approved host profile.

## Prepare the VM

Use a quiet VM with a memory filesystem at `/run`. Stage the candidate
directories under a protected location outside `/opt/autosoft-company`.
These examples use `/root/runtime`, `/root/placement` and `/root/delivery`.
Use root ownership, directory permissions `0700` and file permissions `0400`.
A file must be regular and have one link. Parent directories must be root
owned without group or public write access. Use absolute paths without spaces,
links or traversal.

In a trusted Bash session define this convenience function. It runs the
independently verified launcher with a cleared environment. Bash's `-p`
option disables inherited shell startup hooks.

```sh
doxentriq_bootstrap() {
  sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C LANG=C HOME=/ TZ=UTC \
    /bin/bash --noprofile --norc -p /root/verify-bootstrap.sh "$@"
}
```

Set the variables above using the approved values from the release team.
Use only the commands for the phase you intend to run.

### If the VM requires the additive runtime

This phase currently targets a specifically approved Rocky Linux 10.3
installation. Follow the [runtime packet instructions](company-runtime-bootstrap.md)
to stage the vendor key and RPMs. Put `doxentriq-runtime-bootstrap.sh` in
`/root/runtime`. Inspect the saved journal first.

```sh
doxentriq_bootstrap --runtime-status /root/runtime "$RUNTIME_SHA"
```

The status command reads historical records. It cannot authorize a retry or
confirm current package state. If there is a previous attempt or the outcome is
unclear, preserve the records for reconciliation. Only for a fresh approved
transition, the following command can import the vendor key and add packages
to the live VM.

```sh
doxentriq_bootstrap --install-runtime /root/runtime "$RUNTIME_SHA"
```

Obtain a fresh prerequisite profile before the guided phase.

### Place the guided delivery

Put `doxentriq-place-guided.sh` in `/root/placement`. Keep the separate
[guided package](guided-private-installation.md) in `/root/delivery`,
including its `prerequisites` directory. First check the source and any
existing destination without changing them.

```sh
doxentriq_bootstrap --placement-status /root/placement "$PLACER_SHA" /root/delivery "$RECEIPT_SHA"
```

For a fresh destination use the placement command and then verify the result.

```sh
doxentriq_bootstrap --place /root/placement "$PLACER_SHA" /root/delivery "$RECEIPT_SHA"
doxentriq_bootstrap --placement-status /root/placement "$PLACER_SHA" /root/delivery "$RECEIPT_SHA"
```

The generated placer creates `/opt/autosoft-company` and its protected
subdirectories. A completed rerun checks the same source, destination and
receipt without replacing files. Keep the delivery at its original path.
Preserve incomplete or mismatched installations for IT review. Do not erase
files, change the approved hashes or repeat an uncertain package operation.
After successful placement, follow the [guided installation instructions](guided-private-installation.md)
for the remaining signed inputs and setup.

## Verification boundary

The launcher reads the selected entry through an open descriptor, compares
its identity and exact byte count, then hashes that captured copy. Limits
are 64 KiB for the runtime and 40 KiB for placement. It checks the program
role and the guided receipt binding. Bash runs the verified copy from a
pipe or an unlinked temporary file in memory. It never reopens the delivery
pathname for execution. No arbitrary arguments are forwarded.

The launcher relies on the operator's independently approved digests. It
does not authenticate itself, check release revocation, issue a catalog or
sign a release. The generated programs retain their own package, journal,
eligibility and signature controls.

For development tests on a disposable Linux host with root privileges and
mount and network namespace support, run the following from the source root.

```sh
sudo /usr/bin/python3 -I -B tests/test_verify_bootstrap.py
```

The integration fixture uses isolated filesystems for placement and runtime
status. It exercises an actual generated 13-file delivery, a repeat and a
tampered package. The runtime installation argument test uses an inert test
program. No host package transaction or service startup is exercised.
