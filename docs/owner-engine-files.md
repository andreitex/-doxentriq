# Placing verified engine files on a fresh VM

[The file placement module](../scripts/owner_engine_files.py) is an internal
part of VM installation. It writes the engine binaries, service definitions,
support files and license material directly to their fixed system paths.
It also keeps the verified gVisor archive and any included test probe on
the encrypted volume. There is no standalone installation command in this
module. Use the [offline inspection tool](owner-engine.md) for a read-only
review.

## What changes

The operation creates the 27 approved files under `/usr`. Missing parent
directories are created with mode `0755`. The binaries use mode `0755`
and support files use `0644`. Existing files, including links, block this
step. Debian and Rocky use the same file layout. The operation does not
register packages with APT or DNF. IT must retain the approved manifest
for future inventory and maintenance.

The operation creates a private directory named `engine-bundle` immediately
under the encrypted mount. For the default layout this is
`/srv/doxentriq/engine-bundle`. It must be absent before installation. It
receives only `gvisor.tar.zstd` and, when included, `health.tar`. The
directory uses mode `0700` and both files use `0600`. All files and new
directories belong to `root:root`.

This step does not run bundled executables, unpack the inner archives,
configure SELinux or AppArmor, enable systemd units or start services.
The caller must keep the runtime startup gates closed until all later
configuration and verification steps succeed.

## Installer contract

Use trusted root-owned copies of the module and its sibling `owner_engine.py`.
The module compiles the sibling source directly. Use Linux Python 3.11 or
newer in isolated mode with bytecode writes disabled. Reserve enough memory
to retain the bounded tar bytes while reviewing the compressed runtime.

The installer must verify the approved manifest digest independently,
match the target VM and check the encrypted mount and storage identity.
It must also control the installation lock, show the proposed changes,
obtain approval and preserve progress across interruptions. This component
checks for a separate, private mounted filesystem below `/srv`. Only the
caller can establish that it is the intended encrypted volume.

| Python call | Behavior |
|---|---|
| `preflight(manifest)` | Checks the approved inventory and refuses any existing system file target. No writes. |
| `install(bundle_path, manifest, directory)` | Takes one immutable copy from a held file descriptor. Checks its digest and rescans the same descriptor against the entire approved manifest before creating files. |
| `installed(manifest, directory)` | Recalculates file hashes and checks paths, ownership, permissions, lengths, link counts and the private directory contents without starting services. |

Supply the trusted manifest dictionary and absolute paths. Each function
returns `None` on success and raises an exception on failure. Placement
uses exclusive creation through held parent directories, synchronizes new
files and directories, places service units last and verifies the finished
inventory. It cannot grant release approval or replace vulnerability checks.

## Interrupted placement

A failure can leave completed files, incomplete files or empty directories.
Keep the startup gates closed and preserve the original bundle, approval and
installation records. Use the read-only inventory check to investigate.
Never remove an existing system file just to get past the fresh-host check.
There is no automatic deletion, overwrite or rollback here.

## Development tests

On a disposable Linux test environment with trusted source, run
`sudo python3 -I -B tests/test_owner_engine_files.py`. Use `python3.12` on
Rocky 9. These tests use synthetic files and root-owned temporary directories
under `/run`. The positive tests simulate the separate mount. Another test
checks that the real mount guard rejects ordinary directories on the same
filesystem.
