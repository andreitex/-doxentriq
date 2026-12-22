# Runtime archive admission

Before extraction, `scripts/bootstrap.py validate-runtime-archive` accepts only
the existing exact gVisor layouts: two primary executables, or those executables
plus the five, six, or seven known sidecars. The nine-file layout includes
`runsc-netgofer`; it requires every earlier companion. Modern layouts also need
the single `gvisor-bin` directory entry.

The gate checks raw tar headers, complete payload lengths, zero padding and the
end of the decompressed stream. It rejects duplicate or unexpected paths, links,
devices, sparse files, PAX/GNU extension records, non-0755 modes, missing members,
concatenated archives and trailing nonzero data. Compressed input is limited to
128 MiB, each executable to 256 MiB, payloads to 512 MiB and total decoded bytes
to 512 MiB plus 128 KiB. Reads and decoder completion share a 60-second deadline;
failure kills and reaps the owned decompressor. No archive member is executed or
extracted by this check.

The inspection command checks structure only. During fresh installation, the
authenticated company phase also supplies `--install` and the approved SHA-512.
The runtime layout helper checks the compressed bytes while copying them to a
sealed memory file. It decodes that copy once and holds the bounded file
contents until the entire stream and decoder exit have passed. No external
tar command reopens the input.

The installer refuses existing runtime executables or a pre-existing
`gvisor-bin` directory. It creates each file exclusively, sets its mode to
0755, and applies and verifies the host's default labels when SELinux is
active. It checks every file again before invoking runtime registration.
If a step fails, preserve the files for IT inspection. Do not retry an
uncertain registration or remove pre-existing programs to force a rerun.

The independent installed-file verifier measures every executable against
the exact archive and returns the complete `runtimeBinaryPins` map through
the foundation record. Older supported layouts remain separate exact shapes.

Run the portable structural checks with:

```sh
python3 -I -B tests/test_runtime_archive_gate.py PortableTests
```

On Linux with `/usr/bin/zstd`, the decoder tests cover pipes, process cleanup,
truncation, the sealed input, placement conflicts and post-label changes.

```sh
python3 -I -B tests/test_runtime_archive_gate.py NativeDecoderTests
```

On 2026-12-01, the Rocky test VM passed 73 distinct component checks across two
bounded runs: 23 archive, 29 installed-identity, 18 render-hook and three
render-package checks. The first run passed the first 70; its package fixture
was missing a captured render template. A fresh three-case run included the
complete worker and entry template closure and passed. Both runs preserved the
observed 408-package host database and captured source bytes. The earlier WSL
attempt lacked zstd; its failure and the missing-template failure remain in the
test evidence. Linux CI now explicitly installs its zstd test dependency.

These are component tests with inert fixture payloads. They do not qualify a
runtime release, container isolation or a complete installation. The existing
installer obtains its archive from the fixed upstream release URL when optional
[company runtime delivery](company-runtime-artifacts.md) metadata is absent.
A company-built archive still needs actual qualification before installation;
the structure gate adds neither authority nor activation for an unfinished
candidate.
