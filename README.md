# Doxentriq

Build and improve applications by describing what you need in chat. An IT
operator installs and maintains one instance for an organization. Administrators
then use the website to request changes, review previews, invite app users and
approve releases.

**Development preview â€” not yet ready for independent customer installation.**
The full installer, operating-system matrix and end-to-end recovery acceptance
remain unfinished. A running trial does not establish those results. Read
[installation readiness](docs/installation-readiness.md) before deployment and
[release requirements](RELEASING.md) before distributing source or images.
The project is licensed under [Apache-2.0](LICENSE). The public source destination
is [andreitex/-doxentriq](https://github.com/andreitex/-doxentriq).
The [public secret audit](docs/public-security-audit.md) records its exact
history, artifact and credential-comparison coverage. The
[website claims review](docs/website-audit.md) distinguishes implemented controls
from remaining installation and recovery acceptance.

## Everyday administration

1. Describe the app or improvement: who uses it, what they need to do and who may view or change information.
2. Answer business questions. The system selects technical approaches and configured models within spending limits.
3. Follow recorded progress and test results, then try the preview.
4. Review the proposed changes and approve the exact release to publish it.
5. Set app roles, invite users and request the next improvement through chat.

The [administrator guide](docs/admin-guide.md) explains these tasks, connections,
directory listings, errors and rollback. Platform administration and app accounts
have separate permissions. Listing an app does not remove sign-in requirements.
Passwords and API keys belong in protected forms, never chat.

## Repository components

| Area | Implementation |
|---|---|
| Administration and app directory | React and TypeScript |
| Control API and durable workflows | Fastify, MySQL, RabbitMQ and Redis |
| Identity | Keycloak, local accounts, TOTP and SSO integration code |
| App execution and packaging | Go broker, gVisor and private OCI registry |
| Templates | Node.js browser apps, APIs, workers, DMS and MCPs; Python integration support |
| Operations | Encrypted storage, telemetry, security scanning and backup/recovery tooling |

Implementation is not production acceptance. Major remaining gaps include the
complete reproducible installer, existing-database migration rehearsal and
compatible rollback, fresh security qualification, backup restoration and
first-time administrator usability validation. Several integrations need
provider-specific implementation or live qualification; see
[integration scope](docs/external-integrations.md).

## For IT operators

Deployment targets one amd64 Debian 12/13 or Rocky Linux 9/10 VM. The planned
minimum is 4 vCPU and 16 GiB RAM; the production recommendation is 8 vCPU and
32 GiB RAM. These are target configurations, not a completed support matrix.
IT handles DNS, certificates, encrypted storage, credentials, SSO, budgets and
recovery material. Routine application management belongs in the website.

IT can try the installation steps on a disposable VM without a personal
signing key. Review the [operating system prerequisites](docs/owner-prerequisites.md),
then follow the [encrypted storage guide](docs/owner-storage.md). For reviewed
builds, [source staging](docs/owner-source.md) checks an independently recorded
release digest. The [offline engine verifier](docs/owner-engine.md) checks the
engine bundle and gVisor against a separately reviewed manifest. IT can
[assemble a reviewed bundle](docs/owner-engine-pack.md),
[install or recover the lab engine](docs/owner-engine-install.md),
[stage the release and review downloads](docs/owner-platform.md),
[save encrypted setup settings](docs/owner-platform.md#save-the-installation-settings),
[check platform images](docs/owner-images.md) and
[test maintenance tools offline](docs/owner-tool-check.md). The source checkout does
not include prebuilt binaries or a fully qualified set of platform images.
Keep the operating system vendor's package verification enabled.

[Community builds](docs/owner-source.md#choose-monitoring) default to **core**
monitoring with OpenTelemetry, Prometheus and Loki. IT can request **full**
monitoring with Grafana when building the release. Both profiles require
current security checks for every included image.

On a dedicated test VM with a trusted root-owned checkout, IT can use the
[guided setup](docs/setup-vm.md) to review the available steps in a single
session. It requires a reviewed engine tar, an engine manifest, a platform
bundle and the two independent document digests. Use test credentials only.

Before collecting inputs, run `/bin/bash -p scripts/setup-vm.sh --check-host`.
This offline check reads the OS identity and checks for SELinux without
installing software. Exit code 3 means workload testing is blocked.
Rocky requires enforcing SELinux and a [scoped gVisor exception](docs/owner-engine-activation.md#rocky-linux-workload-limit).

Choose `--prepare` for four stages ending with sealed settings. Choose
`--initialize` for all eight stages. The three additional reviews cover
[readable passwords and keys](docs/owner-platform.md#stage-private-service-inputs),
[initial service storage](docs/owner-platform.md#prepare-service-storage)
and [storage for the deployment broker](docs/owner-platform.md#prepare-broker-storage).
The final review also checks the existing temporary build mount.
Step 8 checks the runtime without starting services. On Rocky, the
private service runner omits SELinux labels only for the approved gVisor
containers running MySQL, Redis and RabbitMQ. Those containers lose the
extra protection of SELinux labels. Host and Docker enforcement stay on.

```sh
sudo /bin/bash -p scripts/setup-vm.sh --initialize
```

This prepares monitoring and gateway configuration and checks the planned
private identity hostname. Neither command starts the platform or provides
a login. Live DNS, HTTPS routing and service health still need verification.

For just the prerequisites and encrypted storage, run these commands instead.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --guided
sudo /bin/bash -p scripts/prepare-vm.sh --status
```

Use the [reboot report](docs/owner-storage-report.md) to compare the
volume, boot records and quota enforcement after a restart.

The company installer still requires its own [trusted bootstrap](docs/bootstrap-authentication.md).
Inspect the available commands without installing anything.

```sh
bash scripts/install.sh --help
bash scripts/autosoft.sh --help
bash -p scripts/owner-prerequisites.sh --help
```

Use a disposable VM for installation development and preserve existing trial
data. One VM provides no high availability. A VM-local unlock key does not protect
against theft of the complete VM. Off-VM recovery requires separately configured
backups and exported recovery material.

## Local development

Node.js 24 LTS is the production target; Node 22.19 or newer runs the local
development interface. Use the checked-in lock:

```sh
npm ci
AUTH_MODE=development PUBLIC_ORIGIN=http://127.0.0.1:5173 npm run dev
```

For PowerShell, set the variables before starting the API:

```powershell
$env:AUTH_MODE = 'development'
$env:PUBLIC_ORIGIN = 'http://127.0.0.1:5173'
npm run dev
```

In another terminal run `npm run dev:ui`, then open
`http://127.0.0.1:5173`. Development authentication accepts loopback clients only.
This setup does not install sandbox infrastructure or configure model providers.
Requests pause with setup guidance when a required service is absent.

```sh
npm run typecheck
npm test
npm run build
cd services/runtime
go test ./...
go vet ./...
```

The Go toolchain is declared in `services/runtime/go.mod`. Local tests use
injected providers and do not require paid model calls. Installation, storage
and recovery acceptance requires the separately documented Linux VM environment.

## Contributing and release status

Read [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and
[RELEASING](RELEASING.md). Keep customer installations, credentials, private test
receipts and generated business applications out of public commits. The source
checker reports potential disclosures without printing matching secrets.
Historical engineering evidence is retained separately from the publication
candidate. Source publication and production readiness have separate release
checks. See [third-party licensing](docs/third-party-licenses.md) before
distributing compiled bundles, containers or dependency source.
