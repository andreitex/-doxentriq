# Prepare a release on the lab VM

This step is for IT. It copies a reviewed community release to the encrypted
volume and checks the images needed by services and application templates.
The [setup wizard](setup-vm.md) offers four stages with `--prepare`, ending
with encrypted settings. `--initialize` adds three separately approved stages
for readable service files, initial service storage and the deployment
broker workspace. Step 8 checks the runtime without starting services.
The individual commands below support the same reviews.
Platform startup, account creation, migrations and web access remain
unfinished.

**Current limit.** The source preview does not include an approved image
set. A test bundle can exercise this step on a disposable VM. Do not start
a customer installation with the lab images.

## Before you start

1. Check [encrypted storage](owner-storage.md) and the [engine](owner-engine-install.md).
   The engine status must say `running`. Use the same trusted, protected
   installer directory and system administrator terminal.
2. Follow [source preparation](owner-source.md) to obtain the unsigned
   schema-4 bundle and an independently reviewed SHA-256 for `release.json`.
   Confirm that the release and installer use the same Compose file.
3. Put the bundle in a separate protected directory. Keep the staging area
   empty on the first run. Never replace an existing installation. Check
   that the encrypted volume can fit all expanded images and the release.
   The command checks for at least 1 GiB of spare space before each pull.
   A single pull can consume more than this.
4. Use only registries you have reviewed. This step uses the protected,
   empty Docker client configuration. If access requires credentials, stop
   and arrange delivery of the exact approved images separately. Keep secrets
   out of commands, URLs and chat.

## Review and prepare

From the trusted checkout, set `BUNDLE` to the absolute directory path and
`PIN` to the independently reviewed 64-character digest.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform guided \
  --release "${BUNDLE:?Set the release path}" --release-sha256 "${PIN:?Set the release digest}"
```

- **Copy files.** Review the installation, revision, size and destination.
  Type `STAGE SOURCE` to create the private copy. Press Enter to leave it untouched.
- **Download images.** Review every registry and immutable digest. Type
  `FETCH IMAGES` to allow the engine to contact those registries and store the
  missing Linux amd64 images. Press Enter to keep the verified source without
  downloading. Previously completed downloads remain on disk.

Check the displayed [monitoring profile](owner-source.md#choose-monitoring)
against the release you approved. Core omits Grafana. Full includes it and
requires its own successful scan. A missing image cannot change that choice.
The core gateway configuration denies `/telemetry/grafana*` with HTTP 403.
Core preparation refuses existing Grafana storage. Preserve any such state
for IT review. This step does not activate the gateway.

Each decision lasts up to 15 minutes. A fresh review is required for a later
attempt. A download already in progress can finish after the review expires.
Received source files are treated as data throughout this step.

## After an interruption

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform status --release-sha256 "${PIN:?Set the release digest}"
```

| Result | Exit | Next step |
|---|---:|---|
| `no-source` | 3 | Run the guided command with the approved bundle. |
| `missing-images` | 3 | Check disk space and registry access. Repeat the guided command with the same digest. |
| `cancelled` | 2 | Run status to see which earlier steps completed. |
| `blocked` | 1 | Preserve all files. Check the original digest, source, storage, engine and image identities with IT. |
| `inventory-verified` | 0 | Check security reports and [offline maintenance tools](owner-tool-check.md). |

The status check reads the staged release and the local engine. A rerun
verifies the existing source against the digest and skips images already
verified. It cannot replace a different release or repair a partial source
copy. Never clear a conflict by deleting existing customer data. A verified
inventory is one prerequisite for the [remaining installation checks](installation-readiness.md).

## Save the installation settings

Use a private terminal on a disposable VM with synthetic credentials only.
Keep screen recording and terminal input logging off. Do not paste credentials
into a shell, a chat message or a visible prompt. Start after the platform
status reports `inventory-verified`.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform configure \
  --release-sha256 "${PIN:?Set the release digest}"
```

1. Provide separate HTTPS hostnames for administration and the app portal
   on port 443. Keep the administration site outside the apps domain.
   The identity site uses the reserved name `auth` beneath that domain.
   Use an admin hostname of at most 64 characters with the private CA.
2. Select a private CA or DNS validation using Route53, Google Cloud DNS
   or WHM. For Google, supply the service account as compact JSON on one
   line of at most 3,900 ASCII bytes. Each DNS credential prompt is hidden.
3. Choose optional Microsoft or Google login. This choice grants no
   administrator rights or access to directory APIs.
4. Enter explicit per-job and monthly spending limits in US dollars. Use
   positive decimal amounts, with the monthly amount at least as large as
   the job limit. Enter the schedule timezone and an unused private IPv4
   network reserved for apps. The installer checks host interfaces and routes.
5. Optionally enter a separate mounted backup directory and an email
   recipient. The installer checks the mount locally. IT must verify that
   the destination is actually off the VM. For notifications provide an
   SMTP server supporting STARTTLS and a sender address.
6. Supply at least one test model key at a hidden prompt. Review the
   displayed settings and the names of supplied credentials.
7. Check the service plan before typing `SAVE SETTINGS`. Expect 14 services
   for core or 15 for full. Only the proxy should list external TCP ports
   80 and 443. Expect registry port 5000 on loopback. Press Enter to
   cancel. The review expires in 15 minutes.

The installer runs `docker compose config` with the reviewed template,
selected image pins and permitted settings. It checks service membership,
image references, published ports, internal networks, logging and Docker
socket mounts. It records the service list and hashes of the selected
template and resolved configuration in the encrypted record. The
`settings-status` command repeats this comparison. No containers are created by this check.

For both monitoring profiles the owner installer sets the container
user and group to `999:999` for Redis, `65534:65534` for Prometheus and
`10001:10001` for Loki. These match the staged private files and service
directories. The check rejects missing or changed account assignments
and unexpected overrides on other services. It leaves the shared Compose
template and host accounts unchanged. This check covers the plan only.
Live file access still needs verification.

Check `servicePlan.identityAlias` in the review. The private identity
network assigns the hostname `auth.<apps-domain>` to Caddy. Control and
worker use the same HTTPS issuer as the browser on port 443. Caddy is set
to forward identity traffic to Keycloak on port 8443. The review checks
all 11 bridge names and their service membership, including the two
non-internal networks, ingress and outbound. It rejects custom DNS
settings, host networking, extra aliases and replacement resolver files.

IT still needs to arrange browser DNS separately. The internal alias
does not create DNS records on the host or on client devices. Isolated
tests verified private issuer discovery over HTTPS. The complete admin
sign-in through the deployed gateway still needs a browser test.

### Package proxy

The dependency network connects the broker and package proxy. During
dependency installation a sandbox gets a verified private address for
`dependency-proxy`. The proxy permits only HTTP CONNECT to port 443 on
`registry.npmjs.org`, `pypi.org` and `files.pythonhosted.org`. The runtime
manifest must list each of the three names exactly once. Numeric addresses,
other hostnames, plain HTTP requests and other ports are refused. This
rule restricts tunnel destinations. It cannot verify the contents of
an encrypted tunnel. Package locks, integrity checks and security review
remain necessary.

If the manifest and proxy policy differ, stop and obtain a matching release.
Never add a host alias or grant the build direct outbound access to get
past a failed dependency download.

### Private registry

The community plan keeps port 5000 on loopback. It checks the registry
certificate paths, password file, disabled deletion and a five-second
window to finish requests at shutdown. Changing these settings changes
the reviewed service plan. Use the same installer and release to recheck
an existing installation. Do not delete the sealed settings to make a
different plan pass.

The [mirror check](owner-images.md#verify-a-private-mirror) is a building
block for activation. Preparing a VM does not push a layer or permanently
change host resolution for the registry.

Setup and settings checks also look for TCP listeners that may conflict
with ports 80 and 443 or the registry on `127.0.0.1:5000`. Ask IT to resolve
any conflict before retrying. These checks do not reserve ports or stop
services. Port availability must be checked again before startup.

The installer checks the host and image inventory again. It uses
[systemd-creds](https://manpages.debian.org/bookworm/systemd/systemd-creds.1.en.html)
to protect the complete record with the local host key. It may create
`/var/lib/systemd/credential.secret`. It publishes one root-only file named
`owner-configuration.cred` at the encrypted volume root and checks it by
decrypting it in memory. It never replaces an existing record. No model,
DNS, SSO or mail provider is contacted to validate the answers.

### Local certificates

The settings decision includes the internal service names and any private
HTTPS names. After approval, setup creates a local certificate authority
(CA), an application issuer and one certificate per listed internal service.
In self-signed mode it also creates the admin, portal, identity and wildcard
HTTPS certificate. With DNS validation the public certificate is still
pending. Setup leaves client trust stores unchanged.

The installer creates keys in a new root-only working directory on the
encrypted volume. It removes its temporary files on normal exit. If power
fails, a leftover `.enrollment-*` directory or incomplete service files
block setup and status. Preserve them for IT. Never attach them to a support
request. The installer seals the identities with the settings. Step 5
writes private keys for service use on the mounted volume. No private key
appears in the review.

Status checks the expected identities, distinct key pairs, trust chains,
names and remaining validity. The CA and issuer need at least 30 days,
and server certificates need at least seven. Compare the reported
`caSha256` with the original fingerprint. An unexpected change or expiring
certificate needs IT attention. This preview does not rotate existing keys
or install certificates in a running service. Earlier development records
without this configuration require their original installer. Do not remove
or overwrite them to bypass a verification failure.

### Export the public CA for private HTTPS

After `settings-saved`, record `certificates.caSha256` from the trusted VM
console. For self-signed HTTPS, run this from a private directory in the
same reviewed installer checkout. The command repeats the settings checks
and writes one public CA certificate to standard output. The shell refuses
to replace an existing file.

```sh
(
  umask 077
  set -C
  sudo /bin/bash -p scripts/prepare-vm.sh --platform export-ca \
    --release-sha256 "${PIN:?Set the release digest}" > doxentriq-ca.crt &&
  openssl x509 -in doxentriq-ca.crt -noout -fingerprint -sha256
)
```

Use the file only after both commands succeed. Compare the certificate
fingerprint with the original `caSha256`, ignoring colons and letter case.
Discard any failed or mismatched export. Redirection can leave an empty
file. Keep diagnostics separate from the certificate.

Distribute only the verified `doxentriq-ca.crt` through an approved channel.
Prefer client-specific trust for this installation, such as curl's
`--cacert` option after startup. Export changes no trust stores, reveals
no private keys and starts no services. DNS validation uses a public
certificate and does not permit exporting the internal CA for clients.

### Service credentials

On approval, the installer generates the initial local owner password
and service credentials in memory. It stores them alongside the settings
and certificates in one host-encrypted file. The field
`sealedServiceCredentials` counts 24 primary values in core. Full adds
one Grafana password. The count excludes TLS keys, provider credentials
and shared copies. These values stay private. No accounts are created
or credentials delivered in this step.

On a rerun the installer validates the existing set. It refuses to generate
replacements when it finds a damaged, incomplete or incompatible record.
Keep the original installer and host key with each lab installation.
Use the matching installer to recheck version 2 or 3 settings. New installations
write version 4. There is no automatic conversion of earlier records.
The installer uses the host's `htpasswd` utility to generate and verify one bcrypt
entry for the private registry. It seals the entry alongside the original login.
Staging later writes both to their respective service files. Status checks
the stored entry against the original password without replacing it.

### Stage private service inputs

This is step 5 of `--initialize`. Use synthetic credentials on a dedicated
lab VM. To run it separately after `--prepare`, use the same installer and
release that saved the settings.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform stage-inputs \
  --release-sha256 "${PIN:?Set the release digest}"
```

Check the installation ID, release, encrypted root and proposed file owners.
Press Enter to cancel. Typing `STAGE INPUTS` creates the listed files inside
the encrypted volume. These are **readable credentials on the mounted VM**.
The host administrator and intended service identities can access them.
Keep the volume private. Never include these directories in support bundles.

| Location under the encrypted volume | Contents |
|---|---|
| `config` | Installation settings, reviewed model, image, runtime and mirror files, MySQL first-start SQL and keyring settings, Redis access rules, RabbitMQ definitions and the Keycloak import and startup script. Also includes the gateway, monitoring, dependency proxy and initial empty filesystem source catalog. |
| `secrets` | Original credentials, scoped service copies, MySQL clients, Redis and RabbitMQ addresses with passwords, registry logins and password verifier, and optional connection settings |
| `tls` | Original CA and service identities. Each service also receives the public CA certificate. Its signing key stays in the root directory. |
| `public-tls` | Private HTTPS certificate and key for self-signed mode. DNS mode leaves the directory empty. |
| `owner-inputs.intent.json` and `owner-inputs.ready` | Approved layout bound to the sealed file and the completion check |

The installer compares the release's `models/catalog.json` with the one in
the trusted checkout. It requires a price review within 31 days and a key
for at least one provider with a qualified strong model. Review the VM clock
and release before staging. Never adjust a review date to bypass this check.
No key is sent to a provider. The catalog check cannot confirm account access.

After success, look for `inputs-staged` and `serviceInputsVerified`.

The initial gateway file `config/caddy.json` defines the admin, identity
and portal routes and a fallback for unpublished apps. Staging checks the
reviewed OpenTelemetry, Prometheus, Loki and dependency proxy templates.
Full adds Grafana data sources using the installation CA certificate and a
gateway route that checks the platform login. These files
have no effect on traffic or telemetry until services run.

Rerunning the step or checking settings verifies the file contents, owners
and permissions against the same sealed record. No replacements are created.
An expired catalog remains readable for recovery. Check `modelCatalog.current`
separately before deployment. The runtime also checks freshness before spending.
If power fails before the completion check or any verification fails,
preserve the entire volume and system host key for IT inspection. Do not
delete the intent or manufacture a completion file. There is no automatic
repair of partial input trees in this preview.

The installer derives the client files and [RabbitMQ password hashes](https://www.rabbitmq.com/docs/passwords)
from the original sealed record. The local MySQL root client uses a socket.
The backup client requires TLS and checks the MySQL server identity.
Treat the registry client file as a password even though its login is encoded.
Keep the registry password verifier private as well. The Keycloak import
contains the temporary local owner password, client secrets and any configured
SSO credentials. Use the import only for initial setup on empty storage.
Use literal OAuth secrets without `${`. Keycloak can resolve
[environment placeholders](https://www.keycloak.org/server/importExport)
during import, so the installer refuses that sequence.
Never reimport it to repair an existing account or include it in support logs.
Staging does not start Keycloak or create the account.
The installer checks the MySQL, Redis and RabbitMQ configuration files in the
release against the exact bytes reviewed for this version of the installer.
A change or missing file stops staging. Preserve the existing configuration
and check that the release and installer belong together.

The MySQL initialization file contains **readable service passwords**. It is
for an empty database only. Staging never runs the SQL. Never replay it to
repair a failed startup. MySQL may have applied only some of the statements.
Keep the original data directory, keyring and configuration together for recovery.
The [database grants](https://dev.mysql.com/doc/refman/8.4/en/grant.html)
assume MySQL 8.4 with partial revokes disabled. Review this before upgrading.

The initial [Redis access rules](https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/)
restrict the platform to its own cache and event channel. The initial file
under `config/redis` is a template for an empty Redis data directory.
The active copy later holds application-specific rules. Never replace
an active copy with the template.

Do not run the legacy renderer or Compose over this directory. Staging
does not issue public certificates, authenticate to the registry, create
accounts, print an owner password or start services.

### Prepare service storage

This is step 6 of `--initialize`. Run it only on a fresh lab installation
after `inputs-staged`. To run it separately, use the same reviewed digest.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform prepare-data \
  --release-sha256 "${PIN:?Set the release digest}"
```

Review the paths, owners and modes. Expect 19 service directories for core
or 20 for full, plus `redis/users.acl`. Press Enter to cancel. Typing
`PREPARE DATA` creates the directories inside the encrypted volume and
copies the verified Redis access rules to the new data directory once.
The count includes `registry/docker`, an empty directory inside the private
registry folder. Both directories belong to root with mode `0700`. Setup
records their identities and rejects any unexpected content on a rerun.
The existing build mount stays unchanged. It does not initialize databases or start containers.

Look for `data-prepared`, `serviceDataVerified` and `serviceDirectories`.
The installer writes `owner-data.intent.json` before creating directories
and `owner-data.ready` after checking them. Before first startup, a rerun
checks the existing directories, permissions and Redis seed. If storage
is partial, replaced or populated, preserve it for IT review. Never delete
the records, empty a directory or reset a live Redis access file to retry.

### Prepare broker storage

This is step 7 of `--initialize`. The deployment broker manages application
source, build artifacts and permissions. After `data-prepared`, keep services
stopped and use the same release digest to review this step separately.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform prepare-broker \
  --release-sha256 "${PIN:?Set the release digest}"
```

Check the proposed paths and owners. Press Enter to cancel and keep the
previous steps. Type `PREPARE BROKER` to approve this layout for the current
boot. The proposal expires after 15 minutes.

- The installer checks the existing empty `runtime/builds` mount. It must
  be a 2 GiB `tmpfs` owned by `10001:10001` with mode `0700`. Setup leaves
  this temporary workspace mounted and does not recreate it.
- It creates 27 other empty directories under `runtime`, including
  `repository` and `artifacts`, with the same owner and mode. It also
  creates a separate root-only `runtime/storage` directory.
- It writes `owner-broker.intent.json` before placement. The protected
  `config/runtime-layout` directory holds `intent.json`, `layout.json` and
  `confirmed.json`. Once the service files, initial data and new layout
  pass verification, the installer writes `owner-broker.ready`.

Look for `broker-prepared` and `brokerStorageVerified` set to true.
`brokerDirectories` counts 28 paths, including the build mount.
`brokerStorageChanged` is true on first placement. Before first startup,
rerunning the command checks the approved layout and reports false for
that field. After a reboot, the temporary mount may have a new identity.
The installer checks its size, type, mount options, ownership and emptiness.
It also checks the recorded identities of the permanent directories.

If setup stops partway through placement or finds changed records, replaced
directories or existing content, preserve the volume and all records for
IT review. Never clear a directory, delete a marker or repeat initialization
on a live system. This step starts no services, assigns no disk quotas and
does not establish backup readiness.

### Recheck saved settings

After an interruption or reboot, run the following command using the same
installer and release.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform settings-status \
  --release-sha256 "${PIN:?Set the release digest}"
```

| Result from settings or initialization commands | Next step |
|---|---|
| `settings-missing` | Run configuration again. A system host key may already exist. |
| `settings-saved` | Check the scope below to identify the last verified stage. Keep services stopped. |
| `inputs-missing` | Steps 6 and 7 need the reviewed files from step 5. Run `stage-inputs` first. |
| `data-missing` | Step 7 needs verified service storage. Run `prepare-data` first. |
| `cancelled` | The declined stage made no changes. Earlier steps stay in place. |
| `blocked` | Preserve all existing files. Check the original installer, release digest, encrypted volume, system host key, engine and Compose version with IT. |

The status command reports `settings-saved` for all four scopes.

| Scope | Last verified stage |
|---|---|
| `OWNER_SETTINGS_ONLY` | 4. Sealed settings |
| `OWNER_STAGE_INPUTS` | 5. Readable service files, with `serviceInputsVerified` true |
| `OWNER_DATA_PREPARATION` | 6. Initial storage, with `serviceInputsVerified` and `serviceDataVerified` true |
| `OWNER_BROKER_PREPARATION` | 7. Empty broker workspace, with `serviceInputsVerified`, `serviceDataVerified` and `brokerStorageVerified` true |

Keep the system host key and machine identity recoverable separately from the
volume. Losing them can prevent decryption. Theft of the complete VM can
expose local keys and data. A saved record is a setup input only. These
commands do not provision users, validate live provider access, test backups
or authorize a release.

## Check the runtime before any first start

Step 8 of `--initialize` runs this check automatically. To repeat the check
after preparing the broker, use the same protected installer checkout
with the same release digest.

~~~sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform service-check \
  --release-sha256 "${PIN:?Set the release digest}"
~~~

The check reads the prepared settings, service storage, broker workspace,
host policy and live engine security configuration under the installation
lock. It does not create containers or initialize databases.

| Result | Next step for IT |
|---|---|
| `service-preflight` | The host passed this check. Leave the services stopped until the image set and workload checks are complete. |
| `settings-missing` | Finish the preparation wizard using the approved release. |
| `blocked` | Preserve the volume. On Rocky verify host enforcement, Docker SELinux and the approved runsc build. Review the [scoped exception](owner-engine-activation.md#rocky-linux-workload-limit). |

The initial check is only for unused storage. If you see a transfer or
private service record, keep the original containers, encrypted volume,
installation files and system key. Do not remove records or rerun database
initialization. An incomplete start can leave real data even if the portal
never opened.

### Check scan coverage before startup

After image staging, IT can check a scan delivery without downloading
images or starting services. Obtain the flat data service evidence directory
and its independently reviewed SHA-256 from the scanner operator. Keep
the directory and its parent private to root (mode 0700) on the same
mount. Use mode 0600 for the report files. The directory must contain
exactly the 14 files produced by the offline verifier's `prepare` function.
The reviewed digest covers the names and bytes of the entire set.

After step 7, check the prepared files, runtime and scan together with this
read-only command. It stops at the first failed check. An incomplete scan,
an incompatible host or a pending activation returns exit code 3. Even
when the runtime and package checks pass, the remaining startup checks
are pending in this preview. No login becomes available.

```sh
sudo /bin/bash -p scripts/setup-vm.sh --check-activation \
  "${PIN:?Set the reviewed release digest}" "${REPORTS:?Supply the absolute report directory}" \
  "${SCAN_PIN:?Set the reviewed evidence digest}"
```

For just the package report after image staging, use the lower-level command.

```sh
sudo /bin/bash -p scripts/prepare-vm.sh --platform scan-status \
  --release-sha256 "${PIN:?Set the reviewed release digest}" \
  --evidence "${REPORTS:?Supply the absolute report directory}" \
  --evidence-sha256 "${SCAN_PIN:?Set the reviewed evidence digest}"
```

| Result | Next step |
|---|---|
| `coverage-incomplete` (3) | Check the listed packages, OS lifecycle or advisory feed. Obtain a corrected scan. |
| `blocked` (1) | Verify the staged release, local image identities, file permissions, report digest and freshness. Preserve storage. |
| `packages-checked` (0) | The three data service package checks passed. Continue the separate review of native software, provenance and configuration. |

This command reports package coverage only. All three outcomes leave
startup and production authorization off. A successful check is not a
reusable approval.

### Internal data service checks

The internal runner checks the three private data services in order. It
reviews the Linux amd64 image manifests and configurations, the local
Docker daemon and the three private networks. An image inventory match
alone cannot authorize startup. A missing descriptor, ambiguous reference
or different image configuration stops the review.

The caller must hold the installer lock and verify current security
evidence and the approved release. The review does not start containers.
Initialization needs the exact reviewed plan, valid for 15 minutes on
the same boot. After each start the runner requires an authenticated
readiness check and confirms the expected network membership. These
checks run before any broker or application can join the networks.

On failure the runner attempts to stop the services it tried to start,
in reverse order. A timeout can leave the actual state uncertain. Preserve
the encrypted disk, service records and containers. Have IT confirm their
state before any recovery attempt. Recovery uses the original container
IDs and data. Never initialize replacement storage over the originals.

Before resuming, the runner verifies that the Redis append-only directory
and RabbitMQ node directory still match the original records. It checks
the current Redis manifest and referenced log files, and rejects an empty
RabbitMQ node directory. These checks cannot detect every missing message
or corrupt database. A backup still needs an independent restore test.
Older startup records without the required directory evidence need an IT
review. Keep them intact.

The internal `checked_services` entry point verifies the staged release,
checks its image lock against a separate offline scan and binds the release
and evidence digests to the review. A new boot requires a fresh check of the
same installation. Checked starts retain the exact approved document and
bind its digest to each container record and the readiness record. A new
scan can verify the same release after reboot without rewriting that
approval. Missing service packages, incomplete package comparisons
or an unknown OS lifecycle stop this path. An inventory-only lab result can
explain these gaps but grants no permission to start services.

The internal `owner_service_installation.checked_action` adapter checks
the sealed inputs, original directory identities, stopped registry
contents and completed storage receipts before using `checked_services`.
It accepts changes inside the original data directories as the recorded
services start. This is limited to the first three services, before the
broker or any application changes access rules. A changed Redis access
file needs a separate review. The adapter does not install a boot unit.

| Service | What proves readiness |
|---|---|
| MySQL | An authenticated platform connection with server identity verification, a TLS session and read-only checks of encryption, keyring and account policy. |
| Redis | A verified TLS connection that refuses an anonymous request, accepts an authenticated ping and reports only the built-in Vector Sets module with the expected version and options. |
| RabbitMQ | A verified TLS connection and AMQP authentication on the platform virtual host. The probe creates no queues or messages. |

The probes allow up to five minutes per service. They retry while waiting
for a listener. An authentication failure stops the check. Passwords stay
out of command arguments and diagnostics.

The Redis launcher sets a private file creation mask and executes the
server as UID and GID 999 using the fixed configuration. This avoids
the image entrypoint's automatic loading of optional modules. Startup
and cold recovery check the launcher and the module list. These checks
do not remove bundled files or exempt them from image scans. If an
older test container has a different launcher, preserve it and its data
for a reviewed migration. Do not initialize a second copy in place.

This interface is for installation testing. The public wizard stops at
preparation. Complete security coverage, the approved private registry
handoff and automatic startup of the remaining components are still pending.

### Before enabling app creation

New installations give the Keycloak service accounts used for provisioning
and directory checks the [admin API scope](https://www.keycloak.org/docs/latest/upgrading/).
The browser client must have no such assignment, even as an optional scope.
If an existing installation fails this check, leave the realm in place.
IT should review the named client, its scopes and its assigned roles.
Reimporting the realm could affect the owner's login.

New Redis app accounts can use GET, SET (including expiry), DEL, PUBLISH,
SUBSCRIBE and UNSUBSCRIBE within their own key and channel prefixes. They
can also use PING, HELLO, QUIT and the CLIENT SETNAME and SETINFO commands.
Use a client that does not require INFO for startup. Key discovery and
pattern subscriptions are excluded. Existing accounts need a separately
reviewed permissions update.

The deployment broker records a pending change before changing Redis.
A confirmed command and save are needed to mark it complete. If an update
is interrupted, preserve the encrypted resource records, Redis data and
the installation key. Stop app provisioning while IT checks the outcome.
Do not retry the grant, remove pending records or rebuild the permissions
file from its current contents.

The recovery library can check additive permissions against an independent
inventory of completed grants. It requires the original setup records and
a root-owned receipt for every addition. If the inventory is unavailable,
only an unchanged initial file with no later receipts is accepted.
Existing grant changes, removals and ambiguous saves require separate IT
review. Keep app creation disabled until the trusted broker-to-host
handoff is connected and tested in the installation wizard.

### What to preserve after an interrupted service test

The private runner binds the approved image digests, the three internal
network IDs and the existing storage. Before starting each service it
records the exact stopped container ID in a root-only file on the volume.
It verifies the ID and configuration again before starting. On a reported
failure it attempts to stop every service it tried to start, in reverse
order. A host crash can prevent that cleanup. If a stop cannot be
confirmed, isolate the VM and contact IT. Keep all service records,
including incomplete ones, the container state and the original volume.
Never recreate a database or clear its directory to make the check pass.

During installation RabbitMQ accepts password authentication on the TLS
listener. Anonymous negotiation is excluded. Treat any other advertised
mechanism as an installation failure. Preserve existing volumes and
configuration for a reviewed upgrade if they used the older defaults.

Restart checks currently require the original Redis permission file.
Provisioning an application changes that file. Keep app provisioning
disabled on these test installations until permission updates can be
verified during recovery.
