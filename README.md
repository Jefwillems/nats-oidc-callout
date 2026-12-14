# Entra ID NATS auth callout

.NET 10 worker for **server-config (non-operator)** NATS auth callout. A small local
handler implements the callout exchange directly with `NATS.Client.Core`.
`NATS.Jwt` and `NATS.NKeys` provide JWT signature verification/signing and X25519
encryption; no custom cryptographic implementation or Synadia dependency is used.

The worker validates single-tenant Microsoft Entra ID **v2 access tokens** against
tenant-specific HTTPS OIDC discovery/signing keys. It checks RS256 signatures,
issuer, exact audience, tenant, version, expiry, not-before, and object ID. Signing
metadata is cached by IdentityModel and refreshed periodically/on unknown keys.
Invalid tokens, metadata failures, timeouts, and unmatched roles are denied.
Tokens and signing seeds are not logged by application code.

Matched app roles grant the union of their configured publish/subscribe subjects.
Role matching is case-sensitive. An empty permission direction explicitly denies
all subjects (an empty NATS allow list alone would mean unrestricted access).
Clients always enter one configured application account, never the isolated auth
account. NATS user JWT expiry is the earlier of access-token expiry and
`MaxSessionSeconds`; the server disconnects expired sessions.

## 1. Configure Entra

1. Register a **single-tenant API application** for NATS. Configure its access token
   version as 2 (`api.requestedAccessTokenVersion` in the application manifest).
2. Define app roles such as `Nats.Publisher` and `Nats.Subscriber`, with allowed
   member types appropriate to your clients. Assign these roles to users/groups
   or calling service principals. The token must contain a mapped `roles` value;
   scopes alone do not grant NATS permissions.
3. For daemon/client-credentials clients, add the **`idtyp` optional claim to access
   tokens** in the API app manifest. Application access tokens must contain
   `idtyp: app`. Delegated access tokens must contain a non-empty `scp` claim.
   This distinguishes supported access tokens from ID tokens.
4. Set `Entra:TenantId` to the directory GUID and `Entra:Audience` to the API's
   application/client GUID (the exact `aud` expected in its v2 access tokens).
   Do not use Microsoft Graph's audience or accept tokens for unrelated APIs.
5. Clients obtain access tokens using MSAL/Azure.Identity, normally requesting
   `api://<api-client-id>/.default` for client credentials, with assigned application
   permissions and admin consent. Token acquisition belongs to the client; this
   service does not need an Entra client secret.

Only public-cloud, single-tenant v2 tokens are supported. v1 tokens, ID tokens,
multi-tenant issuers, sovereign clouds, and group-to-role resolution are not supported.

## 2. Create NATS keys and configure the server

Requires NATS Server 2.10+ and a recent NATS CLI with `auth nkey` commands.
From this directory, generate an account signing seed and an X25519 curve seed:

```powershell
nats auth nkey gen account --output callout-signing.nk
nats auth nkey gen curve --output callout-encryption.nk
nats auth nkey show callout-signing.nk
nats auth nkey show callout-encryption.nk
```

Keep both seed files private. In the shell that will run NATS Server, set:

```powershell
$env:CALLOUT_ISSUER = "<public A... key from callout-signing.nk>"
$env:CALLOUT_XKEY = "<public X... key from callout-encryption.nk>"
$env:CALLOUT_PASSWORD = "<strong service-only password from your secret store>"
nats-server -c .\deploy\nats-server.conf
```

The supplied development configuration isolates the bypass/service user in `AUTH`,
places application clients in `APP`, and requires encrypted callouts. Only the auth
service may access the auth request subject. Both the outer authorization response
and inner user JWT are signed with the configured issuer account seed.

## 3. Run the worker

In another shell, set the service settings; use the **same password** as the server:

```powershell
$env:Entra__TenantId = "<tenant-guid>"
$env:Entra__Audience = "<api-client-guid>"
$env:Callout__Password = "<same service-only password>"
$env:Callout__SigningSeedFile = (Resolve-Path .\callout-signing.nk).Path
$env:Callout__EncryptionSeedFile = (Resolve-Path .\callout-encryption.nk).Path
dotnet run --project .\src\EntraAuthCallout
```

Edit `src/EntraAuthCallout/appsettings.json` for role subjects and non-secret settings.
Standard .NET environment overrides use `__`, for example `Callout__Url`.
`AuthAccount` and `TargetAccount` must match server configuration; `AuthAccount`
is a guard against accidentally targeting the auth account, not a way to select
the account of the service's credentials. The server assigns that account.

The worker validates settings and keys, loads Entra discovery, then subscribes to
callouts. Wait for its ready log before connecting application clients. Discovery
must be reachable at startup; later metadata failures fail authentication closed.
The configured 5-second validation timeout is below the example server's 10-second
auth timeout; keep that relationship when changing either.

Clients present the **raw access token as the NATS token** (`auth_token`), not as a
NATS JWT or a `Bearer `-prefixed string. For example, with a publisher access token
already held in `$accessToken`:

```powershell
nats --server nats://localhost:4222 --token "$accessToken" pub events.created "hello"
```

For NATS .NET, set `NatsAuthOpts.Token` to the access token. Acquire a fresh token
on reconnect using your client's supported credentials callback/token refresh
mechanism; reusing the expired token is denied. Role changes/revocation are not
queried on every message: short session lifetimes bound reauthorization intervals,
but an already-issued access token remains usable until its expiry.

## Container

Build from this directory, using Docker with Linux containers (or `podman build`):

```powershell
docker build --pull -t entra-auth-callout:local .
```

The multi-stage Dockerfile uses digest-pinned official .NET images and copies only
the release publish output into the chiseled runtime. The final image has no SDK,
shell, package manager, or debug symbols. It runs as the built-in non-root `app`
user (UID 1654), with root-owned application files and runtime diagnostics disabled.
The build context allowlist excludes tests, local settings, credentials, seed files,
and build output. No secrets are passed as build arguments or copied into the image.
Renovate proposes updated base-image digests (see below); `--pull` alone does not
move a pinned digest. The SDK stage runs on the build host's architecture and
cross-publishes for `TARGETARCH`, so multi-arch builds don't need emulation.

The image uses invariant globalization (no ICU) and a framework-dependent publish
to stay small without introducing reflection-sensitive trimming or Native AOT.
It needs no inbound ports. Supply configuration through environment variables and
mount seed files read-only; ensure UID 1654 can read them.

Example using the environment variables from the worker setup above, with NATS on
the container host:

```powershell
docker run --rm --name entra-auth-callout `
  --read-only `
  --cap-drop=ALL `
  --security-opt=no-new-privileges:true `
  --pids-limit=100 `
  --memory=256m --cpus=1 `
  --add-host=host.docker.internal:host-gateway `
  --env Entra__TenantId --env Entra__Audience --env Callout__Password `
  --env Callout__Url=nats://host.docker.internal:4222 `
  --env Callout__SigningSeedFile=/run/secrets/signing.nk `
  --env Callout__EncryptionSeedFile=/run/secrets/encryption.nk `
  --mount "type=bind,source=$($env:Callout__SigningSeedFile),target=/run/secrets/signing.nk,readonly" `
  --mount "type=bind,source=$($env:Callout__EncryptionSeedFile),target=/run/secrets/encryption.nk,readonly" `
  entra-auth-callout:local
```

The sample NATS config listens only on loopback; a container cannot reach that
listener through the host gateway. Use a reachable, firewalled host interface or run
NATS on the same container network and use its service name. Require TLS for
non-local deployments. Tune resource limits for your expected connection rate.
For production, inject the service password using your orchestrator's secret
integration rather than writing it into an image or checked-in environment file.
No shell-based health check is included; monitor readiness logs and authentication
availability externally.

## Validation

```powershell
dotnet test .\EntraAuthCallout.slnx
# Enables the otherwise-skipped encrypted, real-server integration test:
$env:NATS_SERVER_PATH = (Get-Command nats-server).Source
dotnet test .\EntraAuthCallout.slnx
```

Tests use locally generated RSA tokens and static test metadata, not a live tenant.
They cover signature/claim rejection, signing-key rotation, role matching/union,
deny-all permission directions, and expiry caps. The integration test starts and
stops its own loopback server on an ephemeral port using the supplied server config.
It verifies encrypted authentication, actual message delivery, denied permissions,
invalid-token/unmapped-role rejection, and server-enforced token expiry.
Protocol tests also verify encrypted signed success/denial responses and rejection
of tampered signatures, ciphertext, plaintext requests, and mismatched server claims.

## CI, releases and dependency updates

[`.github/workflows/release.yaml`](.github/workflows/release.yaml) runs on every pull
request and on pushes to the default branch. It verifies formatting, runs all tests
(including the real NATS integration test against a checksum-verified `nats-server`)
and fails on known-vulnerable NuGet packages.

Versions follow [Conventional Commits](https://www.conventionalcommits.org/) since
the last `vX.Y.Z` tag ([`next-version.sh`](.github/scripts/next-version.sh)):
`feat:` → minor, `fix:`/`perf:`/`revert:` → patch, `type!:` or `BREAKING CHANGE:` →
major. Other types (`chore`, `ci`, `docs`, `test`, ...) don't release.

- **Default branch:** a releasable commit publishes a multi-arch (amd64/arm64) image
  to `ghcr.io/<owner>/<repo>` tagged `X.Y.Z`, `X.Y`, `X` and `latest`, with SBOM,
  build provenance attestation, and a GitHub release `vX.Y.Z`.
- **Renovate PRs** (`renovate/*` branches from this repository, never forks): every
  push publishes a pre-release `X.Y.Z-pr.<pr>.<run>` image and GitHub pre-release
  built from the PR head commit. Floating tags are never moved by pre-releases.

Verify an image's provenance with
`gh attestation verify oci://ghcr.io/<owner>/<repo>:<version> --repo <owner>/<repo>`.

[`.github/workflows/renovate.yaml`](.github/workflows/renovate.yaml) runs Renovate
weekly (Mondays 05:00 UTC, or manually) using [`renovate.json`](renovate.json).
Runtime NuGet packages and the digest-pinned .NET base images are committed as
`fix(deps):` (so merging them ships a patch release); test packages, GitHub Actions and
the CI `nats-server` version use `chore`/`ci` and don't release. Actions are pinned to
commit SHAs and kept current by Renovate.

One-time setup:

1. Create a GitHub App with repository permissions *Contents*, *Pull requests*,
   *Issues*, *Workflows* (read & write) and *Checks*, *Commit statuses* (read), and
   install it on this repository. PRs opened with the default `GITHUB_TOKEN` would not
   trigger the release workflow, so Renovate must run as an app.
2. Add repository variable `RENOVATE_APP_CLIENT_ID` and secret
   `RENOVATE_APP_PRIVATE_KEY`.
3. Use squash merges with a Conventional Commit title (or keep Renovate's commit
   message) so the default branch history drives versioning.
4. After the first publish, the GHCR package is private by default; adjust its
   visibility under *Packages* if needed.

## Deployment notes

- The callout handler is maintained in this application. It verifies signed server
  requests, requires encrypted traffic, and returns signed, encrypted success or
  denial responses. Malformed requests are logged without payloads and discarded.
  Replicas use the same `entra-auth-callout` queue group. NATS microservice
  discovery (`$SRV.*`) is not exposed.
- Removing the callout framework does not imply a support guarantee for the remaining
  NATS JWT/NKeys packages; review their maintenance/support status for your deployment.
- Deploy on the latest serviced .NET 10 runtime, **at least 10.0.16**. Standalone
  JSON/cryptography dependencies are pinned to patched 10.0.16 versions; this does
  not replace servicing the runtime.
- The example listener is loopback-only plaintext for local testing. Require TLS
  for remote clients and the worker (`Callout:Url = tls://...`), protect cluster
  links, and use trusted certificates. Never disable certificate validation.
- Mount private seed files read-only from a secret store; inject service credentials
  securely. Do not commit credentials, tokens, or real seed files.
- Keep all application clients outside `AUTH`; do not add application users to
  `auth_users`. Any additional bypass user is a separate authentication path.
- Synchronize clocks: token validation intentionally uses zero clock skew so a
  session never outlives the validated token. Protect logs and avoid protocol tracing
  that could expose bearer credentials.
- Service outages deny new connections. For availability, run replicas with the same
  issuer, encryption keys, and policy. Changing configuration requires restarting
  workers. Capacity/load testing and live-tenant rollout remain deployment checks.
