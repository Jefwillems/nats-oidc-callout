# NATS OIDC auth callout

.NET 10 worker for **server-config (non-operator)** NATS auth callout that
authenticates clients with **OpenID Connect / OAuth 2.0 JWT access tokens** from any
standards-compliant identity provider (Microsoft Entra ID, Keycloak, Auth0, Okta,
Zitadel, Authentik, Google, ...). A small local handler implements the callout
exchange directly with `NATS.Client.Core`. `NATS.Jwt` and `NATS.NKeys` provide JWT
signature verification/signing and X25519 encryption; no custom cryptographic
implementation or Synadia dependency is used.

The worker loads the provider's HTTPS OIDC discovery document and signing keys
(JWKS), then validates each token's signature (asymmetric algorithms only), issuer,
exact audience, expiry and not-before, plus any configured token type, required
claims and subject claim. Signing metadata is cached by IdentityModel and refreshed
periodically/on unknown keys. Invalid tokens, metadata failures, timeouts, and
unmatched roles are denied. Tokens and signing seeds are not logged by application code.

Matched roles grant the union of their configured publish/subscribe subjects.
Role matching is case-sensitive. An empty permission direction explicitly denies
all subjects (an empty NATS allow list alone would mean unrestricted access).
Clients always enter one configured application account, never the isolated auth
account. NATS user JWT expiry is the earlier of access-token expiry and
`MaxSessionSeconds`; the server disconnects expired sessions.

Opaque (non-JWT) access tokens, token introspection, and JWE-encrypted tokens are
not supported; configure your provider to issue signed JWT access tokens for the
NATS API/audience.

## 1. Configure the identity provider

Register an API/resource for NATS in your provider so access tokens carry a
dedicated audience, and emit the roles/groups/scopes you want to map to NATS
permissions in the token. Then configure the `Oidc` section:

| Setting | Default | Description |
|---|---|---|
| `Authority` | *(required)* | Issuer URL. Discovery is loaded from `{Authority}/.well-known/openid-configuration`. |
| `MetadataAddress` | derived | Override the discovery document URL. |
| `RequireHttpsMetadata` | `true` | Only disable for local development providers. |
| `ValidIssuers` | `[Authority]` | Accepted `iss` values. Compared exactly, including trailing slashes. |
| `Audiences` | *(required)* | Accepted `aud` values. Compared exactly. |
| `ValidAlgorithms` | `["RS256"]` | Subset of `RS256/384/512`, `PS256/384/512`, `ES256/384/512`. |
| `ValidTokenTypes` | `[]` | Accepted JWT `typ` header values, e.g. `["at+jwt"]` (RFC 9068). Empty disables the check. |
| `SubjectClaim` | `sub` | String claim used as the NATS user name; must be present. |
| `RolesClaim` | `roles` | Claim mapped to `Callout:Roles`. An exact top-level name is used first (so URL-style names like `https://example.com/roles` work); otherwise it's a dot path into nested objects, e.g. `realm_access.roles`. |
| `RolesClaimSeparator` | *(none)* | Splits string values, e.g. `" "` to map an OAuth `scope` claim. |
| `RequiredClaims` | `{}` | Claim → value that must match (or be contained in an array claim). |
| `RequireAnyClaim` | `[]` | At least one of these claims must be present and non-empty. |
| `ClockSkewSeconds` | `0` | Allowed clock skew for `exp`/`nbf`, up to 300. |

**Don't accept ID tokens.** Use an audience that ID tokens never carry, and/or
require an access-token-only signal via `ValidTokenTypes` or `RequireAnyClaim`.

### Provider examples

**Microsoft Entra ID** (single tenant, v2 access tokens). Register an API app with
`api.requestedAccessTokenVersion: 2`, define app roles (e.g. `Nats.Publisher`) and
assign them. For client-credentials clients, add the `idtyp` optional claim to access
tokens. Entra API tokens can carry the client ID as audience, like ID tokens do, so
`RequireAnyClaim` (`scp` for delegated, `idtyp` for app tokens) rejects ID tokens:

```json
"Oidc": {
  "Authority": "https://login.microsoftonline.com/<tenant-guid>/v2.0",
  "Audiences": [ "<api-client-guid>" ],
  "SubjectClaim": "oid",
  "RolesClaim": "roles",
  "RequiredClaims": { "tid": "<tenant-guid>", "ver": "2.0" },
  "RequireAnyClaim": [ "scp", "idtyp" ]
}
```

Clients request `api://<api-client-guid>/.default` (client credentials) or a
delegated scope. Use the lower-case tenant GUID in both places.

**Keycloak** (realm roles; add an audience mapper so tokens contain your client):

```json
"Oidc": {
  "Authority": "https://keycloak.example.com/realms/<realm>",
  "Audiences": [ "nats" ],
  "RolesClaim": "realm_access.roles",
  "RequiredClaims": { "typ": "Bearer" }
}
```

Use `resource_access.<client-id>.roles` for client roles.

**Auth0** (API with RBAC and "Add Permissions in the Access Token" enabled):

```json
"Oidc": {
  "Authority": "https://<tenant>.auth0.com/",
  "Audiences": [ "https://nats.example.com" ],
  "RolesClaim": "permissions"
}
```

Auth0's issuer has a trailing slash, so the `Authority` must too. ID tokens carry the
client ID as audience, never the API identifier. If you enable the RFC 9068 access
token profile, also set `"ValidTokenTypes": [ "at+jwt" ]`.

**Scope-based providers** (e.g. Okta custom authorization servers): map scopes with
`"RolesClaim": "scp"` (array), or `"RolesClaim": "scope", "RolesClaimSeparator": " "`
for space-delimited strings, and configure `Callout:Roles` keys as scope names.

The service never needs a client secret. Token acquisition belongs to the client.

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
$env:Oidc__Authority = "<issuer-url>"
$env:Oidc__Audiences__0 = "<api-audience>"
$env:Callout__Password = "<same service-only password>"
$env:Callout__SigningSeedFile = (Resolve-Path .\callout-signing.nk).Path
$env:Callout__EncryptionSeedFile = (Resolve-Path .\callout-encryption.nk).Path
dotnet run --project .\src\NatsOidcCallout
```

Edit `src/NatsOidcCallout/appsettings.json` for provider claims, role subjects and
non-secret settings. Standard .NET environment overrides use `__` (array items by
index), for example `Callout__Url` or `Oidc__Audiences__0`.
No roles are granted by default; configure at least one, for example:

```json
"Roles": {
  "Nats.Publisher": { "Publish": [ "events.>" ], "Subscribe": [] },
  "Nats.Subscriber": { "Publish": [], "Subscribe": [ "events.>", "_INBOX.>" ] }
}
```

`AuthAccount` and `TargetAccount` must match server configuration; `AuthAccount`
is a guard against accidentally targeting the auth account, not a way to select
the account of the service's credentials. The server assigns that account.

The worker validates settings and keys, loads OIDC discovery, then subscribes to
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
docker build --pull -t nats-oidc-callout:local .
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
docker run --rm --name nats-oidc-callout `
  --read-only `
  --cap-drop=ALL `
  --security-opt=no-new-privileges:true `
  --pids-limit=100 `
  --memory=256m --cpus=1 `
  --add-host=host.docker.internal:host-gateway `
  --env Oidc__Authority --env Oidc__Audiences__0 --env Callout__Password `
  --env Callout__Url=nats://host.docker.internal:4222 `
  --env Callout__SigningSeedFile=/run/secrets/signing.nk `
  --env Callout__EncryptionSeedFile=/run/secrets/encryption.nk `
  --mount "type=bind,source=$($env:Callout__SigningSeedFile),target=/run/secrets/signing.nk,readonly" `
  --mount "type=bind,source=$($env:Callout__EncryptionSeedFile),target=/run/secrets/encryption.nk,readonly" `
  nats-oidc-callout:local
```

The sample NATS config listens only on loopback; a container cannot reach that
listener through the host gateway. Use a reachable, firewalled host interface or run
NATS on the same container network and use its service name. Require TLS for
non-local deployments. Tune resource limits for your expected connection rate.
For production, inject the service password using your orchestrator's secret
integration rather than writing it into an image or checked-in environment file.
No shell-based health check is included; monitor readiness logs and authentication
availability externally.

## Kubernetes

See the [Helm chart](helm/README.md) for deploying the worker with an existing
Kubernetes Secret, OIDC configuration and NATS role mappings.

## Validation

```powershell
dotnet test .\NatsOidcCallout.slnx
# Enables the otherwise-skipped encrypted, real-server integration test:
$env:NATS_SERVER_PATH = (Get-Command nats-server).Source
dotnet test .\NatsOidcCallout.slnx
```

Tests use locally generated RSA tokens and static test metadata, not a live provider.
They cover signature/claim rejection, the Entra preset, generic claim layouts (nested,
namespaced, and space-delimited roles), required claims, token types, algorithm
allow-lists, signing-key rotation, role matching/union,
deny-all permission directions, and expiry caps. The integration test starts and
stops its own loopback server on an ephemeral port using the supplied server config.
It verifies encrypted authentication, actual message delivery, denied permissions,
invalid-token/unmapped-role rejection, and server-enforced token expiry.
Protocol tests also verify encrypted signed success/denial responses and rejection
of tampered signatures, ciphertext, plaintext requests, and mismatched server claims.

## CI, releases and dependency updates

[`.github/workflows/release.yaml`](.github/workflows/release.yaml) runs on every pull
request and on pushes to the default branch. It validates the Helm chart, verifies formatting, runs all tests
(including the real NATS integration test against a checksum-verified `nats-server`)
and fails on known-vulnerable NuGet packages.

Versions follow [Conventional Commits](https://www.conventionalcommits.org/) since
the last `vX.Y.Z` tag ([`next-version.sh`](.github/scripts/next-version.sh)):
`feat:` → minor, `fix:`/`perf:`/`revert:` → patch, `type!:` or `BREAKING CHANGE:` →
major. Other types (`chore`, `ci`, `docs`, `test`, ...) don't release.

- **Default branch:** a releasable commit publishes a multi-arch (amd64/arm64) image
  to `ghcr.io/<owner>/<repo>` tagged `X.Y.Z`, `X.Y`, `X` and `latest`, with SBOM,
  build provenance attestation, an OCI Helm chart at
  `oci://ghcr.io/<owner>/charts/nats-oidc-callout` versioned `X.Y.Z`, and a GitHub
  release `vX.Y.Z`.
- **Renovate PRs** (`renovate/*` branches from this repository, never forks): every
  push publishes a pre-release `X.Y.Z-pr.<pr>.<run>` image, Helm chart, and GitHub
  pre-release built from the PR head commit. Floating tags are never moved by
  pre-releases.

Stable releases also publish [`artifacthub-repo.yml`](artifacthub-repo.yml) to the
chart's OCI repository under the special `artifacthub.io` tag, using Artifact
Hub's required config and layer media types. This is separate from the chart
archive and enables the [verified publisher badge](https://artifacthub.io/docs/topics/repositories/#verified-publisher)
when `repositoryID` matches the repository ID in the Artifact Hub control panel.
Artifact Hub checks verification the next time it processes the repository.
Pre-releases do not overwrite this metadata.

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
  Replicas use the same `nats-oidc-callout` queue group. NATS microservice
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
- Synchronize clocks: token validation uses zero clock skew by default so a
  session never outlives the validated token. Protect logs and avoid protocol tracing
  that could expose bearer credentials.
- Service outages deny new connections. For availability, run replicas with the same
  issuer, encryption keys, and policy. Changing configuration requires restarting
  workers. Capacity/load testing and live-provider rollout remain deployment checks.
