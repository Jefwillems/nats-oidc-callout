# NATS OIDC callout Helm chart

The chart deploys the callout worker only. It does not install NATS or an OIDC
provider. The NATS server must already be configured for encrypted auth callouts
using the public keys corresponding to the supplied seeds. See the
[main README](../README.md) for server and provider setup.

## Install

Create a namespace and a Secret containing the service password, account signing
seed, and curve encryption seed. For example, with the three values in private
local files:

```sh
kubectl create namespace nats
kubectl -n nats create secret generic nats-oidc-callout \
  --from-file=password=./callout-password.txt \
  --from-file=signing.nk=./callout-signing.nk \
  --from-file=encryption.nk=./callout-encryption.nk
```

Alternatively, provision the Secret through your secret manager. It must exist in
the release namespace. Do not put credentials in Helm values: release values and
the Deployment's environment variables are not secret.

Create a values file, adjusting the issuer, audience, role claim, roles, subjects,
NATS URL and account names to your deployment:

```yaml
image:
  tag: "<version-built-after-example-roles-were-removed>"

existingSecret:
  name: nats-oidc-callout

oidc:
  Authority: https://identity.example.com/realms/nats
  Audiences: [nats-api]
  RolesClaim: realm_access.roles

callout:
  Url: tls://nats.example.com:4222
  Username: auth-callout
  AuthAccount: AUTH
  TargetAccount: APP
  Roles:
    Nats.Publisher:
      Publish: ["events.>"]
      Subscribe: []
    Nats.Subscriber:
      Publish: []
      Subscribe: ["events.>", "_INBOX.>"]
```

```sh
helm upgrade --install nats-oidc-callout ./helm \
  --namespace nats --values my-values.yaml
```

For a published release, install the OCI chart instead, using the same version
for the chart and `image.tag`:

```sh
helm upgrade --install nats-oidc-callout oci://ghcr.io/jefwillems/charts/nats-oidc-callout \
  --version <version> --namespace nats --values my-values.yaml
```

`oidc` and `callout` accept the application's option names as documented in the
[main README](../README.md). The chart maps nested values and list indices to .NET
environment variables, for example `Callout__Roles__Nats.Publisher__Publish__0`.
These override individual keys in the image's `appsettings.json`; they do not
replace the file. Other settings in that file remain in effect.

**Use an image built after the example roles were removed from
`appsettings.json`.** Version `0.3.0` and earlier contain example roles that remain
active even when omitted from Helm values. More generally, .NET merges
configuration by key: roles and array entries already present in the image are
not removed by omitting them or setting an empty list in Helm values. Keep role
and permission defaults empty in the image unless you intend to grant them.
Role names are case-sensitive. A role with no non-empty values cannot be expressed
by the chart's environment variables and is rejected.

Kubernetes 1.34 or later is required for environment variable names containing
characters such as the dots in `Nats.Publisher`. Configuration key segments
containing `:`, `__`, `=`, or non-printable/non-ASCII characters cannot be
represented by this chart. In particular, namespaced claim names containing `:`
cannot be used as keys in `RequiredClaims`; a URL in a *value*, such as
`RolesClaim`, is supported. Empty maps and lists produce no environment
variables. `callout.Password`, `callout.SigningSeedFile`, and
`callout.EncryptionSeedFile` are managed by the chart and must not be specified
in values.

| Value | Default | Description |
| --- | --- | --- |
| `replicaCount` | `1` | Number of workers sharing the NATS queue group. |
| `image.repository` | `ghcr.io/jefwillems/nats-oidc-callout` | Image repository. |
| `image.tag` | required | Image version built with empty default roles. |
| `image.pullPolicy` | `IfNotPresent` | Kubernetes image pull policy. |
| `imagePullSecrets` | `[]` | Registry credentials, if required. |
| `existingSecret.name` | required | Existing Kubernetes Secret. |
| `existingSecret.passwordKey` | `password` | Secret key containing the NATS service password. |
| `existingSecret.signingSeedKey` | `signing.nk` | Secret key containing the account signing seed. |
| `existingSecret.encryptionSeedKey` | `encryption.nk` | Secret key containing the curve encryption seed. |
| `oidc` / `callout` | see `values.yaml` | Non-secret application settings. Authority, audiences, NATS URL and at least one role mapping are required. |
| `resources` | see `values.yaml` | Container resource requests and limits. |
| `podAnnotations`, `nodeSelector`, `tolerations`, `affinity` | empty | Pod scheduling and annotations. |

The chart runs as UID/GID 1654 with a read-only root filesystem, dropped
capabilities, RuntimeDefault seccomp, and no mounted service-account token. Seeds
are mounted read-only and group-readable by this UID. Ensure your cluster supports
the pod security context. The pod needs DNS and outbound access to the NATS server
and OIDC discovery/JWKS endpoints; configure network policies and trusted TLS
certificates as appropriate. For high availability, run multiple replicas and use
the same callout keys and policy on each.

Changes to chart configuration alter the pod environment and trigger a rollout.
The worker reads its seeds at
startup and the password is injected as an environment variable, so after updating
the existing Secret, restart the deployment:

```sh
kubectl -n nats rollout restart deployment/nats-oidc-callout-nats-oidc-callout
```

The default deployment name is `<release>-nats-oidc-callout` (truncated to 63
characters). Coordinate seed rotation with the NATS server configuration.

The worker exposes no health endpoint or inbound port. Consequently this chart
does not create a Service or configure readiness/liveness probes. A Running/Ready
pod and a successful Helm rollout do **not** prove that authentication is working;
monitor the ready log and perform external authentication checks. A failed
startup exits and Kubernetes restarts the container.

The release workflow publishes the chart as an OCI artifact with the same version
as the image, including for Renovate prereleases. Set `image.tag` explicitly to
that version; the chart does not select an image tag automatically.
