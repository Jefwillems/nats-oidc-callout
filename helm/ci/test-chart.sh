#!/usr/bin/env bash
set -euo pipefail

chart=./helm
values=./helm/ci/test-values.yaml
rendered="$(helm template test "$chart" --values "$values")"

for expected in \
  'name: "Oidc__Audiences__0"' \
  'name: "Oidc__RequireHttpsMetadata"' \
  'value: "true"' \
  'name: "Oidc__ClockSkewSeconds"' \
  'value: "30"' \
  'name: "Oidc__RequiredClaims__tier"' \
  'value: "premium$$(UNTRUSTED)"' \
  'name: "Callout__Roles__Nats.Publisher__Publish__0"' \
  'value: "events.>"' \
  'secretKeyRef:' \
  'path: signing.nk' \
  'path: encryption.nk'; do
  if ! grep -Fq -- "$expected" <<<"$rendered"; then
    echo "Missing expected chart output: $expected" >&2
    exit 1
  fi
done

if grep -Eq 'kind: ConfigMap|appsettings\.json|Nats\.Subscriber' <<<"$rendered"; then
  echo "Unexpected ConfigMap, appsettings mount, or default role" >&2
  exit 1
fi

expect_failure() {
  if helm template test "$chart" --values "$values" "$@" >/dev/null 2>&1; then
    echo "Expected rendering to fail: $*" >&2
    exit 1
  fi
}

expect_failure --set image.tag=
expect_failure --set callout.password=secret
expect_failure --set 'oidc.RequiredClaims.bad__key=value'
expect_failure --set-json 'callout.Roles={"Empty":{"Publish":[],"Subscribe":[]}}'

echo "Helm environment rendering checks passed."
