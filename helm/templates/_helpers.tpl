{{- define "nats-oidc-callout.name" -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "nats-oidc-callout.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name | quote }}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | quote }}
{{- end -}}

{{- define "nats-oidc-callout.validate" -}}
{{- range $key, $_ := .Values.callout -}}
{{- if has (lower $key) (list "password" "signingseedfile" "encryptionseedfile") -}}
{{- fail (printf "callout.%s is managed by existingSecret and must not be set" $key) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "nats-oidc-callout.flattenEnv" -}}
{{- $path := .path -}}
{{- $value := .value -}}
{{- $result := .result -}}
{{- if kindIs "map" $value -}}
  {{- range $key, $child := $value -}}
    {{- if or (not (regexMatch "^[ -<>-~]+$" $key)) (contains ":" $key) (contains "__" $key) -}}
      {{- fail (printf "configuration key %q cannot be represented as an environment variable" $key) -}}
    {{- end -}}
    {{- include "nats-oidc-callout.flattenEnv" (dict "path" (printf "%s__%s" $path $key) "value" $child "result" $result) -}}
  {{- end -}}
{{- else if kindIs "slice" $value -}}
  {{- range $index, $child := $value -}}
    {{- include "nats-oidc-callout.flattenEnv" (dict "path" (printf "%s__%d" $path $index) "value" $child "result" $result) -}}
  {{- end -}}
{{- else if or (kindIs "string" $value) (kindIs "bool" $value) (kindIs "float64" $value) (kindIs "int" $value) (kindIs "int64" $value) -}}
  {{- $key := lower $path -}}
  {{- if hasKey $result $key -}}
    {{- fail (printf "duplicate case-insensitive configuration key %q" $path) -}}
  {{- end -}}
  {{- $_ := set $result $key (dict "name" $path "value" (toString $value)) -}}
{{- else -}}
  {{- fail (printf "configuration value %q must be a string, number, boolean, list, or map" $path) -}}
{{- end -}}
{{- end -}}

{{- define "nats-oidc-callout.env" -}}
{{- include "nats-oidc-callout.validate" . -}}
{{- $result := dict -}}
{{- include "nats-oidc-callout.flattenEnv" (dict "path" "Oidc" "value" .Values.oidc "result" $result) -}}
{{- include "nats-oidc-callout.flattenEnv" (dict "path" "Callout" "value" .Values.callout "result" $result) -}}
{{- range $role, $_ := .Values.callout.Roles -}}
  {{- $prefix := lower (printf "Callout__Roles__%s__" $role) -}}
  {{- $found := false -}}
  {{- range $key := keys $result -}}
    {{- if hasPrefix $prefix $key -}}
      {{- $found = true -}}
    {{- end -}}
  {{- end -}}
  {{- if not $found -}}
    {{- fail (printf "role %q has no values representable as environment variables" $role) -}}
  {{- end -}}
{{- end -}}
{{- range $key := keys $result | sortAlpha }}
- name: {{ (index $result $key).name | quote }}
  value: {{ (index $result $key).value | replace "$" "$$" | quote }}
{{- end -}}
{{- end -}}
