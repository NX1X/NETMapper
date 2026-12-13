{{/*
Common helpers for the NETMapper chart.
*/}}

{{- define "netmapper.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "netmapper.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "netmapper.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "netmapper.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "netmapper.selectorLabels" -}}
app.kubernetes.io/name: {{ include "netmapper.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Database secret name. The chart does not bundle Postgres and creates no
Secret, so the operator must name an existing Secret with a `database-url`
key. Fail at render time instead of leaving the pod in
CreateContainerConfigError.
*/}}
{{- define "netmapper.databaseSecret" -}}
{{- required "externalDatabase.existingSecret is required: name a Secret with the database URLs (this chart does not bundle Postgres). See values.yaml." .Values.externalDatabase.existingSecret -}}
{{- end -}}

{{/*
Secret that holds the owner (migration) URL. Defaults to the database Secret.
*/}}
{{- define "netmapper.migrationSecret" -}}
{{- default (include "netmapper.databaseSecret" .) .Values.externalDatabase.migrationSecret -}}
{{- end -}}

{{/*
Backend image reference, always pinned by digest.
*/}}
{{- define "netmapper.image" -}}
{{- printf "%s:%s@%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) (required "image.digest is required (sha256:...). See values.yaml." .Values.image.digest) -}}
{{- end -}}

{{/*
Trusted proxy addresses for uvicorn, comma separated. Too wide an entry
would let any client forge its IP, so rendering fails on "*", 0.0.0.0 or ::
(with any prefix), an IPv4 prefix shorter than /8, an IPv6 prefix shorter
than /16, or a prefix that is not a number. Same rule as
backend/docker-entrypoint.sh.
*/}}
{{- define "netmapper.forwardedAllowIps" -}}
{{- $ips := required "forwardedAllowIps must not be empty (use 127.0.0.1 to trust no proxy). See values.yaml." .Values.forwardedAllowIps -}}
{{- if contains "*" $ips -}}
{{- fail "forwardedAllowIps must not contain \"*\": list the ingress controller IPs or CIDR. See values.yaml." -}}
{{- end -}}
{{- range $raw := splitList "," $ips -}}
{{- $e := nospace $raw -}}
{{- if $e -}}
{{- $parts := splitList "/" $e -}}
{{- $addr := first $parts -}}
{{- $min := 8 -}}
{{- $zeroOnly := "^[0.]+$" -}}
{{- if contains ":" $addr -}}
{{- $min = 16 -}}
{{- $zeroOnly = "^[0:]+$" -}}
{{- end -}}
{{- if regexMatch $zeroOnly $addr -}}
{{- fail (printf "forwardedAllowIps entry %q trusts every address. List the ingress controller IPs or CIDR. See values.yaml." $e) -}}
{{- end -}}
{{- if gt (len $parts) 1 -}}
{{- $prefix := index $parts 1 -}}
{{- if or (gt (len $parts) 2) (not (regexMatch "^[0-9]+$" $prefix)) -}}
{{- fail (printf "forwardedAllowIps entry %q has an invalid prefix length. See values.yaml." $e) -}}
{{- end -}}
{{- if lt (atoi $prefix) $min -}}
{{- fail (printf "forwardedAllowIps entry %q is too wide: the shortest prefix allowed is /8 for IPv4 and /16 for IPv6. See values.yaml." $e) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- $ips -}}
{{- end -}}

{{/*
Public app URL for password-reset links: baseUrl, else https:// plus the
first Ingress TLS host, else empty (reset email disabled).
*/}}
{{- define "netmapper.baseUrl" -}}
{{- if .Values.baseUrl -}}
{{- .Values.baseUrl -}}
{{- else if and .Values.ingress.enabled .Values.ingress.tls -}}
{{- with (first .Values.ingress.tls).hosts -}}
{{- printf "https://%s" (first .) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Environment shared by the backend container and the migration Job. The
owner URL and NETMAPPER_SKIP_MIGRATIONS are added by each caller.
*/}}
{{- define "netmapper.env" -}}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "netmapper.databaseSecret" . }}
      key: {{ required "externalDatabase.urlKey must not be empty." .Values.externalDatabase.urlKey }}
- name: NETMAPPER_ENCRYPTION_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "netmapper.encryptionSecret" . }}
      key: encryption-key
# Session-signing secret. Without it the backend would fall back to the dev
# secret in the public source, so anyone could forge a login.
# NETMAPPER_ENV=production makes the backend refuse to start without real
# secrets.
- name: NETMAPPER_JWT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ include "netmapper.encryptionSecret" . }}
      key: jwt-secret
{{- if .Values.secrets.metricsTokenKey }}
- name: NETMAPPER_METRICS_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ include "netmapper.encryptionSecret" . }}
      key: {{ .Values.secrets.metricsTokenKey }}
{{- end }}
- name: NETMAPPER_ENV
  value: "production"
- name: NETMAPPER_FORWARDED_ALLOW_IPS
  value: {{ include "netmapper.forwardedAllowIps" . | quote }}
- name: NETMAPPER_BASE_URL
  value: {{ include "netmapper.baseUrl" . | quote }}
{{- $reserved := list "NETMAPPER_ENV" "DATABASE_URL" "DATABASE_MIGRATION_URL" "NETMAPPER_SKIP_MIGRATIONS" "NETMAPPER_FORWARDED_ALLOW_IPS" "NETMAPPER_BASE_URL" "NETMAPPER_METRICS_TOKEN" "NETMAPPER_ENCRYPTION_KEY" "NETMAPPER_JWT_SECRET" }}
{{- range $k, $v := .Values.env }}
{{- if not (has $k $reserved) }}
- name: {{ $k }}
  value: {{ $v | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
Owner (migration) URL env entry, when a key is configured.
*/}}
{{- define "netmapper.migrationEnv" -}}
{{- if .Values.externalDatabase.migrationUrlKey }}
- name: DATABASE_MIGRATION_URL
  valueFrom:
    secretKeyRef:
      name: {{ include "netmapper.migrationSecret" . }}
      key: {{ .Values.externalDatabase.migrationUrlKey }}
{{- end }}
{{- end -}}

{{/*
Writable emptyDir volumes for the read-only root filesystem.
*/}}
{{- define "netmapper.volumes" -}}
- name: tmp
  emptyDir:
    sizeLimit: {{ .Values.tmpVolumeSizeLimit }}
- name: cache
  emptyDir:
    sizeLimit: {{ .Values.cacheVolumeSizeLimit }}
{{- end -}}

{{- define "netmapper.volumeMounts" -}}
- name: tmp
  mountPath: /tmp
- name: cache
  mountPath: /var/lib/netmapper
{{- end -}}

{{/*
App secrets Secret name. The chart creates no Secret, so the operator must
name an existing Secret with `encryption-key` and `jwt-secret` keys.
*/}}
{{- define "netmapper.encryptionSecret" -}}
{{- required "secrets.existingSecret is required: name a Secret with encryption-key and jwt-secret keys. See values.yaml." .Values.secrets.existingSecret -}}
{{- end -}}
