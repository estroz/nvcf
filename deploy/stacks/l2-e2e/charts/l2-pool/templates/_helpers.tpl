{{/* SPDX-License-Identifier: Apache-2.0 */}}

{{- define "l2-pool.selectorLabels" -}}
app.kubernetes.io/name: l2-pool
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "l2-pool.labels" -}}
{{ include "l2-pool.selectorLabels" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
l2-e2e/cluster-id: {{ .Values.clusterId | quote }}
{{- end -}}
