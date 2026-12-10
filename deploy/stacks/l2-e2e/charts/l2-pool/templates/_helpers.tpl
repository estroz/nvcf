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

{{/* The proxies' Service: its EndpointSlices are the relay's roster, and its DNS name is the name on
the feed certificate (D-PXY-15). */}}
{{- define "l2-pool.proxyService" -}}{{ .Release.Name }}-proxy{{- end -}}
{{- define "l2-pool.relayName" -}}{{ .Release.Name }}-relay{{- end -}}
{{/* The Dynamo namespace of a dynamo pool's graph (DYN_NAMESPACE of the frontend, the mocker and the relay). */}}
{{- define "l2-pool.dynNamespace" -}}{{ .Release.Namespace }}-{{ .Release.Name }}{{- end -}}
