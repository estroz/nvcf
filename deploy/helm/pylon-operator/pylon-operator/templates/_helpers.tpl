{{/*
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0
*/}}

{{/*
Expand the name of the chart.
*/}}
{{- define "pylon-operator.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name, truncated to the 63 character DNS
label limit. A release name that contains the chart name is used as is.
*/}}
{{- define "pylon-operator.fullname" -}}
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

{{/*
Chart name and version as used by the chart label.
*/}}
{{- define "pylon-operator.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels.
*/}}
{{- define "pylon-operator.labels" -}}
helm.sh/chart: {{ include "pylon-operator.chart" . }}
{{ include "pylon-operator.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Selector labels.
*/}}
{{- define "pylon-operator.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pylon-operator.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Name of the operator ServiceAccount.
*/}}
{{- define "pylon-operator.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "pylon-operator.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Join a repository and a tag or a sha256 digest into an image reference.
Usage: include "pylon-operator.imageRef" (list $repository $tag)
*/}}
{{- define "pylon-operator.imageRef" -}}
{{- $repository := index . 0 -}}
{{- $tag := index . 1 | toString -}}
{{- if hasPrefix "sha256:" $tag -}}
{{- printf "%s@%s" $repository $tag -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end -}}

{{/*
Operator image. The repository is required and the tag defaults to the chart
appVersion.
*/}}
{{- define "pylon-operator.image" -}}
{{- $repository := required "image.repository is required" .Values.image.repository -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- include "pylon-operator.imageRef" (list $repository $tag) -}}
{{- end -}}

{{/*
Pylon transport image, passed as --pylon-image.
*/}}
{{- define "pylon-operator.pylonImage" -}}
{{- $repository := required "pylon.image.repository is required" .Values.pylon.image.repository -}}
{{- $tag := required "pylon.image.tag is required" .Values.pylon.image.tag -}}
{{- include "pylon-operator.imageRef" (list $repository $tag) -}}
{{- end -}}

{{/*
Validate the values the operator needs to start. Every missing required value
is reported at once. Renders nothing.
*/}}
{{- define "pylon-operator.validate" -}}
{{- $missing := list -}}
{{- if not .Values.image.repository -}}
{{- $missing = append $missing "image.repository" -}}
{{- end -}}
{{- if not .Values.clusterId -}}
{{- $missing = append $missing "clusterId" -}}
{{- end -}}
{{- if not .Values.pylon.image.repository -}}
{{- $missing = append $missing "pylon.image.repository" -}}
{{- end -}}
{{- if not .Values.pylon.image.tag -}}
{{- $missing = append $missing "pylon.image.tag" -}}
{{- end -}}
{{- if $missing -}}
{{- fail (printf "pylon-operator: set the required values: %s" (join ", " $missing)) -}}
{{- end -}}
{{- $dnsLabel := "^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" -}}
{{- if or (gt (len .Values.clusterId) 63) (not (regexMatch $dnsLabel .Values.clusterId)) -}}
{{- fail (printf "pylon-operator: clusterId %q must be a DNS label: lowercase letters, digits and '-', at most 63 characters" .Values.clusterId) -}}
{{- end -}}
{{- range .Values.watchNamespaces -}}
{{- if or (gt (len .) 63) (not (regexMatch $dnsLabel .)) -}}
{{- fail (printf "pylon-operator: watchNamespaces entry %q is not a namespace name" .) -}}
{{- end -}}
{{- end -}}
{{- if lt (int .Values.transport.replicas) 1 -}}
{{- fail "pylon-operator: transport.replicas must be at least 1" -}}
{{- end -}}
{{- if le (float64 .Values.l2.inputTPSCapacity) 0.0 -}}
{{- fail "pylon-operator: l2.inputTPSCapacity must be a positive number" -}}
{{- end -}}
{{- /* D-DEP-09: Pylon's own pool-path rules, so a bad pair fails the
render rather than every transport pod. */ -}}
{{- if and (not .Values.l2.discoverySeed) (not .Values.l2.seeds) -}}
{{- fail "pylon-operator: set l2.discoverySeed (the environment's Stargate seed) or l2.seeds" -}}
{{- end -}}
{{- if and .Values.l2.discoverySeed .Values.l2.seeds -}}
{{- fail "pylon-operator: l2.discoverySeed and l2.seeds are exclusive; set one" -}}
{{- end -}}
{{- if and .Values.l2.tlsServerName (not .Values.l2.seeds) -}}
{{- fail "pylon-operator: l2.tlsServerName applies to l2.seeds only; the replica list names each replica's server" -}}
{{- end -}}
{{- if and (not .Values.l2.caConfigMap) (not .Values.l2.tlsInsecure) -}}
{{- fail "pylon-operator: set l2.caConfigMap (the L2 CA bundle), or l2.tlsInsecure for a local cluster" -}}
{{- end -}}
{{- if and .Values.l2.caConfigMap .Values.l2.tlsInsecure -}}
{{- fail "pylon-operator: l2.caConfigMap and l2.tlsInsecure are exclusive; set one" -}}
{{- end -}}
{{- /* D-PXY-15: the relay's trust in the Pylons' feed certificates is explicit
too. */ -}}
{{- if and (not .Values.l2.feedCAConfigMap) (not .Values.l2.feedTLSInsecure) -}}
{{- fail "pylon-operator: set l2.feedCAConfigMap (the CA of the Pylons' feed certificates), or l2.feedTLSInsecure for a local cluster" -}}
{{- end -}}
{{- if and .Values.l2.feedCAConfigMap .Values.l2.feedTLSInsecure -}}
{{- fail "pylon-operator: l2.feedCAConfigMap and l2.feedTLSInsecure are exclusive; set one" -}}
{{- end -}}
{{- /* D-SEC-02: the pods' production check would refuse these at startup. */ -}}
{{- if and .Values.l2.productionConfigCheck (or .Values.l2.tlsInsecure .Values.l2.feedTLSInsecure (hasPrefix "http://" (lower (toString .Values.l2.discoverySeed)))) -}}
{{- fail "pylon-operator: l2.tlsInsecure, l2.feedTLSInsecure and a plaintext http:// l2.discoverySeed fail the pods' production configuration check; set l2.productionConfigCheck=false for a local cluster" -}}
{{- end -}}
{{- end -}}
