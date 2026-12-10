/*
SPDX-FileCopyrightText: Copyright (c) NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: Apache-2.0

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package l2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pylonv1alpha1 "github.com/NVIDIA/nvcf/src/compute-plane-services/pylon-operator/api/v1alpha1"
)

// D-PXY-08 (SRD PXY-14): the name Pylon is given is the name Pylon accepts:
// the cases mirror pylon-lib's l2/session.rs (SessionHeader::parse).
func TestSessionHeader(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "unset means no header"},
		{name: "blank means no header", in: "  "},
		{name: "a plain header is lower cased", in: "X-Session-Id", want: "x-session-id"},
		{name: "Dynamo's session header", in: "x-dynamo-session-id", want: "x-dynamo-session-id"},
		{name: "trimmed", in: " x-user-id ", want: "x-user-id"},
		{name: "not a header name", in: "x session", wantErr: "is not an HTTP header name"},
		{name: "colon", in: "x:y", wantErr: "is not an HTTP header name"},
		{name: "internal header", in: "X-Stargate-Conversation-Key", wantErr: "internal L2 header"},
		{name: "hop by hop", in: "Connection", wantErr: "cannot be the session header"},
		{name: "credential", in: "Authorization", wantErr: "cannot be the session header"},
		{name: "cookie", in: "cookie", wantErr: "cannot be the session header"},
		{name: "api key", in: "x-api-key", wantErr: "cannot be the session header"},
		{name: "tunnel contract header", in: "x-request-id", wantErr: "cannot be the session header"},
		{name: "model header", in: "x-model", wantErr: "cannot be the session header"},
		{name: "Dynamo priority", in: "x-dynamo-request-priority", wantErr: "cannot be the session header"},
		{name: "content type", in: "Content-Type", wantErr: "cannot be the session header"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := SessionHeader(tt.in)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// D-PXY-08 (SRD PXY-14), D-DEP-08 (SRD MDL-13): a header Pylon would refuse at
// startup refuses the declaration, so no transport crash-loops; a good one is
// not in pool.json (it is Pylon's setting, see the package doc).
func TestRenderSessionHeader(t *testing.T) {
	ep := endpoint()
	ep.Spec.L2 = &pylonv1alpha1.L2Spec{SessionHeader: "authorization"}
	decl, refusal := Render(ep, teamA, nil)
	assert.Nil(t, decl)
	require.NotNil(t, refusal)
	assert.Equal(t, pylonv1alpha1.L2AcceptedReasonInvalidDeclaration, refusal.Reason)
	assert.Contains(t, refusal.Message, "spec.l2.sessionHeader")

	ep.Spec.L2.SessionHeader = "X-Session-Id"
	decl, refusal = Render(ep, teamA, nil)
	require.Nil(t, refusal)
	assert.NotContains(t, decl.JSON, "session", "the declaration has no session header field")
}
