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
	"fmt"
	"strings"
)

// sessionHeaderReserved are the headers that carry something else than a
// session key, or that Pylon or its HTTP client write themselves; Pylon
// refuses them as a session header (pylon-lib l2/session.rs, RESERVED).
//
// Compatibility kept: this is a Go copy of that list, pool-link's tunnel
// contract names (wire/tunnel_contract.rs: x-request-id, x-model,
// x-routing-key, x-input-tokens, x-priority) and Dynamo's priority headers
// included. Update both when Pylon's changes.
var sessionHeaderReserved = map[string]struct{}{
	"host": {}, "content-length": {}, "content-type": {}, "content-encoding": {},
	"accept": {}, "accept-encoding": {}, "authorization": {}, "proxy-authorization": {},
	"cookie": {}, "x-api-key": {}, "traceparent": {}, "tracestate": {}, "x-method": {}, "x-path": {},
	"x-request-id": {}, "x-model": {}, "x-input-tokens": {}, "x-priority": {}, "x-routing-key": {},
	"x-dynamo-request-priority": {}, "x-dynamo-request-strict-priority": {},
}

// sessionHeaderHopByHop are pool-link's hop-by-hop headers
// (wire/common.rs, is_hop_by_hop_header).
var sessionHeaderHopByHop = map[string]struct{}{
	"connection": {}, "proxy-connection": {}, "keep-alive": {}, "transfer-encoding": {},
	"te": {}, "trailer": {}, "upgrade": {},
}

// internalHeaderPrefix starts every Stargate control header, which is removed
// before the engine (pool-link is_internal_control_header).
const internalHeaderPrefix = "x-stargate-"

// D-PXY-08 (SRD PXY-14), D-DEP-09 (SRD MDL-14): the header the pool declares
// for its backend's session router, as Pylon accepts it.
//
// SessionHeader returns the name Pylon is given for spec.l2.sessionHeader:
// trimmed and lower case, as Pylon reads it (a header name is case
// insensitive), and an error that says why Pylon would refuse it at startup:
// an empty name, one that is not an HTTP header name, an internal
// x-stargate-* header, a hop-by-hop header, a credential or a header the
// tunnel contract or the engine request already use. An empty name is not an
// error: it returns "", no header.
func SessionHeader(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", nil
	}
	lower := strings.ToLower(trimmed)
	for i := 0; i < len(lower); i++ {
		if !isTokenChar(lower[i]) {
			return "", fmt.Errorf("%q is not an HTTP header name", trimmed)
		}
	}
	if strings.HasPrefix(lower, internalHeaderPrefix) {
		return "", fmt.Errorf("%s is an internal L2 header (x-stargate-*), removed before the engine", lower)
	}
	_, hop := sessionHeaderHopByHop[lower]
	_, reserved := sessionHeaderReserved[lower]
	if hop || reserved {
		return "", fmt.Errorf("%s carries something else than a session key and cannot be the session header", lower)
	}
	return lower, nil
}

// isTokenChar reports whether c may appear in an HTTP header name (RFC 9110
// token), as an ASCII byte.
func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}
