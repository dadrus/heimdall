// Copyright 2023 Dimitrij Drus <dadrus@gmx.de>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package errorhandler

import (
	"net/http"
	"testing"

	envoy_type "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"

	"github.com/dadrus/heimdall/internal/heimdall"
	"github.com/dadrus/heimdall/internal/x/errorchain"
)

func TestErrorResponse(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		grpcCode    codes.Code
		httpCode    int
		err         error
		offeredType string
		expBody     string
		verbose     bool
		expHeaders  http.Header
	}{
		"authentication challenge with verbose errors": {
			grpcCode: codes.Unauthenticated,
			httpCode: http.StatusUnauthorized,
			err:      errorchain.New(heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`)),
			verbose:  true,
			expBody:  "<p>authentication error</p>",
			expHeaders: http.Header{
				"Content-Type": {"text/html"},
				http.CanonicalHeaderKey("WWW-Authenticate"): {`Basic realm="Please authenticate"`},
			},
		},
		"authentication challenge verbose expecting application/xml": {
			grpcCode:    codes.Unauthenticated,
			httpCode:    http.StatusUnauthorized,
			err:         heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			offeredType: "application/xml",
			verbose:     true,
			expBody:     "<errorString></errorString>",
			expHeaders: http.Header{
				"Content-Type": {"application/xml"},
				http.CanonicalHeaderKey("WWW-Authenticate"): {`Basic realm="Please authenticate"`},
			},
		},
		"authentication challenge verbose expecting application/json": {
			grpcCode:    codes.Unauthenticated,
			httpCode:    http.StatusUnauthorized,
			err:         heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			offeredType: "application/json",
			verbose:     true,
			expBody:     `{}`,
			expHeaders: http.Header{
				"Content-Type": {"application/json"},
				http.CanonicalHeaderKey("WWW-Authenticate"): {`Basic realm="Please authenticate"`},
			},
		},
		"wrapped authentication challenge verbose expecting application/xml": {
			grpcCode: codes.Unauthenticated,
			httpCode: http.StatusUnauthorized,
			err: errorchain.NewWithMessage(
				heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`), "credentials required"),
			offeredType: "application/xml",
			verbose:     true,
			expBody:     "<error><code>authenticationError</code><message>credentials required</message></error>",
			expHeaders: http.Header{
				"Content-Type": {"application/xml"},
				http.CanonicalHeaderKey("WWW-Authenticate"): {`Basic realm="Please authenticate"`},
			},
		},
		"wrapped authentication challenge verbose expecting application/json": {
			grpcCode: codes.Unauthenticated,
			httpCode: http.StatusUnauthorized,
			err: errorchain.NewWithMessage(
				heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`), "credentials required"),
			offeredType: "application/json",
			verbose:     true,
			expBody:     `{"code":"authenticationError","message":"credentials required"}`,
			expHeaders: http.Header{
				"Content-Type": {"application/json"},
				http.CanonicalHeaderKey("WWW-Authenticate"): {`Basic realm="Please authenticate"`},
			},
		},
		"authentication challenge without verbose errors": {
			grpcCode:   codes.Unauthenticated,
			httpCode:   http.StatusUnauthorized,
			err:        heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			expHeaders: http.Header{http.CanonicalHeaderKey("WWW-Authenticate"): {`Basic realm="Please authenticate"`}},
		},
		"authentication error without challenge or verbose errors": {
			grpcCode:   codes.Unauthenticated,
			httpCode:   http.StatusUnauthorized,
			err:        heimdall.ErrAuthentication,
			expHeaders: http.Header{},
		},
		"select text/plain from multiple offered": {
			grpcCode:    codes.NotFound,
			httpCode:    http.StatusForbidden,
			err:         errorchain.NewWithMessage(heimdall.ErrAuthorization, "test"),
			offeredType: "application/json;q=0.3,text/html;q=0.5,text/plain",
			verbose:     true,
			expHeaders:  http.Header{"Content-Type": {"text/plain"}},
			expBody:     "authorization error: test",
		},
		"select text/html doe to unknown offered type": {
			grpcCode:    codes.Internal,
			httpCode:    http.StatusForbidden,
			err:         errorchain.NewWithMessage(heimdall.ErrAuthorization, "test"),
			offeredType: "foo/bar;q=0.5,bar/foo;q=0.6",
			verbose:     true,
			expHeaders:  http.Header{"Content-Type": {"text/html"}},
			expBody:     "<p>authorization error: test</p>",
		},
		"select text/html from multiple offered": {
			grpcCode:    codes.PermissionDenied,
			httpCode:    http.StatusForbidden,
			err:         errorchain.NewWithMessage(heimdall.ErrAuthorization, "test"),
			offeredType: "application/json;q=0.3,text/html;q=0.5,text/html;q=0.8,*/*;q=0.2",
			verbose:     true,
			expHeaders:  http.Header{"Content-Type": {"text/html"}},
			expBody:     "<p>authorization error: test</p>",
		},
		"select appliction/xml from multiple offered": {
			grpcCode:    codes.PermissionDenied,
			httpCode:    http.StatusForbidden,
			err:         errorchain.NewWithMessage(heimdall.ErrAuthorization, "test"),
			offeredType: "application/json;q=0.3,text/html;q=0.5,text/plain;q=0.2,application/xml;q=0.8",
			verbose:     true,
			expHeaders:  http.Header{"Content-Type": {"application/xml"}},
			expBody:     "<error><code>authorizationError</code><message>test</message></error>",
		},
		"select appliction/json from multiple offered": {
			grpcCode:    codes.PermissionDenied,
			httpCode:    http.StatusForbidden,
			err:         errorchain.NewWithMessage(heimdall.ErrAuthorization, "test"),
			offeredType: "application/xml;q=0.3,text/html;q=0.5,text/plain;q=0.2,application/json;q=0.8",
			verbose:     true,
			expHeaders:  http.Header{"Content-Type": {"application/json"}},
			expBody:     "{\"code\":\"authorizationError\",\"message\":\"test\"}",
		},
		"escape error in text/html": {
			// ensuring that error is escaped if it somehow should contain data from outside
			// should not be possible (TM)
			grpcCode:    codes.PermissionDenied,
			httpCode:    http.StatusForbidden,
			err:         errorchain.NewWithMessage(heimdall.ErrAuthorization, "<script>alert(1)</script>"),
			offeredType: "text/html",
			verbose:     true,
			expHeaders:  http.Header{"Content-Type": {"text/html"}},
			expBody:     "<p>authorization error: &lt;script&gt;alert(1)&lt;/script&gt;</p>",
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// WHEN
			resp := errorResponse(tc.grpcCode, tc.httpCode, tc.err, tc.verbose, tc.offeredType)

			// THEN
			require.NotNil(t, resp)

			assert.Equal(t, int32(tc.grpcCode), resp.GetStatus().GetCode()) //nolint:gosec

			deniedResp := resp.GetDeniedResponse()
			require.NotNil(t, deniedResp)

			assert.Equal(t, envoy_type.StatusCode(tc.httpCode), deniedResp.GetStatus().GetCode()) //nolint:gosec
			headers := make(http.Header)
			for _, option := range deniedResp.GetHeaders() {
				header := option.GetHeader()
				require.NotNil(t, header)
				headers.Add(header.GetKey(), header.GetValue())
			}

			assert.Equal(t, tc.expHeaders, headers)
			assert.Equal(t, tc.expBody, deniedResp.GetBody())
		})
	}
}
