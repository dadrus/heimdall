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

package grpcv3

import (
	"context"
	"net"
	"net/http"
	"testing"

	envoy_auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/dadrus/heimdall/internal/cache/mocks"
	"github.com/dadrus/heimdall/internal/config"
	"github.com/dadrus/heimdall/internal/heimdall"
	mocks2 "github.com/dadrus/heimdall/internal/rules/rule/mocks"
)

func TestHandleDecisionEndpointRequest(t *testing.T) {
	for uc, tc := range map[string]struct {
		host           string
		path           string
		configureMocks func(t *testing.T, exec *mocks2.ExecutorMock)
		assertResponse func(t *testing.T, err error, response *envoy_auth.CheckResponse)
	}{
		"no rules configured": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Return(nil, heimdall.ErrNoRuleFound)
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.NotFound), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode(http.StatusNotFound), deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
		"rule doesn't match method": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Return(nil, heimdall.ErrNoRuleFound)
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.NotFound), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode(http.StatusNotFound), deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
		"rule execution fails with authentication error": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Return(nil, heimdall.ErrAuthentication)
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.Unauthenticated), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode(http.StatusUnauthorized), deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
		"rule execution fails with authentication challenge": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Run(func(ctx heimdall.RequestContext) {
					ctx.AddHeaderForUpstream("X-Foo-Bar", "baz")
					ctx.AddCookieForUpstream("X-Bar-Foo", "zab")
					ctx.SetPipelineError(heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`))
				}).Return(nil, nil).Once()
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.Unauthenticated), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode(http.StatusUnauthorized), deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				require.Len(t, deniedResponse.GetHeaders(), 1)
				header := deniedResponse.GetHeaders()[0].GetHeader()
				require.NotNil(t, header)
				assert.Equal(t, "WWW-Authenticate", header.GetKey())
				assert.Equal(t, `Basic realm="Please authenticate"`, header.GetValue())
				assert.Nil(t, response.GetOkResponse())
			},
		},
		"rule execution fails with authorization error": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Return(nil, heimdall.ErrAuthorization)
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.PermissionDenied), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode(http.StatusForbidden), deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
		"rule execution fails with a redirect": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Return(nil, &heimdall.RedirectError{
					Message:    "test redirect",
					Code:       http.StatusFound,
					RedirectTo: "http://foo.bar",
				})
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.FailedPrecondition), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode(http.StatusFound), deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				require.Len(t, deniedResponse.GetHeaders(), 1)
				assert.Equal(t, "Location", deniedResponse.GetHeaders()[0].GetHeader().GetKey())
				assert.Equal(t, "http://foo.bar", deniedResponse.GetHeaders()[0].GetHeader().GetValue())
			},
		},
		"rule execution succeeds": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(
					mock.MatchedBy(func(ctx heimdall.RequestContext) bool {
						req := ctx.Request()

						return req.URL.Path == "/test" &&
							req.Method == http.MethodPost
					}),
				).Return(nil, nil)
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.OK), response.GetStatus().GetCode())

				okResponse := response.GetOkResponse()
				require.NotNil(t, okResponse)
				assert.Empty(t, okResponse.GetHeaders())
			},
		},
		"server panics and error does not contain traces": {
			host: "heimdall.local",
			path: "/test",
			configureMocks: func(t *testing.T, exec *mocks2.ExecutorMock) {
				t.Helper()

				exec.EXPECT().Execute(mock.Anything).Panic("wuff")
			},
			assertResponse: func(t *testing.T, err error, _ *envoy_auth.CheckResponse) {
				t.Helper()

				require.Error(t, err)
				assert.Equal(t, "rpc error: code = Internal desc = internal error", err.Error())
			},
		},
		"malformed request URI is rejected": {
			host: "heimdall.local",
			path: "/admin/settings;x=%",
			configureMocks: func(t *testing.T, _ *mocks2.ExecutorMock) {
				t.Helper()
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.InvalidArgument), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode_BadRequest, deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
		"request URI with fragment is rejected": {
			host: "heimdall.local",
			path: "/admin#foo",
			configureMocks: func(t *testing.T, _ *mocks2.ExecutorMock) {
				t.Helper()
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.InvalidArgument), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode_BadRequest, deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
		"invalid host is rejected": {
			host: "evil.com,for=127.0.0.1",
			path: "/test",
			configureMocks: func(t *testing.T, _ *mocks2.ExecutorMock) {
				t.Helper()
			},
			assertResponse: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, int32(codes.InvalidArgument), response.GetStatus().GetCode())

				deniedResponse := response.GetDeniedResponse()
				require.NotNil(t, deniedResponse)
				assert.Equal(t, typev3.StatusCode_BadRequest, deniedResponse.GetStatus().GetCode())
				assert.Empty(t, deniedResponse.GetBody())
				assert.Empty(t, deniedResponse.GetHeaders())
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			lis := bufconn.Listen(1024 * 1024)
			conn, err := grpc.NewClient("passthrough://bufnet",
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
				grpc.WithTransportCredentials(insecure.NewCredentials()))
			require.NoError(t, err)

			conf := &config.Configuration{Metrics: config.MetricsConfig{Enabled: true}}
			cch := mocks.NewCacheMock(t)
			exec := mocks2.NewExecutorMock(t)

			tc.configureMocks(t, exec)

			srv := newService(conf, cch, log.Logger, exec)

			defer srv.Stop()

			go func() {
				srv.Serve(lis)
			}()

			client := envoy_auth.NewAuthorizationClient(conn)

			// WHEN
			resp, err := client.Check(t.Context(), &envoy_auth.CheckRequest{
				Attributes: &envoy_auth.AttributeContext{
					Request: &envoy_auth.AttributeContext_Request{
						Http: &envoy_auth.AttributeContext_HttpRequest{
							Body:   "foo",
							Method: http.MethodPost,
							Path:   tc.path,
							Host:   tc.host,
						},
					},
				},
			})

			// THEN
			tc.assertResponse(t, err, resp)
		})
	}
}
