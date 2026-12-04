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
	"errors"
	"net"
	"net/http"
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"

	"github.com/dadrus/heimdall/internal/heimdall"
)

func TestNewRequestContext(t *testing.T) {
	t.Parallel()

	// GIVEN
	httpReq := &envoy_auth.AttributeContext_HttpRequest{
		Method:   http.MethodPatch,
		Scheme:   "https",
		Host:     "FoO.Bar:8080",
		Path:     "/test/baz?bar=moo%23foobar",
		Query:    "", // documented to be empty
		Fragment: "", // documented to be empty
		Body:     "content=heimdall",
		RawBody:  []byte("content=heimdall"),
		Headers: map[string]string{
			"x-foo-bar":       "barfoo",
			"cookie":          `bar=foo;foo="baz";eq="foo=bar";dup=first;dup=second;bad="unterminated`,
			"content-type":    "application/x-www-form-urlencoded",
			"x-forwarded-for": "127.0.0.1",
		},
	}
	checkReq := &envoy_auth.CheckRequest{
		Attributes: &envoy_auth.AttributeContext{
			Request: &envoy_auth.AttributeContext_Request{
				Http: httpReq,
			},
		},
	}

	md := metadata.New(nil)
	md.Set("x-forwarded-for", "203.0.113.1")

	grpcCtx := metadata.NewIncomingContext(t.Context(), md)
	grpcCtx = peer.NewContext(grpcCtx, &peer.Peer{
		Addr: &net.TCPAddr{
			IP:   net.ParseIP("192.168.1.1"),
			Port: 12345,
		},
	})

	cf := newContextFactory()
	ctx, err := cf.Create(grpcCtx, checkReq)
	require.NoError(t, err)

	defer cf.Destroy(ctx)

	// THEN
	require.Equal(t, httpReq.GetMethod(), ctx.Request().Method)
	require.Equal(t, httpReq.GetScheme(), ctx.Request().URL.Scheme)
	require.Equal(t, "foo.bar:8080", ctx.Request().URL.Host)
	require.Equal(t, "/test/baz", ctx.Request().URL.Path)
	require.Empty(t, ctx.Request().URL.Fragment)
	require.Equal(t, "bar=moo%23foobar", ctx.Request().URL.RawQuery)
	require.Equal(t, "moo#foobar", ctx.Request().URL.URL.Query().Get("bar"))
	require.Equal(t, map[string]any{"content": []string{"heimdall"}}, ctx.Request().Body())
	require.Len(t, ctx.Request().Headers(), 5)
	require.Equal(t, "foo.bar:8080", ctx.Request().Header("Host"))
	require.Equal(t, "barfoo", ctx.Request().Header("X-Foo-Bar"))
	require.Equal(t, "127.0.0.1", ctx.Request().Header("X-Forwarded-For"))
	require.Equal(t, "foo", ctx.Request().Cookie("bar"))
	require.Equal(t, "baz", ctx.Request().Cookie("foo"))
	require.Equal(t, "foo=bar", ctx.Request().Cookie("eq"))
	require.Equal(t, "first", ctx.Request().Cookie("dup"))
	require.Empty(t, ctx.Request().Cookie("bad"))
	require.Empty(t, ctx.Request().Cookie("baz"))
	require.NotNil(t, ctx.Context())
	assert.Equal(t, []string{"127.0.0.1", "192.168.1.1"}, ctx.Request().ClientIPAddresses)
}

func TestRequestContextURL(t *testing.T) {
	t.Parallel()

	cf := newContextFactory()

	for uc, tc := range map[string]struct {
		requestPath     string
		path            string
		rawPath         string
		rawQuery        string
		hasEncodedSlash bool
		forceQuery      bool
	}{
		"explicitly empty query": {
			requestPath: "/test?",
			path:        "/test",
			rawPath:     "/test",
			forceQuery:  true,
		},
		"regular path": {
			requestPath: "/test/baz?bar=moo%23foobar",
			path:        "/test/baz",
			rawPath:     "/test/baz",
			rawQuery:    "bar=moo%23foobar",
		},
		"escaped characters": {
			requestPath:     "/test%2Ffoo/bar/%5Bval%5D?foo=bar",
			path:            "/test/foo/bar/[val]",
			rawPath:         "/test%2Ffoo/bar/%5Bval%5D",
			rawQuery:        "foo=bar",
			hasEncodedSlash: true,
		},
		"dot segments": {
			requestPath: "/bar/../test/foo/%5Bval%5D?bar=foo",
			path:        "/test/foo/[val]",
			rawPath:     "/test/foo/%5Bval%5D",
			rawQuery:    "bar=foo",
		},
		"encoded slash is retained if another byte requires escaping": {
			requestPath:     "/files/a%2Fb|",
			path:            "/files/a/b|",
			rawPath:         "/files/a%2Fb%7C",
			hasEncodedSlash: true,
		},
		"slash erased by normalization": {
			requestPath:     "/api/a%2fb/../c",
			path:            "/api/c",
			rawPath:         "/api/c",
			hasEncodedSlash: true,
		},
		"encoded separator before literal parent segment": {
			requestPath:     "/metrics/%2f/../metrics",
			path:            "/metrics/metrics",
			rawPath:         "/metrics/metrics",
			hasEncodedSlash: true,
		},
		"encoded dot within filename": {
			requestPath: "/files/report%2Epdf",
			path:        "/files/report.pdf",
			rawPath:     "/files/report%2Epdf",
		},
		"query escaped slash does not count": {
			requestPath: "/public?next=%2F",
			path:        "/public",
			rawPath:     "/public",
			rawQuery:    "next=%2F",
		},
		"trailing slash": {
			requestPath: "/bar/baz/",
			path:        "/bar/baz/",
			rawPath:     "/bar/baz/",
		},
		"root path": {
			requestPath: "/",
			path:        "/",
			rawPath:     "/",
		},
		"adjacent slashes": {
			requestPath: "/api//admin",
			path:        "/api/admin",
			rawPath:     "/api/admin",
		},
	} {
		t.Run(uc, func(t *testing.T) {
			t.Parallel()

			ctx, err := cf.Create(
				t.Context(),
				&envoy_auth.CheckRequest{
					Attributes: &envoy_auth.AttributeContext{
						Request: &envoy_auth.AttributeContext_Request{
							Http: &envoy_auth.AttributeContext_HttpRequest{
								Path: tc.requestPath,
							},
						},
					},
				},
			)
			require.NoError(t, err)

			defer cf.Destroy(ctx)

			assert.Equal(t, tc.path, ctx.Request().URL.Path)
			assert.Equal(t, tc.rawPath, ctx.Request().URL.RawPath)
			assert.Equal(t, tc.rawPath, ctx.Request().URL.EscapedPath())
			assert.Equal(t, tc.rawQuery, ctx.Request().URL.RawQuery)
			assert.Equal(t, tc.forceQuery, ctx.Request().URL.ForceQuery)
			assert.Equal(t, tc.hasEncodedSlash, ctx.OriginalPathContainsEncodedSlash())
		})
	}
}

func TestRequestContextInitInvalidURI(t *testing.T) {
	t.Parallel()

	for name, path := range map[string]string{
		"invalid path parameter escape": "/admin/settings;x=%",
		"invalid hex escape":            "/admin/%zz",
		"literal fragment delimiter":    "/metrics#fragment",
		"pathless absolute URI":         "http://admin",
		"empty path":                    "",
		"encoded dot segment":           "/metrics/%2e/../metrics",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			req := &envoy_auth.CheckRequest{
				Attributes: &envoy_auth.AttributeContext{
					Request: &envoy_auth.AttributeContext_Request{
						Http: &envoy_auth.AttributeContext_HttpRequest{Path: path},
					},
				},
			}

			rc := newRequestContext()
			err := rc.Init(t.Context(), req)

			require.ErrorIs(t, err, errInvalidRequestURI)
		})
	}
}

func TestContextFactoryRejectsInvalidURI(t *testing.T) {
	t.Parallel()

	cf := newContextFactory()
	req := &envoy_auth.CheckRequest{
		Attributes: &envoy_auth.AttributeContext{
			Request: &envoy_auth.AttributeContext_Request{
				Http: &envoy_auth.AttributeContext_HttpRequest{Path: "/admin/%zz"},
			},
		},
	}

	ctx, err := cf.Create(t.Context(), req)

	require.ErrorIs(t, err, errInvalidRequestURI)
	assert.Nil(t, ctx)

	req.Attributes.Request.Http.Path = "/admin"
	ctx, err = cf.Create(t.Context(), req)
	require.NoError(t, err)
	defer cf.Destroy(ctx)

	assert.Equal(t, "/admin", ctx.Request().URL.Path)
}

func TestRequestContextFinalize(t *testing.T) {
	t.Parallel()

	cf := newContextFactory()

	findHeader := func(headers []*corev3.HeaderValueOption, name string) *corev3.HeaderValue {
		for _, header := range headers {
			if header.GetHeader().GetKey() == name {
				return header.GetHeader()
			}
		}

		return nil
	}

	for uc, tc := range map[string]struct {
		cookie        string
		updateContext func(t *testing.T, ctx heimdall.RequestContext)
		assert        func(t *testing.T, err error, response *envoy_auth.CheckResponse)
	}{
		"successful with some different header": {
			updateContext: func(t *testing.T, ctx heimdall.RequestContext) {
				t.Helper()

				ctx.AddHeaderForUpstream("x-for-upstream-1", "some-value-1")
				ctx.AddHeaderForUpstream("x-for-upstream-2", "some-value-2")
				ctx.AddHeaderForUpstream("x-for-upstream-1", "some-value-3")
			},
			assert: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, response)

				assert.Equal(t, int32(codes.OK), response.GetStatus().GetCode())

				okResponse := response.GetOkResponse()
				require.NotNil(t, okResponse)

				require.Len(t, okResponse.GetHeaders(), 2)

				header := findHeader(okResponse.GetHeaders(), "X-For-Upstream-1")
				require.NotNil(t, header)
				assert.Equal(t, "some-value-1,some-value-3", header.GetValue())

				header = findHeader(okResponse.GetHeaders(), "X-For-Upstream-2")
				require.NotNil(t, header)
				assert.Equal(t, "some-value-2", header.GetValue())
			},
		},
		"successful with multiple header with same name but different values": {
			updateContext: func(t *testing.T, ctx heimdall.RequestContext) {
				t.Helper()

				ctx.AddHeaderForUpstream("x-for-upstream-1", "some-value-1")
				ctx.AddHeaderForUpstream("x-for-upstream-1", "some-value-2")
				ctx.AddHeaderForUpstream("x-for-upstream-1", "some-value-3")
			},
			assert: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, response)

				assert.Equal(t, int32(codes.OK), response.GetStatus().GetCode())

				okResponse := response.GetOkResponse()
				require.NotNil(t, okResponse)

				require.Len(t, okResponse.GetHeaders(), 1)

				header := findHeader(okResponse.GetHeaders(), "X-For-Upstream-1")
				require.NotNil(t, header)
				assert.Equal(t, "some-value-1,some-value-2,some-value-3", header.GetValue())
			},
		},
		"successful with some cookies": {
			updateContext: func(t *testing.T, ctx heimdall.RequestContext) {
				t.Helper()

				ctx.AddCookieForUpstream("foo", "value-1")
				ctx.AddCookieForUpstream("some-other-cookie", "value-2")
			},
			assert: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, response)

				assert.Equal(t, int32(codes.OK), response.GetStatus().GetCode())

				okResponse := response.GetOkResponse()
				require.NotNil(t, okResponse)

				require.Len(t, okResponse.GetHeaders(), 1)
				assert.Equal(t, "Cookie", okResponse.GetHeaders()[0].GetHeader().GetKey())

				assert.Equal(t, "bar=foo; foo=value-1; some-other-cookie=value-2",
					okResponse.GetHeaders()[0].GetHeader().GetValue())
			},
		},
		"successful with multiple header and cookie": {
			updateContext: func(t *testing.T, ctx heimdall.RequestContext) {
				t.Helper()

				ctx.AddHeaderForUpstream("x-for-upstream", "some-value")
				ctx.AddCookieForUpstream("some-cookie", "value-1")
			},
			assert: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, response)

				assert.Equal(t, int32(codes.OK), response.GetStatus().GetCode())

				okResponse := response.GetOkResponse()
				require.NotNil(t, okResponse)

				require.Len(t, okResponse.GetHeaders(), 2)

				header := findHeader(okResponse.GetHeaders(), "X-For-Upstream")
				require.NotNil(t, header)
				assert.Equal(t, "some-value", header.GetValue())

				header = findHeader(okResponse.GetHeaders(), "Cookie")
				require.NotNil(t, header)
				assert.Equal(t, "bar=foo; foo=baz; some-cookie=value-1", header.GetValue())
			},
		},
		"malformed input cookies prevent successful decision": {
			cookie: "valid=one; malformed",
			updateContext: func(t *testing.T, ctx heimdall.RequestContext) {
				t.Helper()

				ctx.AddHeaderForUpstream("x-for-upstream", "some-value")
				ctx.AddCookieForUpstream("some-cookie", "value-1")
			},
			assert: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.ErrorIs(t, err, heimdall.ErrArgument)
				require.Nil(t, response)
			},
		},
		"erroneous with header and cookie": {
			updateContext: func(t *testing.T, ctx heimdall.RequestContext) {
				t.Helper()

				ctx.SetPipelineError(errors.New("test error"))
				ctx.AddHeaderForUpstream("x-for-upstream", "some-value")
				ctx.AddCookieForUpstream("some-cookie", "value-1")
				ctx.AddCookieForUpstream("some-other-cookie", "value-2")
			},
			assert: func(t *testing.T, err error, response *envoy_auth.CheckResponse) {
				t.Helper()

				require.Error(t, err)
				assert.Equal(t, "test error", err.Error())
				require.Nil(t, response)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			httpReq := &envoy_auth.AttributeContext_HttpRequest{
				Method:   http.MethodPatch,
				Scheme:   "https",
				Host:     "foo.bar:8080",
				Path:     "/test",
				Query:    "bar=moo",
				Fragment: "foobar",
				Body:     "content=heimdall",
				RawBody:  []byte("content=heimdall"),
				Headers: map[string]string{
					"x-foo-bar":    "barfoo",
					"cookie":       "bar=foo;foo=baz",
					"content-type": "application/x-www-form-urlencoded",
				},
			}

			if tc.cookie != "" {
				httpReq.Headers["cookie"] = tc.cookie
			}

			checkReq := &envoy_auth.CheckRequest{
				Attributes: &envoy_auth.AttributeContext{
					Request: &envoy_auth.AttributeContext_Request{
						Http: httpReq,
					},
				},
			}

			ctx, err := cf.Create(t.Context(), checkReq)
			require.NoError(t, err)

			defer cf.Destroy(ctx)

			tc.updateContext(t, ctx)

			// WHEN
			resp, err := ctx.Finalize()

			// THEN
			tc.assert(t, err, resp)
		})
	}
}

func TestRequestContextBody(t *testing.T) {
	t.Parallel()

	cf := newContextFactory()

	for uc, tc := range map[string]struct {
		ct     string
		body   []byte
		expect any
	}{
		"No body": {
			ct:     "empty",
			body:   nil,
			expect: "",
		},
		"Empty body": {
			ct:     "empty",
			body:   []byte(""),
			expect: "",
		},
		"Wrong content type": {
			ct:     "application/json",
			body:   []byte("foo: bar"),
			expect: "foo: bar",
		},
		"x-www-form-urlencoded encoded": {
			ct:     "application/x-www-form-urlencoded; charset=utf-8",
			body:   []byte("content=heimdall"),
			expect: map[string]any{"content": []string{"heimdall"}},
		},
		"json encoded": {
			ct:     "application/json; charset=utf-8",
			body:   []byte(`{ "content": "heimdall" }`),
			expect: map[string]any{"content": "heimdall"},
		},
		"json encoded array": {
			ct:     "application/json; charset=utf-8",
			body:   []byte(`[{"content": "heimdall"}]`),
			expect: []any{map[string]any{"content": "heimdall"}},
		},
		"json encoded scalar string": {
			ct:     "application/json; charset=utf-8",
			body:   []byte(`"heimdall"`),
			expect: "heimdall",
		},
		"json encoded scalar number": {
			ct:     "application/json; charset=utf-8",
			body:   []byte(`42`),
			expect: float64(42),
		},
		"json encoded scalar bool": {
			ct:     "application/json; charset=utf-8",
			body:   []byte(`true`),
			expect: true,
		},
		"json encoded null": {
			ct:     "application/json; charset=utf-8",
			body:   []byte(`null`),
			expect: nil,
		},
		"yaml encoded": {
			ct:     "application/yaml; charset=utf-8",
			body:   []byte("content: heimdall"),
			expect: map[string]any{"content": "heimdall"},
		},
		"yaml encoded sequence": {
			ct:     "application/yaml; charset=utf-8",
			body:   []byte("- content: heimdall\n"),
			expect: []any{map[string]any{"content": "heimdall"}},
		},
		"yaml encoded scalar": {
			ct:     "application/yaml; charset=utf-8",
			body:   []byte("heimdall\n"),
			expect: "heimdall",
		},
		"plain text": {
			ct:     "text/plain",
			body:   []byte("content=heimdall"),
			expect: "content=heimdall",
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			ctx, err := cf.Create(
				t.Context(),
				&envoy_auth.CheckRequest{
					Attributes: &envoy_auth.AttributeContext{
						Request: &envoy_auth.AttributeContext_Request{
							Http: &envoy_auth.AttributeContext_HttpRequest{
								Path:    "/test",
								RawBody: tc.body,
								Headers: map[string]string{"content-type": tc.ct},
							},
						},
					},
				},
			)
			require.NoError(t, err)

			defer cf.Destroy(ctx)

			// WHEN
			data := ctx.Request().Body()

			// THEN
			assert.Equal(t, tc.expect, data)
		})
	}
}

func TestRequestContextRequestURLCaptures(t *testing.T) {
	t.Parallel()

	// GIVEN
	cf := newContextFactory()
	ctx, err := cf.Create(
		t.Context(),
		&envoy_auth.CheckRequest{
			Attributes: &envoy_auth.AttributeContext{
				Request: &envoy_auth.AttributeContext_Request{
					Http: &envoy_auth.AttributeContext_HttpRequest{
						Path:    "/test",
						RawBody: []byte("foo"),
						Headers: map[string]string{"content-type": "application/json"},
					},
				},
			},
		},
	)
	require.NoError(t, err)

	defer cf.Destroy(ctx)

	ctx.Request().URL.Captures = map[string]string{"a": "b"}

	// WHEN
	captures := ctx.Request().URL.Captures

	// THEN
	require.Len(t, captures, 1)
	assert.Equal(t, "b", captures["a"])
}

func TestRequestContextReset(t *testing.T) {
	t.Parallel()

	checkReq := &envoy_auth.CheckRequest{
		Attributes: &envoy_auth.AttributeContext{
			Request: &envoy_auth.AttributeContext_Request{
				Http: &envoy_auth.AttributeContext_HttpRequest{
					Method:  http.MethodPatch,
					Scheme:  "https",
					Host:    "foo.bar:8080",
					Path:    "/test%2Fone",
					Query:   "bar=moo",
					RawBody: []byte(`{ "content": "heimdall" }`),
					Headers: map[string]string{
						"content-type":    "application/json",
						"x-forwarded-for": "127.0.0.1",
						"cookie":          `session="some_value"`,
					},
				},
			},
		},
	}

	grpcCtx := peer.NewContext(context.TODO(), &peer.Peer{
		Addr: &net.TCPAddr{
			IP:   net.ParseIP("192.168.1.1"),
			Port: 12345,
		},
	})

	// GIVEN
	ctx := newRequestContext()
	require.NoError(t, ctx.Init(grpcCtx, checkReq))
	require.True(t, ctx.OriginalPathContainsEncodedSlash())
	require.Equal(t, "some_value", ctx.Cookie("session"))
	ctx.Request().URL.Captures = map[string]string{"b": "a"}
	ctx.SetPipelineError(errors.New("test error"))
	_ = ctx.Body()
	ctx.Outputs()["a"] = "b"
	ctx.Results()["a"] = heimdall.NewResult("b")
	ctx.AddCookieForUpstream("foo", "bar")
	ctx.AddHeaderForUpstream("bar", "foo")
	_ = ctx.Headers()

	require.Equal(
		t,
		[]string{"127.0.0.1", "192.168.1.1"},
		ctx.Request().ClientIPAddresses,
	)

	// WHEN
	ctx.Reset()

	// THEN
	require.Nil(t, ctx.ctx)
	require.False(t, ctx.OriginalPathContainsEncodedSlash())
	require.Nil(t, ctx.reqHeaders)
	require.Nil(t, ctx.reqRawBody)
	require.Nil(t, ctx.savedBody)
	require.NoError(t, ctx.err)
	require.NotNil(t, ctx.outputs)
	require.Empty(t, ctx.outputs)
	require.NotNil(t, ctx.results)
	require.Empty(t, ctx.results)
	require.NotNil(t, ctx.upstreamCookies)
	require.Empty(t, ctx.upstreamCookies)
	require.NotNil(t, ctx.upstreamHeaders)
	require.Empty(t, ctx.upstreamHeaders)
	require.NotNil(t, ctx.hmdlReq)
	require.NotNil(t, ctx.hmdlReq.URL)
	require.Empty(t, ctx.hmdlReq.URL.URL)
	require.Empty(t, ctx.hmdlReq.Method)
	require.NotNil(t, ctx.hmdlReq.URL.Captures)
	require.Empty(t, ctx.hmdlReq.URL.Captures)
	require.NotNil(t, ctx.hmdlReq.ClientIPAddresses)
	require.Empty(t, ctx.hmdlReq.ClientIPAddresses)
	require.Equal(t, 10, cap(ctx.hmdlReq.ClientIPAddresses))
	require.NotNil(t, ctx.reqCookies)
	require.Empty(t, ctx.reqCookies)
}

func TestRequestContextHeader(t *testing.T) {
	t.Parallel()

	cf := newContextFactory()

	for uc, tc := range map[string]struct {
		name     string
		expected string
	}{
		"canonical header name": {
			name:     "X-Foo",
			expected: "bar",
		},
		"lowercase header name": {
			name:     "x-foo",
			expected: "bar",
		},
		"uppercase header name": {
			name:     "X-FOO",
			expected: "bar",
		},
		"mixed case header name": {
			name:     "x-FoO",
			expected: "bar",
		},
		"unknown header": {
			name:     "X-Bar",
			expected: "",
		},
		"lowercase host header": {
			name:     "host",
			expected: "foo.bar",
		},
	} {
		t.Run(uc, func(t *testing.T) {
			t.Parallel()

			ctx, err := cf.Create(
				t.Context(),
				&envoy_auth.CheckRequest{
					Attributes: &envoy_auth.AttributeContext{
						Request: &envoy_auth.AttributeContext_Request{
							Http: &envoy_auth.AttributeContext_HttpRequest{
								Host: "FoO.Bar",
								Path: "/",
								Headers: map[string]string{
									"x-foo": "bar",
								},
							},
						},
					},
				},
			)
			require.NoError(t, err)

			defer cf.Destroy(ctx)

			assert.Equal(t, tc.expected, ctx.Request().Header(tc.name))
		})
	}
}

func TestRequestClientIPs(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		headers  map[string]string
		expected []string
	}{
		"neither Forwarded, nor X-Forwarded-For headers are present": {
			headers: map[string]string{},
			expected: []string{
				"192.0.2.1",
			},
		},
		"only Forwarded header is present": {
			headers: map[string]string{
				"Forwarded": "proto=http;for=127.0.0.1, proto=https;for=192.168.12.125",
			},
			expected: []string{
				"127.0.0.1",
				"192.168.12.125",
				"192.0.2.1",
			},
		},
		"only X-Forwarded-For header is present": {
			headers: map[string]string{
				"X-Forwarded-For": "127.0.0.1, 192.168.12.125",
			},
			expected: []string{
				"127.0.0.1",
				"192.168.12.125",
				"192.0.2.1",
			},
		},
		"Forwarded and X-Forwarded-For headers are present": {
			headers: map[string]string{
				"X-Forwarded-For": "127.0.0.2, 192.168.12.126",
				"Forwarded":       "proto=http;for=127.0.0.3, proto=http;for=192.168.12.127",
			},
			expected: []string{
				"127.0.0.3",
				"192.168.12.127",
				"192.0.2.1",
			},
		},
		"X-Forwarded-For contains multiple and empty values": {
			headers: map[string]string{
				"X-Forwarded-For": "127.0.0.1, 192.168.1.1, 10.0.0.2,   ",
			},
			expected: []string{
				"127.0.0.1",
				"192.168.1.1",
				"10.0.0.2",
				"192.0.2.1",
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			md := metadata.New(nil)
			md.Set("x-forwarded-for", "203.0.113.1")

			ctx := metadata.NewIncomingContext(t.Context(), md)
			ctx = peer.NewContext(ctx, &peer.Peer{
				Addr: &net.TCPAddr{
					IP:   net.ParseIP("192.0.2.1"),
					Port: 12345,
				},
			})

			// WHEN
			ips := requestClientIPs(
				ctx,
				make([]string, 0, 10),
				tc.headers,
			)

			// THEN
			assert.Equal(t, tc.expected, ips)
		})
	}
}
