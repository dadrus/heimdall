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

package requestcontext

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dadrus/heimdall/internal/heimdall"
)

func TestRequestClientIPs(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		configureRequest func(t *testing.T, req *http.Request)
		assert           func(t *testing.T, ips []string)
	}{
		"neither Forwarded, not X-Forwarded-For headers are present": {
			func(t *testing.T, _ *http.Request) { t.Helper() },
			func(t *testing.T, ips []string) {
				t.Helper()

				require.Len(t, ips, 1)
				assert.Contains(t, ips, "192.0.2.1")
			},
		},
		"only Forwarded header is present": {
			func(t *testing.T, req *http.Request) {
				t.Helper()

				req.Header.Set("Forwarded", "proto=http;for=127.0.0.1, proto=https;for=192.168.12.125")
			},
			func(t *testing.T, ips []string) {
				t.Helper()

				require.Len(t, ips, 3)

				assert.Equal(t, "127.0.0.1", ips[0])
				assert.Equal(t, "192.168.12.125", ips[1])
				assert.Equal(t, "192.0.2.1", ips[2])
			},
		},
		"only X-Forwarded-For header is present": {
			func(t *testing.T, req *http.Request) {
				t.Helper()

				req.Header.Set("X-Forwarded-For", "127.0.0.1, 192.168.12.125")
			},
			func(t *testing.T, ips []string) {
				t.Helper()

				require.Len(t, ips, 3)

				assert.Equal(t, "127.0.0.1", ips[0])
				assert.Equal(t, "192.168.12.125", ips[1])
				assert.Equal(t, "192.0.2.1", ips[2])
			},
		},
		"X-Forwarded-For appears multiple times": {
			func(t *testing.T, req *http.Request) {
				t.Helper()

				req.Header.Add("X-Forwarded-For", "127.0.0.1")
				req.Header.Add("X-Forwarded-For", "192.168.12.125")
			},
			func(t *testing.T, ips []string) {
				t.Helper()

				require.Len(t, ips, 3)

				assert.Equal(t, "127.0.0.1", ips[0])
				assert.Equal(t, "192.168.12.125", ips[1])
				assert.Equal(t, "192.0.2.1", ips[2])
			},
		},
		"Forwarded and X-Forwarded-For headers are present": {
			func(t *testing.T, req *http.Request) {
				t.Helper()

				req.Header.Set("X-Forwarded-For", "127.0.0.2, 192.168.12.126")
				req.Header.Set("Forwarded", "proto=http;for=127.0.0.3, proto=http;for=192.168.12.127")
			},
			func(t *testing.T, ips []string) {
				t.Helper()

				require.Len(t, ips, 3)

				assert.Equal(t, "127.0.0.3", ips[0])
				assert.Equal(t, "192.168.12.127", ips[1])
				assert.Equal(t, "192.0.2.1", ips[2])
			},
		},
		"Forwarded appears multiple times": {
			func(t *testing.T, req *http.Request) {
				t.Helper()

				req.Header.Add("Forwarded", "proto=http;for=127.0.0.1")
				req.Header.Add("Forwarded", "proto=https;for=192.168.12.125")
			},
			func(t *testing.T, ips []string) {
				t.Helper()

				require.Len(t, ips, 3)

				assert.Equal(t, "127.0.0.1", ips[0])
				assert.Equal(t, "192.168.12.125", ips[1])
				assert.Equal(t, "192.0.2.1", ips[2])
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			req := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "https://foo.bar/test", nil)
			tc.configureRequest(t, req)

			rc := New()

			// WHEN
			err := rc.Init(req)

			// THEN
			require.NoError(t, err)
			tc.assert(t, rc.hmdlReq.ClientIPAddresses)
		})
	}
}

func TestRequestContextHeaders(t *testing.T) {
	t.Parallel()

	// GIVEN
	req := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "https://FoO.Baz/test", nil)
	req.Header.Set("X-Foo-Bar", "foo")
	req.Header.Add("X-Foo-Bar", "bar")

	ctx := New()
	require.NoError(t, ctx.Init(req))

	// WHEN
	headers := ctx.Request().Headers()

	// THEN
	require.Len(t, headers, 2)
	assert.Equal(t, "foo,bar", headers["X-Foo-Bar"])
	assert.Equal(t, "foo.baz", headers["Host"])
}

func TestRequestContextHeader(t *testing.T) {
	t.Parallel()

	// GIVEN
	req := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "https://Foo.bar/test", nil)
	req.Header.Set("X-Foo-Bar", "foo")
	req.Header.Add("X-Foo-Bar", "bar")
	req.Host = "Bar.foo"

	ctx := New()
	require.NoError(t, ctx.Init(req))

	// WHEN
	xFooBarValue := ctx.Request().Header("X-Foo-Bar")
	hostValue := ctx.Request().Header("Host")
	emptyValue := ctx.Request().Header("X-Not-Present")

	// THEN
	assert.Equal(t, "foo,bar", xFooBarValue)
	assert.Equal(t, "bar.foo", hostValue)
	assert.Empty(t, emptyValue)
}

func TestRequestContextCookie(t *testing.T) {
	t.Parallel()

	// GIVEN
	req := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "https://foo.bar/test", nil)
	req.Header.Set("Cookie", "foo=bar; bar=baz")

	ctx := New()
	require.NoError(t, ctx.Init(req))

	// WHEN
	value1 := ctx.Request().Cookie("bar")
	value2 := ctx.Request().Cookie("baz")

	// THEN
	assert.Equal(t, "baz", value1)
	assert.Empty(t, value2)
}

func TestRequestContextBody(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		ct     string
		body   io.Reader
		expect any
	}{
		"No body": {
			ct:     "empty",
			body:   nil,
			expect: "",
		},
		"Empty body": {
			ct:     "empty",
			body:   bytes.NewBufferString(""),
			expect: "",
		},
		"Wrong content type": {
			ct:     "application/json",
			body:   bytes.NewBufferString("foo: bar"),
			expect: "foo: bar",
		},
		"x-www-form-urlencoded encoded": {
			ct:     "application/x-www-form-urlencoded; charset=utf-8",
			body:   bytes.NewBufferString("content=heimdall"),
			expect: map[string]any{"content": []string{"heimdall"}},
		},
		"json encoded": {
			ct:     "application/json; charset=utf-8",
			body:   bytes.NewBufferString(`{ "content": "heimdall" }`),
			expect: map[string]any{"content": "heimdall"},
		},
		"json encoded array": {
			ct:     "application/json; charset=utf-8",
			body:   bytes.NewBufferString(`[{"content": "heimdall"}]`),
			expect: []any{map[string]any{"content": "heimdall"}},
		},
		"json encoded scalar string": {
			ct:     "application/json; charset=utf-8",
			body:   bytes.NewBufferString(`"heimdall"`),
			expect: "heimdall",
		},
		"json encoded scalar number": {
			ct:     "application/json; charset=utf-8",
			body:   bytes.NewBufferString(`42`),
			expect: float64(42),
		},
		"json encoded scalar bool": {
			ct:     "application/json; charset=utf-8",
			body:   bytes.NewBufferString(`true`),
			expect: true,
		},
		"json encoded null": {
			ct:     "application/json; charset=utf-8",
			body:   bytes.NewBufferString(`null`),
			expect: nil,
		},
		"yaml encoded": {
			ct:     "application/yaml; charset=utf-8",
			body:   bytes.NewBufferString("content: heimdall"),
			expect: map[string]any{"content": "heimdall"},
		},
		"yaml encoded sequence": {
			ct:     "application/yaml; charset=utf-8",
			body:   bytes.NewBufferString("- content: heimdall\n"),
			expect: []any{map[string]any{"content": "heimdall"}},
		},
		"yaml encoded scalar": {
			ct:     "application/yaml; charset=utf-8",
			body:   bytes.NewBufferString("heimdall\n"),
			expect: "heimdall",
		},
		"plain text": {
			ct:     "text/plain",
			body:   bytes.NewBufferString("content=heimdall"),
			expect: "content=heimdall",
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "https://foo.bar/test", tc.body)
			req.Header.Set("Content-Type", tc.ct)

			ctx := New()
			require.NoError(t, ctx.Init(req))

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
	ctx := New()
	err := ctx.Init(httptest.NewRequestWithContext(
		t.Context(),
		http.MethodHead,
		"https://foo.bar/test",
		nil,
	))
	require.NoError(t, err)

	ctx.Request().URL.Captures = map[string]string{"a": "b"}

	// WHEN
	captures := ctx.Request().URL.Captures
	require.Len(t, captures, 1)
	assert.Equal(t, "b", captures["a"])
}

func TestRequestContextReset(t *testing.T) {
	t.Parallel()

	// GIVEN
	req := httptest.NewRequestWithContext(
		t.Context(),
		http.MethodHead,
		"https://foo.bar/test%2Fone",
		bytes.NewBufferString(`{ "content": "heimdall" }`),
	)
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	ctx := New()
	require.NoError(t, ctx.Init(req))
	require.True(t, ctx.OriginalPathContainsEncodedSlash())
	ctx.Request().URL.Captures = map[string]string{"a": "b"}
	ctx.SetPipelineError(errors.New("pipeline error"))
	_ = ctx.Body()
	ctx.Outputs()["a"] = "b"
	ctx.Results()["a"] = heimdall.NewResult("b")
	ctx.AddCookieForUpstream("foo", "bar")
	ctx.AddHeaderForUpstream("bar", "foo")
	_ = ctx.Headers()

	// WHEN
	ctx.Reset()

	// THEN
	require.Nil(t, ctx.savedBody)
	require.NoError(t, ctx.err)
	require.Nil(t, ctx.req)
	require.False(t, ctx.OriginalPathContainsEncodedSlash())
	require.NotNil(t, ctx.outputs)
	require.Empty(t, ctx.outputs)
	require.NotNil(t, ctx.results)
	require.Empty(t, ctx.results)
	require.NotNil(t, ctx.headers)
	require.Empty(t, ctx.headers)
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

	plain := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "https://foo.bar/plain", nil)
	require.NoError(t, ctx.Init(plain))
	assert.False(t, ctx.OriginalPathContainsEncodedSlash())
}

func TestMergeUpstreamCookies(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		original  []string
		overlay   []string
		mutations map[string]string
		expected  string
		err       error
	}{
		"no mutations leave the original and the overlay untouched": {
			original: []string{"malformed"},
			overlay:  []string{"also-malformed"},
		},
		"no incoming cookies": {
			mutations: map[string]string{"session": "new", "empty": ""},
			expected:  "empty=; session=new",
		},
		"replace all matching cookies across header fields and preserve others": {
			original:  []string{`session=old; keep="value"; keep=another`, `session=older; Session=case-sensitive; empty=`},
			mutations: map[string]string{"session": "new", "new-cookie": "value"},
			expected:  `keep="value"; keep=another; Session=case-sensitive; empty=; new-cookie=value; session=new`,
		},
		"mutate the overlay instead of the original header": {
			original:  []string{"malformed"},
			overlay:   []string{"session=old; keep=overlay", "session=older"},
			mutations: map[string]string{"session": "new"},
			expected:  "keep=overlay; session=new",
		},
		"explicitly empty Cookie header": {
			original:  []string{""},
			mutations: map[string]string{"session": "new"},
			err:       heimdall.ErrArgument,
		},
		"malformed original header does not result in a partial merge": {
			original:  []string{"session=old", `other="unterminated`},
			mutations: map[string]string{"session": "new"},
			err:       heimdall.ErrArgument,
		},
		"malformed overlay does not fall back to the original header": {
			original:  []string{"session=old"},
			overlay:   []string{"session=older; malformed"},
			mutations: map[string]string{"session": "new"},
			err:       heimdall.ErrInternal,
		},
		"explicitly empty overlay is not ignored": {
			original:  []string{"session=old"},
			overlay:   []string{""},
			mutations: map[string]string{"session": "new"},
			err:       heimdall.ErrInternal,
		},
		"invalid cookie name": {
			mutations: map[string]string{"bad name": "value"},
			err:       heimdall.ErrInternal,
		},
		"invalid value does not publish other valid mutations": {
			overlay:   []string{"session=old; keep=one"},
			mutations: map[string]string{"session": "new", "z-invalid": "bad;value"},
			err:       heimdall.ErrInternal,
		},
		"cookie serialization preserves the value and handles quoting": {
			original:  []string{`keep="value"`},
			mutations: map[string]string{"session": "new value", "comma": "a,b"},
			expected:  `keep="value"; comma="a,b"; session="new value"`,
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			headers := http.Header{"X-Other": {"keep"}}
			if tc.overlay != nil {
				headers["Cookie"] = slices.Clone(tc.overlay)
			}

			expected := headers.Clone()
			if tc.expected != "" {
				expected.Set("Cookie", tc.expected)
			}

			original := slices.Clone(tc.original)
			mutations := maps.Clone(tc.mutations)

			// WHEN
			err := MergeUpstreamCookies(original, headers, mutations)

			// THEN
			if tc.err != nil {
				require.ErrorIs(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}

			assert.Equal(t, expected, headers)
			assert.Equal(t, tc.original, original)
			assert.Equal(t, tc.mutations, mutations)
		})
	}
}
