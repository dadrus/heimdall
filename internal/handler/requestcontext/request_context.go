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
	"context"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"github.com/dadrus/heimdall/internal/heimdall"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/contenttype"
	"github.com/dadrus/heimdall/internal/x/errorchain"
	"github.com/dadrus/heimdall/internal/x/httpx"
)

type RequestContext struct {
	upstreamHeaders http.Header
	upstreamCookies map[string]string
	hmdlReq         *heimdall.Request
	req             *http.Request

	originalPathContainsEncodedSlash bool

	// the following properties are created lazy and cached
	err       error
	savedBody any
	headers   map[string]string
	outputs   map[string]any
	results   heimdall.Results
}

func New() *RequestContext {
	rc := &RequestContext{
		upstreamHeaders: make(http.Header, 6),
		upstreamCookies: make(map[string]string, 4),
		outputs:         make(map[string]any, 10),
		results:         make(heimdall.Results, 10),
		headers:         make(map[string]string, 10),
	}

	rc.hmdlReq = &heimdall.Request{
		RequestFunctions:  rc,
		URL:               &heimdall.URL{},
		ClientIPAddresses: make([]string, 0, 10),
	}

	return rc
}

func (r *RequestContext) Init(req *http.Request) error {
	requestURL, hasEncodedSlash, err := extractURL(req)
	if err != nil {
		return err
	}

	r.req = req
	r.originalPathContainsEncodedSlash = hasEncodedSlash
	r.hmdlReq.Method = extractMethod(req)
	r.hmdlReq.URL.URL = requestURL
	r.hmdlReq.ClientIPAddresses = requestClientIPs(r.hmdlReq.ClientIPAddresses, req)

	return nil
}

func (r *RequestContext) Reset() {
	r.savedBody = nil
	r.err = nil
	r.req = nil
	r.originalPathContainsEncodedSlash = false

	clear(r.outputs)
	clear(r.results)
	clear(r.headers)
	clear(r.upstreamCookies)
	clear(r.upstreamHeaders)

	r.hmdlReq.URL.URL = url.URL{}
	r.hmdlReq.Method = ""
	r.hmdlReq.ClientIPAddresses = r.hmdlReq.ClientIPAddresses[:0]
	clear(r.hmdlReq.URL.Captures)
}

func (r *RequestContext) Header(name string) string {
	key := textproto.CanonicalMIMEHeaderKey(name)
	if key == "Host" {
		return r.hmdlReq.URL.Host
	}

	return strings.Join(r.req.Header.Values(key), ",")
}

func (r *RequestContext) Cookie(name string) string {
	if cookie, err := r.req.Cookie(name); err == nil {
		return cookie.Value
	}

	return ""
}

func (r *RequestContext) Headers() map[string]string {
	if len(r.headers) == 0 {
		r.headers["Host"] = r.hmdlReq.URL.Host
		for k, v := range r.req.Header {
			r.headers[textproto.CanonicalMIMEHeaderKey(k)] = strings.Join(v, ",")
		}
	}

	return r.headers
}

func (r *RequestContext) Body() any {
	if r.req.Body == nil || r.req.Body == http.NoBody {
		return ""
	}

	if r.savedBody == nil {
		// drain body by reading its contents into memory and preserving
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(r.req.Body); err != nil {
			return ""
		}

		if err := r.req.Body.Close(); err != nil {
			return ""
		}

		body := buf.Bytes()
		r.req.Body = io.NopCloser(bytes.NewReader(body))

		decoder, err := contenttype.NewDecoder(r.Header("Content-Type"))
		if err != nil {
			r.savedBody = string(body)

			return r.savedBody
		}

		data, err := decoder.Decode(body)
		if err != nil {
			r.savedBody = string(body)

			return r.savedBody
		}

		r.savedBody = data
	}

	return r.savedBody
}

func (r *RequestContext) Request() *heimdall.Request { return r.hmdlReq }
func (r *RequestContext) OriginalPathContainsEncodedSlash() bool {
	return r.originalPathContainsEncodedSlash
}

func (r *RequestContext) AddHeaderForUpstream(name, value string) { r.upstreamHeaders.Add(name, value) }
func (r *RequestContext) UpstreamHeaders() http.Header            { return r.upstreamHeaders }
func (r *RequestContext) AddCookieForUpstream(name, value string) { r.upstreamCookies[name] = value }
func (r *RequestContext) UpstreamCookies() map[string]string      { return r.upstreamCookies }
func (r *RequestContext) Context() context.Context                { return r.req.Context() }
func (r *RequestContext) SetPipelineError(err error)              { r.err = err }
func (r *RequestContext) PipelineError() error                    { return r.err }
func (r *RequestContext) Outputs() map[string]any                 { return r.outputs }
func (r *RequestContext) Results() heimdall.Results               { return r.results }

func (r *RequestContext) MergeUpstreamCookies() error {
	if len(r.upstreamCookies) == 0 {
		return nil
	}

	values := r.req.Header.Values("Cookie")
	// Do not reintroduce a hop-by-hop Cookie header removed by the HTTP proxy.
	for _, connection := range r.req.Header.Values("Connection") {
		for name := range strings.SplitSeq(connection, ",") {
			if strings.EqualFold(textproto.TrimString(name), "Cookie") {
				values = nil
			}
		}
	}

	return MergeUpstreamCookies(values, r.upstreamHeaders, r.upstreamCookies)
}

// MergeUpstreamCookies replaces cookies by name while preserving all other cookies.
// A pending Cookie header mutation takes precedence over the incoming header.
// The upstream headers are only changed after the complete merge succeeds.
func MergeUpstreamCookies(original []string, headers http.Header, mutations map[string]string) error {
	if len(mutations) == 0 {
		return nil
	}

	values := original
	parseError := heimdall.ErrArgument
	if overlay, ok := headers["Cookie"]; ok {
		values = overlay
		parseError = heimdall.ErrInternal
	}

	var cookies []*http.Cookie
	if len(values) != 0 {
		var err error

		cookies, err = http.ParseCookie(strings.Join(values, "; "))
		if err != nil {
			return errorchain.NewWithMessage(
				parseError,
				"failed to parse Cookie header",
			).CausedBy(err)
		}
	}

	parts := make([]string, 0, len(cookies)+len(mutations))
	for _, cookie := range cookies {
		if _, replaced := mutations[cookie.Name]; !replaced {
			parts = append(parts, cookie.String())
		}
	}

	for _, name := range slices.Sorted(maps.Keys(mutations)) {
		cookie := &http.Cookie{Name: name, Value: mutations[name]} //nolint:gosec
		if err := cookie.Valid(); err != nil {
			return errorchain.NewWithMessage(
				heimdall.ErrInternal,
				"failed to serialize upstream cookie",
			).CausedBy(err)
		}

		parts = append(parts, cookie.String())
	}

	headers.Set("Cookie", strings.Join(parts, "; "))

	return nil
}

func requestClientIPs(ips []string, req *http.Request) []string {
	res, _ := httpx.IPsFromForwarded(ips, req.Header.Values("Forwarded"))
	if len(res) == 0 {
		res, _ = httpx.IPsFromXForwardedFor(ips, req.Header.Values("X-Forwarded-For"))
	}

	if len(res) == 0 {
		res = ips
	}

	res = append(res, httpx.IPFromHostPort(req.RemoteAddr)) // nolint: makezero

	return res
}
