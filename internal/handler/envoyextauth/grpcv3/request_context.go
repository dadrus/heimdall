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
	"net/http"
	"net/url"
	"strings"
	"sync"

	envoy_core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	envoy_auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/rs/zerolog"
	"google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"

	"github.com/dadrus/heimdall/internal/heimdall"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/contenttype"
	"github.com/dadrus/heimdall/internal/x"
	"github.com/dadrus/heimdall/internal/x/httpx"
	"github.com/dadrus/heimdall/internal/x/urlx"
)

type contextFactory struct {
	pool *sync.Pool
}

func (cf *contextFactory) Create(ctx context.Context, req *envoy_auth.CheckRequest) (*RequestContext, error) {
	rc := cf.pool.Get().(*RequestContext) //nolint: forcetypeassert

	if err := rc.Init(ctx, req); err != nil {
		cf.Destroy(rc)

		return nil, err
	}

	return rc, nil
}

func (cf *contextFactory) Destroy(rc *RequestContext) {
	rc.Reset()

	cf.pool.Put(rc)
}

func newContextFactory() *contextFactory {
	return &contextFactory{
		pool: &sync.Pool{New: func() any {
			return newRequestContext()
		}},
	}
}

var errInvalidRequestURI = errors.New("invalid request URI")

type RequestContext struct {
	ctx             context.Context // nolint: containedctx
	reqHeaders      map[string]string
	reqCookies      map[string]string
	reqRawBody      []byte
	upstreamHeaders http.Header
	upstreamCookies map[string]string
	err             error
	hmdlReq         *heimdall.Request

	originalPathContainsEncodedSlash bool

	// the following properties are created lazy and cached
	savedBody any
	outputs   map[string]any
	results   heimdall.Results
}

func newRequestContext() *RequestContext {
	rc := &RequestContext{
		reqCookies:      make(map[string]string, 4),
		upstreamHeaders: make(http.Header, 6),
		upstreamCookies: make(map[string]string, 4),
		outputs:         make(map[string]any, 10),
		results:         make(heimdall.Results, 10),
	}

	rc.hmdlReq = &heimdall.Request{
		RequestFunctions:  rc,
		URL:               &heimdall.URL{},
		ClientIPAddresses: make([]string, 0, 10),
	}

	return rc
}

func (r *RequestContext) Init(ctx context.Context, req *envoy_auth.CheckRequest) error {
	httpReq := req.GetAttributes().GetRequest().GetHttp()

	parsed, err := urlx.ParseRequestURI(httpReq.GetPath())
	if err != nil {
		return errInvalidRequestURI
	}

	rawPath := urlx.EscapedPath(parsed)
	if len(rawPath) == 0 {
		return errInvalidRequestURI
	}

	res := urlx.InspectPath(rawPath)
	if res.HasEncodedDotSegments {
		return errInvalidRequestURI
	}

	parsed.RawPath = urlx.NormalizePath(rawPath)
	parsed.Path, _ = url.PathUnescape(parsed.RawPath)

	r.ctx = ctx
	r.originalPathContainsEncodedSlash = res.HasEncodedSlash
	r.reqHeaders = canonicalizeHeaders(httpReq.GetHeaders())

	if rawCookies := r.reqHeaders["Cookie"]; len(rawCookies) != 0 {
		req := http.Request{Header: http.Header{"Cookie": {rawCookies}}}
		for _, cookie := range req.Cookies() {
			if _, ok := r.reqCookies[cookie.Name]; !ok {
				r.reqCookies[cookie.Name] = cookie.Value
			}
		}
	}

	r.reqRawBody = httpReq.GetRawBody()
	r.hmdlReq.Method = httpReq.GetMethod()
	r.hmdlReq.URL.URL = url.URL{
		Scheme:     httpReq.GetScheme(),
		Host:       strings.ToLower(httpReq.GetHost()),
		RawPath:    parsed.RawPath,
		Path:       parsed.Path,
		RawQuery:   parsed.RawQuery,
		ForceQuery: parsed.ForceQuery,
	}

	r.reqHeaders["Host"] = r.hmdlReq.URL.Host
	r.hmdlReq.ClientIPAddresses = requestClientIPs(
		ctx,
		r.hmdlReq.ClientIPAddresses,
		r.reqHeaders,
	)

	return nil
}

func requestClientIPs(ctx context.Context, ips []string, headers map[string]string) []string {
	res, _ := httpx.IPsFromForwarded(ips, []string{headers["Forwarded"]})
	if len(res) == 0 {
		res, _ = httpx.IPsFromXForwardedFor(ips, []string{headers["X-Forwarded-For"]})
	}

	if len(res) == 0 {
		res = ips
	}

	if peerInfo, ok := peer.FromContext(ctx); ok && peerInfo.Addr != nil {
		peerIP := httpx.IPFromHostPort(peerInfo.Addr.String())
		if len(peerIP) != 0 {
			res = append(res, peerIP)
		}
	}

	return res
}

func (r *RequestContext) Reset() {
	r.ctx = nil
	r.originalPathContainsEncodedSlash = false
	r.reqHeaders = nil
	r.reqRawBody = nil
	r.savedBody = nil
	r.err = nil

	clear(r.reqCookies)
	clear(r.upstreamHeaders)
	clear(r.upstreamCookies)
	clear(r.outputs)
	clear(r.results)

	clear(r.hmdlReq.URL.Captures)
	r.hmdlReq.URL.URL = url.URL{}
	r.hmdlReq.Method = ""
	r.hmdlReq.ClientIPAddresses = r.hmdlReq.ClientIPAddresses[:0]
}

func canonicalizeHeaders(headers map[string]string) map[string]string {
	result := make(map[string]string, len(headers))

	for key, value := range headers {
		result[http.CanonicalHeaderKey(key)] = value
	}

	return result
}

func (r *RequestContext) Request() *heimdall.Request { return r.hmdlReq }
func (r *RequestContext) OriginalPathContainsEncodedSlash() bool {
	return r.originalPathContainsEncodedSlash
}
func (r *RequestContext) Headers() map[string]string { return r.reqHeaders }

func (r *RequestContext) Header(name string) string {
	return r.reqHeaders[http.CanonicalHeaderKey(name)]
}

func (r *RequestContext) Cookie(name string) string { return r.reqCookies[name] }

func (r *RequestContext) Body() any {
	if r.savedBody == nil {
		decoder, err := contenttype.NewDecoder(r.Header("Content-Type"))
		if err != nil {
			r.savedBody = string(r.reqRawBody)

			return r.savedBody
		}

		data, err := decoder.Decode(r.reqRawBody)
		if err != nil {
			r.savedBody = string(r.reqRawBody)

			return r.savedBody
		}

		r.savedBody = data
	}

	return r.savedBody
}

func (r *RequestContext) Context() context.Context                { return r.ctx }
func (r *RequestContext) SetPipelineError(err error)              { r.err = err }
func (r *RequestContext) AddHeaderForUpstream(name, value string) { r.upstreamHeaders.Add(name, value) }

func (r *RequestContext) AddCookieForUpstream(name, value string) { r.upstreamCookies[name] = value }
func (r *RequestContext) Outputs() map[string]any                 { return r.outputs }
func (r *RequestContext) Results() heimdall.Results               { return r.results }

func (r *RequestContext) Finalize() (*envoy_auth.CheckResponse, error) {
	if r.err != nil {
		return nil, r.err
	}

	zerolog.Ctx(r.ctx).Debug().Msg("Creating response")

	headers := make([]*envoy_core.HeaderValueOption,
		len(r.upstreamHeaders)+x.IfThenElse(len(r.upstreamCookies) == 0, 0, 1))
	hidx := 0

	for k := range r.upstreamHeaders {
		headers[hidx] = &envoy_core.HeaderValueOption{
			Header: &envoy_core.HeaderValue{
				Key:   k,
				Value: strings.Join(r.upstreamHeaders.Values(k), ","),
			},
		}

		hidx++
	}

	if len(r.upstreamCookies) != 0 {
		cookies := make([]string, len(r.upstreamCookies))
		cidx := 0

		for k, v := range r.upstreamCookies {
			cookies[cidx] = k + "=" + v
			cidx++
		}

		headers[hidx] = &envoy_core.HeaderValueOption{
			Header: &envoy_core.HeaderValue{
				Key:   "Cookie",
				Value: strings.Join(cookies, ";"),
			},
		}
	}

	return &envoy_auth.CheckResponse{
		Status: &status.Status{Code: int32(codes.OK)},
		HttpResponse: &envoy_auth.CheckResponse_OkResponse{
			OkResponse: &envoy_auth.OkHttpResponse{Headers: headers},
		},
	}, nil
}
