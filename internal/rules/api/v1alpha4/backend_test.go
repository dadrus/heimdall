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

package v1alpha4

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBackendDeepCopyInto(t *testing.T) {
	t.Parallel()

	// GIVEN
	var out Backend

	trueVal := true

	in := Backend{
		Host:              "bar.foo",
		ForwardHostHeader: &trueVal,
		URLRewriter: &URLRewriter{
			Scheme:              "https",
			PathPrefixToCut:     "/foo",
			PathPrefixToAdd:     "/baz",
			QueryParamsToRemove: QueryParamsRemover{"foo", "bar"},
		},
	}

	// WHEN
	in.DeepCopyInto(&out)

	// THEN
	require.Equal(t, in, out)
	require.NotSame(t, in.ForwardHostHeader, out.ForwardHostHeader)
	require.NotSame(t, in.URLRewriter, out.URLRewriter)

	// WHEN
	*out.ForwardHostHeader = false
	out.URLRewriter.Scheme = "http"
	out.URLRewriter.QueryParamsToRemove[0] = "changed"

	// THEN
	assert.True(t, *in.ForwardHostHeader)
	assert.Equal(t, "https", in.URLRewriter.Scheme)
	assert.Equal(t, "foo", in.URLRewriter.QueryParamsToRemove[0])
}

func TestBackendIsInsecure(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		backend    *Backend
		isInsecure bool
	}{
		"secure if nil": {},
		"secure if no url rewriter configured": {
			backend: &Backend{},
		},
		"insecure if url rewriter configured with http scheme": {
			backend:    &Backend{URLRewriter: &URLRewriter{Scheme: "http"}},
			isInsecure: true,
		},
		"secure if url rewriter configured with https scheme": {
			backend: &Backend{URLRewriter: &URLRewriter{Scheme: "https"}},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			assert.Equal(t, tc.isInsecure, tc.backend.IsInsecure())
		})
	}
}
