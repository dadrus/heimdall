// Copyright 2026 Dimitrij Drus <dadrus@gmx.de>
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

package pipeline

import (
	"encoding/xml"
	"testing"

	"github.com/goccy/go-json"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dadrus/heimdall/internal/x/errorchain"
)

func TestAuthenticationChallengeErrorMarshalJSON(t *testing.T) {
	t.Parallel()

	// GIVEN
	cause := errorchain.NewWithMessage(ErrAuthentication, "authentication failed")
	challengeErr := NewAuthenticationChallengeError(cause, `Basic realm="Please authenticate"`)
	want, err := json.Marshal(cause)
	require.NoError(t, err)

	// WHEN
	got, err := json.Marshal(challengeErr)

	// THEN
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(got))
}

func TestAuthenticationChallengeErrorMarshalXML(t *testing.T) {
	t.Parallel()

	// GIVEN
	challengeErr := NewAuthenticationChallengeError(ErrAuthentication, `Basic realm="Please authenticate"`)
	want, err := xml.Marshal(ErrAuthentication)
	require.NoError(t, err)

	// WHEN
	got, err := xml.Marshal(challengeErr)

	// THEN
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

type testErrorResponseDecorator struct {
	code    int
	headers map[string][]string
	body    string
	seen    *error
}

func (d testErrorResponseDecorator) DecorateErrorResponse(cause error, er *ErrorResponse) {
	er.Code = d.code
	er.Headers = d.headers
	er.Body = d.body

	if d.seen != nil {
		*d.seen = cause
	}
}

func TestNewResponseError(t *testing.T) {
	t.Parallel()

	originalCause := assert.AnError

	var seen error

	for uc, tc := range map[string]struct {
		cause            error
		input            []ErrorResponse
		expectedResponse ErrorResponse
		expectedCause    error
		expectSeenCause  bool
	}{
		"without explicit response": {
			cause:            ErrInternal,
			expectedResponse: ErrorResponse{},
		},
		"with explicit response": {
			cause: ErrInternal,
			input: []ErrorResponse{{
				Code:    500,
				Headers: map[string][]string{"X-Error": {"foo"}},
				Body:    "bar",
			}},
			expectedResponse: ErrorResponse{
				Code:    500,
				Headers: map[string][]string{"X-Error": {"foo"}},
				Body:    "bar",
			},
		},
		"applies decorator from cause context": {
			cause: errorchain.New(ErrAuthentication).CausedBy(originalCause).WithAspects(testErrorResponseDecorator{
				code:    401,
				headers: map[string][]string{"WWW-Authenticate": {"Basic realm=\"foo\""}},
				body:    "denied",
				seen:    &seen,
			}),
			input: []ErrorResponse{{
				Code:    500,
				Headers: map[string][]string{"X-Error": {"foo"}},
				Body:    "bar",
			}},
			expectedResponse: ErrorResponse{
				Code:    401,
				Headers: map[string][]string{"WWW-Authenticate": {"Basic realm=\"foo\""}},
				Body:    "denied",
			},
			expectedCause:   originalCause,
			expectSeenCause: true,
		},
	} {
		t.Run(uc, func(t *testing.T) {
			responseError := NewResponseError(tc.cause, tc.input...)

			assert.Equal(t, tc.expectedResponse, responseError.ErrorResponse)
			assert.Equal(t, tc.expectedResponse, responseError.Response())
			require.ErrorIs(t, responseError.Cause, tc.cause)

			if tc.expectSeenCause {
				require.ErrorIs(t, seen, tc.expectedCause)
			}
		})
	}
}
