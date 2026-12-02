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
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dadrus/heimdall/internal/heimdall"
	"github.com/dadrus/heimdall/internal/x/errorchain"
)

func TestHandlerHandle(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		handler      ErrorHandler
		err          error
		expCode      int
		accept       string
		expBody      string
		expChallenge string
	}{
		"authentication error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrAuthentication),
			expCode: http.StatusUnauthorized,
		},
		"authentication challenge": {
			handler:      New(),
			err:          errorchain.New(heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`)),
			expCode:      http.StatusUnauthorized,
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"authentication challenge verbose": {
			handler:      New(WithVerboseErrors(true)),
			err:          heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			expCode:      http.StatusUnauthorized,
			expBody:      "<p>authentication error</p>",
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"authentication challenge verbose expecting application/xml": {
			handler:      New(WithVerboseErrors(true)),
			err:          heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			expCode:      http.StatusUnauthorized,
			accept:       "application/xml",
			expBody:      "<errorString></errorString>",
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"authentication challenge verbose expecting application/json": {
			handler:      New(WithVerboseErrors(true)),
			err:          heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			expCode:      http.StatusUnauthorized,
			accept:       "application/json",
			expBody:      `{}`,
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"wrapped authentication challenge verbose expecting application/xml": {
			handler: New(WithVerboseErrors(true)),
			err: errorchain.NewWithMessage(
				heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`), "credentials required"),
			expCode:      http.StatusUnauthorized,
			accept:       "application/xml",
			expBody:      "<error><code>authenticationError</code><message>credentials required</message></error>",
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"wrapped authentication challenge verbose expecting application/json": {
			handler: New(WithVerboseErrors(true)),
			err: errorchain.NewWithMessage(
				heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`), "credentials required"),
			expCode:      http.StatusUnauthorized,
			accept:       "application/json",
			expBody:      `{"code":"authenticationError","message":"credentials required"}`,
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"authentication challenge with overridden status code": {
			handler:      New(WithAuthenticationErrorCode(http.StatusForbidden)),
			err:          heimdall.NewAuthenticationChallengeError(`Basic realm="Please authenticate"`),
			expCode:      http.StatusForbidden,
			expChallenge: `Basic realm="Please authenticate"`,
		},
		"authentication error overridden": {
			handler: New(WithAuthenticationErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrAuthentication),
			expCode: http.StatusContinue,
		},
		"authentication error verbose without mime type set": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrAuthentication),
			expCode: http.StatusUnauthorized,
			expBody: "<p>authentication error</p>",
		},
		"authorization error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrAuthorization),
			expCode: http.StatusForbidden,
		},
		"authorization error overridden": {
			handler: New(WithAuthorizationErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrAuthorization),
			expCode: http.StatusContinue,
		},
		"authorization error verbose expecting text/plain": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrAuthorization),
			expCode: http.StatusForbidden,
			accept:  "text/plain",
			expBody: "authorization error: authorization error",
		},
		"communication timeout error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrCommunicationTimeout),
			expCode: http.StatusBadGateway,
		},
		"communication timeout error overridden": {
			handler: New(WithCommunicationErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrCommunicationTimeout),
			expCode: http.StatusContinue,
		},
		"communication timeout error verbose expecting application/xml": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrCommunicationTimeout),
			expCode: http.StatusBadGateway,
			accept:  "application/xml",
			expBody: "<error><code>communicationTimeoutError</code><message>communication timeout error</message></error>",
		},
		"communication error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrCommunication),
			expCode: http.StatusBadGateway,
		},
		"communication error overridden": {
			handler: New(WithCommunicationErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrCommunication),
			expCode: http.StatusContinue,
		},
		"communication error verbose expecting application/json": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrCommunication),
			expCode: http.StatusBadGateway,
			accept:  "application/json",
			expBody: `{"code":"communicationError","message":"communication error"}`,
		},
		"precondition error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrArgument),
			expCode: http.StatusBadRequest,
		},
		"precondition error overridden": {
			handler: New(WithPreconditionErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrArgument),
			expCode: http.StatusContinue,
		},
		"precondition error verbose expecting text/html": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrArgument),
			expCode: http.StatusBadRequest,
			expBody: "<p>argument error</p>",
		},
		"no rule error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrNoRuleFound),
			expCode: http.StatusNotFound,
		},
		"no rule error overridden": {
			handler: New(WithNoRuleErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrNoRuleFound),
			expCode: http.StatusContinue,
		},
		"no rule error verbose without mime type": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrNoRuleFound),
			expCode: http.StatusNotFound,
			expBody: "<p>no rule found</p>",
		},
		"redirect error": {
			handler: New(),
			err:     &heimdall.RedirectError{RedirectTo: "http://foo.local", Code: http.StatusFound},
			expCode: http.StatusFound,
		},
		"redirect error verbose without mime type": {
			handler: New(WithVerboseErrors(true)),
			err:     &heimdall.RedirectError{RedirectTo: "http://foo.local", Code: http.StatusFound},
			expCode: http.StatusFound,
		},
		"internal error default": {
			handler: New(),
			err:     errorchain.New(heimdall.ErrInternal),
			expCode: http.StatusInternalServerError,
		},
		"internal error overridden": {
			handler: New(WithInternalServerErrorCode(http.StatusContinue)),
			err:     errorchain.New(heimdall.ErrInternal),
			expCode: http.StatusContinue,
		},
		"internal error verbose without mime type": {
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.New(heimdall.ErrInternal),
			expCode: http.StatusInternalServerError,
			expBody: "<p>internal error</p>",
		},
		"escape error in text/html": {
			// ensuring that error is escaped if it somehow should contain data from outside
			// should not be possible (TM)
			handler: New(WithVerboseErrors(true)),
			err:     errorchain.NewWithMessage(heimdall.ErrAuthorization, "<script>alert(1)</script>"),
			expCode: http.StatusForbidden,
			accept:  "text/html",
			expBody: "<p>authorization error: &lt;script&gt;alert(1)&lt;/script&gt;</p>",
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			recorder := httptest.NewRecorder()

			req := httptest.NewRequestWithContext(
				t.Context(),
				http.MethodGet,
				"/foo",
				nil,
			)
			if len(tc.accept) != 0 {
				req.Header.Set("Accept", tc.accept)
			}

			tc.handler.HandleError(recorder, req, tc.err)

			assert.Equal(t, tc.expCode, recorder.Code)
			assert.Equal(t, tc.expBody, recorder.Body.String())
			resp := recorder.Result()
			defer resp.Body.Close()

			if len(tc.expChallenge) == 0 {
				assert.NotContains(t, resp.Header, http.CanonicalHeaderKey("WWW-Authenticate"))
			} else {
				assert.Equal(t, []string{tc.expChallenge}, resp.Header.Values("WWW-Authenticate"))
			}
		})
	}
}
