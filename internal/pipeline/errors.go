// Copyright 2022 Dimitrij Drus <dadrus@gmx.de>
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
	"encoding/json"
	"encoding/xml"
	"errors"
	"reflect"
)

var (
	ErrArgument             = errors.New("argument error")
	ErrAuthentication       = errors.New("authentication error")
	ErrAuthorization        = errors.New("authorization error")
	ErrCommunication        = errors.New("communication error")
	ErrCommunicationTimeout = errors.New("communication timeout error")
	ErrConfiguration        = errors.New("configuration error")
	ErrInternal             = errors.New("internal error")
	ErrNoRuleFound          = errors.New("no rule found")
	ErrMalformedRequest     = errors.New("malformed request")
	ErrRequestBodyTooLarge  = errors.New("request body too large")
)

type RedirectError struct {
	Code       int
	RedirectTo string
	Cause      error
}

func (e *RedirectError) Error() string { return "redirect_error" }

func (e *RedirectError) Is(target error) bool {
	return reflect.TypeFor[*RedirectError]() == reflect.TypeOf(target)
}

type AuthenticationChallengeError struct {
	err       error
	challenge string
}

func NewAuthenticationChallengeError(err error, challenge string) error {
	return &AuthenticationChallengeError{
		err:       err,
		challenge: challenge,
	}
}

func (e *AuthenticationChallengeError) Error() string     { return e.err.Error() }
func (e *AuthenticationChallengeError) Unwrap() error     { return e.err }
func (e *AuthenticationChallengeError) Challenge() string { return e.challenge }

func (e *AuthenticationChallengeError) MarshalJSON() ([]byte, error) {
	return json.Marshal(e.Unwrap())
}

func (e *AuthenticationChallengeError) MarshalXML(encoder *xml.Encoder, _ xml.StartElement) error {
	return encoder.Encode(e.Unwrap())
}

type ErrorResponse struct {
	Code    int
	Headers map[string][]string
	Body    string
}

func (e *ErrorResponse) AddHeader(name, value string) {
	if e.Headers == nil {
		e.Headers = make(map[string][]string)
	}

	e.Headers[name] = append(e.Headers[name], value)
}

type ResponseError struct {
	ErrorResponse

	Cause error
}

func NewResponseError(cause error, response ...ErrorResponse) *ResponseError {
	responseError := &ResponseError{Cause: cause}
	if len(response) != 0 {
		responseError.ErrorResponse = response[0]
	}

	responseError.decorate()

	return responseError
}

func (e *ResponseError) Error() string { return "generic_error" }

func (e *ResponseError) Is(target error) bool {
	return reflect.TypeFor[*ResponseError]() == reflect.TypeOf(target)
}

func (e *ResponseError) Unwrap() error { return e.Cause }

func (e *ResponseError) Response() ErrorResponse {
	return e.ErrorResponse
}

func (e *ResponseError) decorate() {
	type errorResponseDecorator interface {
		DecorateErrorResponse(cause error, er *ErrorResponse)
	}

	var decorator errorResponseDecorator
	if !errors.As(e.Cause, &decorator) {
		return
	}

	decorator.DecorateErrorResponse(e.Cause, &e.ErrorResponse)
}
