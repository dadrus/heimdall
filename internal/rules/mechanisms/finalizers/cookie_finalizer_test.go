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

package finalizers

import (
	"testing"

	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dadrus/heimdall/internal/app"
	"github.com/dadrus/heimdall/internal/config"
	"github.com/dadrus/heimdall/internal/encoding"
	"github.com/dadrus/heimdall/internal/pipeline"
	"github.com/dadrus/heimdall/internal/pipeline/mocks"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/types"
	secretsmocks "github.com/dadrus/heimdall/internal/secrets/mocks"
	"github.com/dadrus/heimdall/internal/validation"
	"github.com/dadrus/heimdall/internal/x"
	"github.com/dadrus/heimdall/internal/x/testsupport"
)

func TestNewCookieFinalizer(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		config []byte
		assert func(t *testing.T, err error, finalizer *cookieFinalizer)
	}{
		"without configuration": {
			assert: func(t *testing.T, err error, _ *cookieFinalizer) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "'cookies' is a required field")
			},
		},
		"with empty cookies configuration": {
			config: []byte(`cookies: {}`),
			assert: func(t *testing.T, err error, _ *cookieFinalizer) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "'cookies' must contain more than 0 items")
			},
		},
		"with unsupported attributes": {
			config: []byte(`
cookies:
  foo: bar
foo: bar
`),
			assert: func(t *testing.T, err error, finalizer *cookieFinalizer) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, finalizer)
			},
		},
		"with bad template": {
			config: []byte(`
cookies:
  bar: "{{ .Subject.ID | foobar }}"
`),
			assert: func(t *testing.T, err error, finalizer *cookieFinalizer) {
				t.Helper()

				require.Nil(t, finalizer)
				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "failed decoding")
			},
		},
		"with valid config": {
			config: []byte(`
cookies:
  foo: bar
  bar: "{{ .Subject.ID }}"`),
			assert: func(t *testing.T, err error, finalizer *cookieFinalizer) {
				t.Helper()

				require.NoError(t, err)
				assert.Len(t, finalizer.cookies, 2)
				assert.Equal(t, "with valid config", finalizer.ID())
				assert.Equal(t, finalizer.Name(), finalizer.ID())
				assert.Equal(t, types.KindFinalizer, finalizer.Kind())
				assert.Equal(t, finalizer.ID(), finalizer.Type())

				val, err := finalizer.cookies["foo"].Render(nil)
				require.NoError(t, err)
				assert.Equal(t, "bar", val)

				val, err = finalizer.cookies["bar"].Render(map[string]any{
					"Subject": pipeline.Subject{"default": &pipeline.Principal{ID: "baz"}},
				})
				require.NoError(t, err)
				assert.Equal(t, "baz", val)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			conf, err := testsupport.DecodeTestConfig(tc.config)
			require.NoError(t, err)

			validator, err := validation.NewValidator()
			require.NoError(t, err)

			sr := secretsmocks.NewResolverMock(t)

			appCtx := app.NewContextMock(t)
			appCtx.EXPECT().DecoderFactory().
				Return(encoding.NewDecoderFactory(encoding.ValidatorFunc(validator.ValidateStruct)))
			appCtx.EXPECT().Logger().Return(log.Logger)
			appCtx.EXPECT().SecretResolver().Return(sr)

			// WHEN
			mech, err := newCookieFinalizer(appCtx, uc, conf)

			// THEN
			fin, ok := mech.(*cookieFinalizer)
			if err == nil {
				require.True(t, ok)
			}

			tc.assert(t, err, fin)
		})
	}
}

func TestCookieFinalizerCreateStep(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		config  []byte
		stepDef types.StepDefinition
		assert  func(t *testing.T, err error, prototype, configured *cookieFinalizer)
	}{
		"no new configuration and no step ID": {
			config: []byte(`
cookies:
  foo: bar
`),
			assert: func(t *testing.T, err error, prototype, configured *cookieFinalizer) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, prototype, configured)
			},
		},
		"no new configuration but with step ID": {
			config: []byte(`
cookies:
  foo: bar
`),
			stepDef: types.StepDefinition{ID: "foo"},
			assert: func(t *testing.T, err error, prototype, configured *cookieFinalizer) {
				t.Helper()

				require.NoError(t, err)
				assert.NotEqual(t, prototype, configured)
				assert.Equal(t, prototype.Name(), configured.Name())
				assert.Equal(t, "foo", configured.ID())
				assert.Equal(t, types.KindFinalizer, configured.Kind())
				assert.Equal(t, prototype.Type(), configured.Type())
				assert.Equal(t, prototype.cookies, configured.cookies)
				assert.Equal(t, prototype.app, configured.app)
			},
		},
		"new cookies provided": {
			config: []byte(`
cookies:
  foo: bar
`),
			stepDef: types.StepDefinition{
				Config: config.MechanismConfig{"cookies": map[string]any{"bar": "foo"}},
			},
			assert: func(t *testing.T, err error, prototype, configured *cookieFinalizer) {
				t.Helper()

				require.NoError(t, err)
				assert.NotEqual(t, prototype, configured)
				require.NotNil(t, configured)
				assert.NotEmpty(t, configured.cookies)
				assert.Equal(t, "new cookies provided", configured.ID())
				assert.Equal(t, prototype.ID(), configured.ID())
				assert.Equal(t, types.KindFinalizer, configured.Kind())
				assert.Equal(t, prototype.Type(), configured.Type())

				val, err := configured.cookies["bar"].Render(nil)
				require.NoError(t, err)
				assert.Equal(t, "foo", val)
			},
		},
		"new cookies and step ID provided": {
			config: []byte(`
cookies:
  foo: bar
`),
			stepDef: types.StepDefinition{
				ID:     "bar",
				Config: config.MechanismConfig{"cookies": map[string]any{"bar": "foo"}},
			},
			assert: func(t *testing.T, err error, prototype, configured *cookieFinalizer) {
				t.Helper()

				require.NoError(t, err)
				assert.NotEqual(t, prototype, configured)
				require.NotNil(t, configured)
				assert.NotEmpty(t, configured.cookies)
				assert.Equal(t, prototype.Name(), configured.Name())
				assert.Equal(t, prototype.Name(), prototype.ID())
				assert.Equal(t, "bar", configured.ID())
				assert.Equal(t, types.KindFinalizer, configured.Kind())
				assert.Equal(t, prototype.Type(), configured.Type())

				val, err := configured.cookies["bar"].Render(nil)
				require.NoError(t, err)
				assert.Equal(t, "foo", val)
			},
		},
		"empty cookies provided": {
			config: []byte(`
cookies:
  foo: bar
`),
			stepDef: types.StepDefinition{
				Config: config.MechanismConfig{"cookies": map[string]any{}},
			},
			assert: func(t *testing.T, err error, _, _ *cookieFinalizer) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "empty cookies")
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			pc, err := testsupport.DecodeTestConfig(tc.config)
			require.NoError(t, err)

			validator, err := validation.NewValidator()
			require.NoError(t, err)

			sr := secretsmocks.NewResolverMock(t)

			appCtx := app.NewContextMock(t)
			appCtx.EXPECT().DecoderFactory().
				Return(encoding.NewDecoderFactory(encoding.ValidatorFunc(validator.ValidateStruct)))
			appCtx.EXPECT().Logger().Return(log.Logger)
			appCtx.EXPECT().SecretResolver().Return(sr)

			mech, err := newCookieFinalizer(appCtx, uc, pc)
			require.NoError(t, err)

			configured, ok := mech.(*cookieFinalizer)
			require.True(t, ok)

			// WHEN
			step, err := mech.CreateStep(sr, tc.stepDef)

			// THEN
			fin, ok := step.(*cookieFinalizer)
			if err == nil {
				require.True(t, ok)
			}

			tc.assert(t, err, configured, fin)
		})
	}
}

func TestCookieFinalizerExecute(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		config           []byte
		configureContext func(t *testing.T, ctx *mocks.ContextMock)
		createSubject    func(t *testing.T) pipeline.Subject
		assert           func(t *testing.T, err error)
	}{
		"rendering error": {
			config: []byte(`
cookies:
  foo: "{{ .Subject.ID.foo }}"
`),
			configureContext: func(t *testing.T, ctx *mocks.ContextMock) {
				t.Helper()

				ctx.EXPECT().Request().Return(&pipeline.Request{RequestFunctions: mocks.NewRequestFunctionsMock(t)})
				ctx.EXPECT().Outputs().Return(pipeline.Results{"foo": pipeline.NewResult(map[string]any{})})
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrInternal)
				require.ErrorContains(t, err, "failed to render")
			},
		},
		"upstream cookie mutation fails": {
			config: []byte(`
cookies:
  foo: bar
`),
			configureContext: func(t *testing.T, ctx *mocks.ContextMock) {
				t.Helper()

				upstreamRequest := mocks.NewUpstreamRequestMock(t)
				upstreamRequest.EXPECT().SetCookie("foo", "bar").Return(assert.AnError)

				ctx.EXPECT().UpstreamRequest().Return(upstreamRequest)
				ctx.EXPECT().Request().Return(&pipeline.Request{RequestFunctions: mocks.NewRequestFunctionsMock(t)})
				ctx.EXPECT().Outputs().Return(pipeline.Results{})
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.ErrorContains(t, err, "failed to prepare 'foo' cookie")
				require.ErrorIs(t, err, pipeline.ErrInternal)
				require.ErrorIs(t, err, assert.AnError)

				var step interface {
					Name() string
					ID() string
				}
				require.ErrorAs(t, err, &step)
				assert.Equal(t, "upstream cookie mutation fails", step.Name())
			},
		},
		"all preconditions satisfied": {
			config: []byte(`
cookies:
  foo: "{{ .Subject.Attributes.bar }}"
  bar: "{{ .Subject.ID }}"
  baz: bar
  x_foo: '{{ .Request.Header "X-Foo" }}'
  x_bar: '{{ .Outputs.foo.Payload }}'
`),
			configureContext: func(t *testing.T, ctx *mocks.ContextMock) {
				t.Helper()

				reqf := mocks.NewRequestFunctionsMock(t)
				reqf.EXPECT().Header("X-Foo").Return("Bar")

				upstreamRequest := mocks.NewUpstreamRequestMock(t)
				upstreamRequest.EXPECT().SetCookie("foo", "baz").Return(nil)
				upstreamRequest.EXPECT().SetCookie("bar", "FooBar").Return(nil)
				upstreamRequest.EXPECT().SetCookie("baz", "bar").Return(nil)
				upstreamRequest.EXPECT().SetCookie("x_foo", "Bar").Return(nil)
				upstreamRequest.EXPECT().SetCookie("x_bar", "bar").Return(nil)

				ctx.EXPECT().UpstreamRequest().Return(upstreamRequest)
				ctx.EXPECT().Request().Return(&pipeline.Request{RequestFunctions: reqf})
				ctx.EXPECT().Outputs().Return(pipeline.Results{"foo": pipeline.NewResult("bar")})
			},
			createSubject: func(t *testing.T) pipeline.Subject {
				t.Helper()

				return pipeline.Subject{"default": &pipeline.Principal{ID: "FooBar", Attributes: map[string]any{"bar": "baz"}}}
			},
			assert: func(t *testing.T, err error) {
				t.Helper()

				require.NoError(t, err)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			createSubject := x.IfThenElse(tc.createSubject != nil,
				tc.createSubject,
				func(t *testing.T) pipeline.Subject {
					t.Helper()

					return pipeline.Subject{"default": &pipeline.Principal{ID: "foo", Attributes: map[string]any{}}}
				})

			configureContext := x.IfThenElse(tc.configureContext != nil,
				tc.configureContext,
				func(t *testing.T, _ *mocks.ContextMock) { t.Helper() })

			conf, err := testsupport.DecodeTestConfig(tc.config)
			require.NoError(t, err)

			mctx := mocks.NewContextMock(t)
			mctx.EXPECT().Context().Return(t.Context())

			sub := createSubject(t)

			configureContext(t, mctx)

			validator, err := validation.NewValidator()
			require.NoError(t, err)

			sr := secretsmocks.NewResolverMock(t)

			appCtx := app.NewContextMock(t)
			appCtx.EXPECT().DecoderFactory().
				Return(encoding.NewDecoderFactory(encoding.ValidatorFunc(validator.ValidateStruct)))
			appCtx.EXPECT().Logger().Return(log.Logger)
			appCtx.EXPECT().SecretResolver().Return(sr)

			mech, err := newCookieFinalizer(appCtx, uc, conf)
			require.NoError(t, err)

			step, err := mech.CreateStep(sr, types.StepDefinition{ID: ""})
			require.NoError(t, err)

			// WHEN
			err = step.Execute(mctx, sub)

			// THEN
			tc.assert(t, err)
		})
	}
}

func TestCookieFinalizerAccept(t *testing.T) {
	t.Parallel()

	mech := &cookieFinalizer{}

	mech.Accept(nil)
}
