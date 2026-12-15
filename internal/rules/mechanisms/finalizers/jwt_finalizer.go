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
	"maps"
	"slices"
	"time"

	"github.com/goccy/go-json"
	"github.com/rs/zerolog"

	"github.com/dadrus/heimdall/internal/app"
	"github.com/dadrus/heimdall/internal/cache"
	"github.com/dadrus/heimdall/internal/cache/cachekey"
	"github.com/dadrus/heimdall/internal/pipeline"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/registry"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/template"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/types"
	"github.com/dadrus/heimdall/internal/rules/mechanisms/values"
	"github.com/dadrus/heimdall/internal/secrets"
	"github.com/dadrus/heimdall/internal/x"
	"github.com/dadrus/heimdall/internal/x/errorchain"
	"github.com/dadrus/heimdall/internal/x/stringx"
)

const (
	defaultJWTTTL      = 5 * time.Minute
	defaultCacheLeeway = 5 * time.Second
)

// by intention. Used only during application bootstrap
//
//nolint:gochecknoinits
func init() {
	registry.Register(
		types.KindFinalizer,
		FinalizerJwt,
		registry.FactoryFunc(newJWTFinalizer),
	)
}

type jwtFinalizer struct {
	name         string
	id           string
	app          app.Context
	claims       template.Template
	ttl          time.Duration
	headerName   string
	headerScheme string
	signer       *jwtSigner
	v            values.Values
	valueNames   []string // sorted names of the immutable values configuration
}

func newJWTFinalizer(app app.Context, name string, rawConfig map[string]any) (types.Mechanism, error) {
	logger := app.Logger()
	logger.Info().
		Str("_type", FinalizerJwt).
		Str("_name", name).
		Msg("Creating finalizer")

	type HeaderConfig struct {
		Name   string `mapstructure:"name"   validate:"required,mutable_upstream_header"`
		Scheme string `mapstructure:"scheme"`
	}

	type Config struct {
		Signer SignerConfig      `mapstructure:"signer" validate:"required"`
		TTL    *time.Duration    `mapstructure:"ttl"    validate:"omitempty,gt=1s"`
		Claims template.Template `mapstructure:"claims"`
		Values values.Values     `mapstructure:"values"`
		Header *HeaderConfig     `mapstructure:"header"`
	}

	var conf Config
	if err := decodeConfig(app, rawConfig, &conf,
		template.WithName("finalizer."+FinalizerJwt+"."+name),
		template.WithSecretResolver(app.SecretResolver()),
	); err != nil {
		return nil, errorchain.NewWithMessagef(
			pipeline.ErrConfiguration,
			"failed decoding config for %s finalizer '%s'", FinalizerJwt, name,
		).CausedBy(err)
	}

	signer, err := newJWTSigner(
		&conf.Signer,
		app.SecretResolver(),
		app.KeyRegistry(),
	)
	if err != nil {
		return nil, err
	}

	fin := &jwtFinalizer{
		name:   name,
		id:     name,
		app:    app,
		claims: conf.Claims,
		ttl: x.IfThenElseExec(conf.TTL != nil,
			func() time.Duration { return *conf.TTL },
			func() time.Duration { return defaultJWTTTL }),
		headerName: x.IfThenElseExec(conf.Header != nil,
			func() string { return conf.Header.Name },
			func() string { return "Authorization" }),
		headerScheme: x.IfThenElseExec(conf.Header != nil,
			func() string { return conf.Header.Scheme },
			func() string { return "Bearer" }),
		signer:     signer,
		v:          conf.Values,
		valueNames: slices.Sorted(maps.Keys(conf.Values)),
	}

	return fin, nil
}

func (f *jwtFinalizer) Execute(ctx pipeline.Context, sub pipeline.Subject) error {
	logger := zerolog.Ctx(ctx.Context())
	logger.Debug().
		Str("_type", FinalizerJwt).
		Str("_name", f.name).
		Str("_id", f.id).
		Msg("Executing finalizer")

	if sub == nil {
		return errorchain.
			NewWithMessage(pipeline.ErrInternal, "failed to execute jwt finalizer due to 'nil' identity").
			WithAspects(f)
	}

	cch := cache.Ctx(ctx.Context())

	var (
		jwtToken string
		err      error
	)

	cacheKey := f.calculateCacheKey(ctx, sub)
	if entry, err := cch.Get(ctx.Context(), cacheKey); err == nil {
		logger.Debug().Msg("Reusing JWT from cache")

		jwtToken = stringx.ToString(entry)
	}

	if len(jwtToken) == 0 {
		jwtToken, err = f.generateToken(ctx, sub)
		if err != nil {
			return err
		}

		if len(cacheKey) != 0 && f.ttl > defaultCacheLeeway {
			if err = cch.Set(ctx.Context(), cacheKey, stringx.ToBytes(jwtToken), f.ttl-defaultCacheLeeway); err != nil {
				logger.Warn().Err(err).Msg("Failed to cache JWT token")
			}
		}
	}

	ctx.UpstreamRequest().AddHeader(f.headerName, f.headerScheme+" "+jwtToken)

	return nil
}

func (f *jwtFinalizer) CreateStep(
	resolver secrets.Resolver,
	def types.StepDefinition,
) (pipeline.Step, error) {
	if len(def.ID) == 0 && len(def.Config) == 0 {
		return f, nil
	}

	if len(def.Config) == 0 {
		fin := *f
		fin.id = def.ID

		return &fin, nil
	}

	type HeaderConfig struct {
		Name   string `mapstructure:"name"`
		Scheme string `mapstructure:"scheme"`
	}

	type Config struct {
		Signer *SignerConfig     `mapstructure:"signer" validate:"not_allowed"`
		Header *HeaderConfig     `mapstructure:"header" validate:"not_allowed"`
		TTL    *time.Duration    `mapstructure:"ttl"    validate:"omitempty,gt=1s"`
		Claims template.Template `mapstructure:"claims"`
		Values values.Values     `mapstructure:"values"`
	}

	var conf Config
	if err := decodeConfig(f.app, def.Config, &conf,
		template.WithName("finalizer."+FinalizerJwt+"."+f.name),
		template.WithSecretResolver(resolver),
	); err != nil {
		return nil, errorchain.NewWithMessagef(
			pipeline.ErrConfiguration,
			"failed decoding config for %s finalizer '%s'", FinalizerJwt, f.name,
		).CausedBy(err)
	}

	mergedValues := f.v.Merge(conf.Values)

	return &jwtFinalizer{
		name:   f.name,
		id:     x.IfThenElse(len(def.ID) == 0, f.id, def.ID),
		app:    f.app,
		claims: x.IfThenElse(conf.Claims != nil, conf.Claims, f.claims),
		ttl: x.IfThenElseExec(conf.TTL != nil,
			func() time.Duration { return *conf.TTL },
			func() time.Duration { return f.ttl }),
		headerName:   f.headerName,
		headerScheme: f.headerScheme,
		signer:       f.signer,
		v:            mergedValues,
		valueNames:   slices.Sorted(maps.Keys(mergedValues)),
	}, nil
}

func (f *jwtFinalizer) Name() string            { return f.name }
func (f *jwtFinalizer) ID() string              { return f.id }
func (f *jwtFinalizer) Type() string            { return f.name }
func (*jwtFinalizer) Accept(_ pipeline.Visitor) {}
func (*jwtFinalizer) Kind() types.Kind          { return types.KindFinalizer }

func (f *jwtFinalizer) generateToken(ctx pipeline.Context, sub pipeline.Subject) (string, error) {
	logger := zerolog.Ctx(ctx.Context())
	logger.Debug().Msg("Generating new JWT")

	result := map[string]any{}

	if f.claims != nil {
		vals, err := f.v.Render(map[string]any{
			"Subject": sub,
			"Outputs": ctx.Outputs(),
			"Results": ctx.Outputs(),
		})
		if err != nil {
			return "", errorchain.NewWithMessage(pipeline.ErrInternal,
				"failed to render values").
				WithAspects(f).
				CausedBy(err)
		}

		claims, err := f.claims.Render(map[string]any{
			"Subject": sub,
			"Values":  vals,
			"Outputs": ctx.Outputs(),
			"Results": ctx.Outputs(),
		})
		if err != nil {
			return "", errorchain.
				NewWithMessage(pipeline.ErrInternal, "failed to render claims").
				WithAspects(f).
				CausedBy(err)
		}

		logger.Debug().Str("_value", claims).Msg("Rendered template")

		if err = json.Unmarshal(stringx.ToBytes(claims), &result); err != nil {
			return "", errorchain.
				NewWithMessage(pipeline.ErrInternal, "failed to unmarshal claims rendered by template").
				WithAspects(f).
				CausedBy(err)
		}
	}

	token, err := f.signer.Sign(sub.ID(), f.ttl, result)
	if err != nil {
		return "", errorchain.
			NewWithMessage(pipeline.ErrInternal, "failed to sign token").
			WithAspects(f).
			CausedBy(err)
	}

	return token, nil
}

func (f *jwtFinalizer) calculateCacheKey(ctx pipeline.Context, sub pipeline.Subject) string {
	key := cachekey.New("jwt-finalizer:token")

	key.WriteBytes(f.signer.Hash())

	key.WriteBool(f.claims != nil)

	if f.claims != nil {
		key.WriteBytes(f.claims.Hash())
	}

	key.WriteInt64(int64(f.ttl))
	key.WriteBytes(sub.Hash())

	key.WriteUint64(uint64(len(f.v)))

	for _, name := range f.valueNames {
		key.WriteString(name)
		key.WriteBytes(f.v[name].Hash())
	}

	results := ctx.Outputs()

	key.WriteBool(len(results) != 0)

	if len(results) != 0 {
		rawResults, _ := json.Marshal(results)
		key.WriteBytes(rawResults)
	}

	return key.SumString()
}
