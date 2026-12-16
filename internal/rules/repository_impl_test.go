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

package rules

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"

	"github.com/dadrus/heimdall/internal/pipeline"
	mocks2 "github.com/dadrus/heimdall/internal/pipeline/mocks"
	"github.com/dadrus/heimdall/internal/rules/api/v1beta1"
	"github.com/dadrus/heimdall/internal/rules/rule"
	"github.com/dadrus/heimdall/internal/rules/rule/mocks"
	"github.com/dadrus/heimdall/internal/x"
	"github.com/dadrus/heimdall/internal/x/radixtrie"
)

func TestRepositoryAddRuleSet(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		initRules []rule.Rule
		tbaRules  []rule.Rule
		assert    func(t *testing.T, err error, repo *repository)
	}{
		"rule with multiple routes from the same rule set can be added": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/:some"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/2"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/3/**"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/3/:some"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/3/4"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/3/5/6"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/3/5/6"})
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*", path: "/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, repo *repository) {
				t.Helper()

				require.NoError(t, err)
				assert.Len(t, repo.knownRules, 1)
				assert.False(t, repo.index.Empty())

				_, err = repo.index.FindEntry("example.com", "/1/1",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				_, err = repo.index.FindEntry("example.com", "/1/2",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				_, err = repo.index.FindEntry("example.com", "/1/3",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				_, err = repo.index.FindEntry("example.com", "/1/3/6/7",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				_, err = repo.index.FindEntry("example.com", "/1/3/5",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				_, err = repo.index.FindEntry("example.com", "/1/3/4",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				_, err = repo.index.FindEntry("example.com", "/1/3/5/6",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
			},
		},
		"adding rules matching example.com/1/1 and example.com/2/1 defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/2/1"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"rule from one ruleset cannot be overridden by a rule with the same matching expressions from another ruleset": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding a route with wildcard at the path start from another ruleset is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:some/1"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding a route with more specific host from another ruleset is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching * for host and /1/1 for path and example.com/2/1 defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/2/1"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"adding a route with wildcard at the path end from another ruleset is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/:some"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching example.com/1/1 and example.com/2/:some defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/2/:some"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"adding a route with free wildcard at the path end from another ruleset is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching example.com/1/1 and example.com/2/* defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/2/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"adding a route with free wildcards at the path end and in the host from another ruleset is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching foo.example.com/1/2/3 and *.example.com/2/** defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/2/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"rule matching foo.example.com/1/2/3 from one ruleset cannot be overridden by a rule matching *.example.com/1/:2/3 from another ruleset": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/:2/3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"rule matching foo.example.com/1/:2/3 from one ruleset cannot be overridden by a rule matching *.example.com/1/** from another ruleset": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/:2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching foo.example.com/1/:2/3 and *.example.com/1/2/3 defined in different rulesets is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/:2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching foo.example.com/1/2/:3 and *.example.com/1/2/3 defined in different rulesets is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/2/:3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching *.example.com/1/2/3 and foo.example.com/2/2/:3 defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/2/2/:3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"adding rules matching foo.example.com/1/:2/:3 and *.example.com/1/2/3 defined in different rulesets is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/:2/:3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching foo.example.com/1/** and *.example.com/1/2/3 defined in different rulesets is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules matching *.example.com/1/2/3 and foo.example.com/2/** defined in different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/2/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"adding rules matching foo.example.com/** and *.example.com/1/2/3 defined in different rulesets is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/*"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"overriding existing rule with wildcard in the host and at path end by a more specific rule from another rule set is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/:some"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/:some"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"rule matching *.example.com/1/** defined in one ruleset cannot be overridden by a rule matching foo.example.com/1/** from another ruleset": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"rule matching *.example.com/1/:some/3 defined in one ruleset cannot be overridden by a rule matching foo.example.com/1/:some/3 from another ruleset": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*.example.com", path: "/1/:some/3"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/1/:some/3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding a route with free wildcard at the path start from another ruleset is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding a route with free wildcard at the path end from another ruleset for a rule starting with a wildcard is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:some/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:some/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding a route with free wildcard at the path start from another ruleset for a rule starting with a wildcard is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:some/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding a route with free wildcard as host and at the path start from another ruleset for a rule starting with a wildcard is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:some/1"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "*", path: "/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"overriding a rule with multiple wildcards by a more specific rule for some of the path segments defined in a different rule set is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:a/:b/:c/:d"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/:a/1/:c/1"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"overriding of a rule defining a free wildcard at the end of the path by a more specific rule from another rule set is not possible": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/**"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/2/3"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")
			},
		},
		"adding rules with different exact hosts sharing a common subdomain prefix from different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "formscribe.example.com", path: "/**"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "funnel.example.com", path: "/.data"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
		"adding rules with different exact hosts sharing a common subdomain prefix and overlapping paths from different rulesets is fine": {
			initRules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foo.example.com", path: "/**"})

				return []rule.Rule{rul}
			}(),
			tbaRules: func() []rule.Rule {
				rul := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "foobar.example.com", path: "/**"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, err error, _ *repository) {
				t.Helper()

				require.NoError(t, err)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			mp := otel.GetMeterProvider()
			repo, err := newRepository(&ruleFactory{}, mp.Meter("test"))
			require.NoError(t, err)

			err = repo.AddRuleSet(t.Context(), tc.initRules[0].Source(), tc.initRules)

			if len(tc.tbaRules) != 0 {
				require.NoError(t, err)

				err = repo.AddRuleSet(t.Context(), tc.tbaRules[0].Source(), tc.tbaRules)
			}

			tc.assert(t, err, repo.(*repository))
		})
	}
}

func TestRepositoryDeleteRuleSet(t *testing.T) {
	t.Parallel()

	// GIVEN
	mp := otel.GetMeterProvider()
	repo, err := newRepository(&ruleFactory{}, mp.Meter("test"))
	require.NoError(t, err)

	impl := repo.(*repository)
	source := rule.RuleSet{ID: "1"}

	rule1 := &ruleImpl{id: "1", source: source}
	rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "*", path: "/foo/1"})

	rule2 := &ruleImpl{id: "2", source: source}
	rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "*", path: "/foo/2"})

	rule3 := &ruleImpl{id: "3", source: source}
	rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "*", path: "/foo/4"})

	rule4 := &ruleImpl{id: "4", source: source}
	rule4.routes = append(rule4.routes, &routeImpl{rule: rule4, host: "*", path: "/foo/4"})

	rules := []rule.Rule{rule1, rule2, rule3, rule4}

	require.NoError(t, repo.AddRuleSet(t.Context(), source, rules))
	assert.Len(t, impl.knownRules, 4)
	assert.False(t, impl.index.Empty())

	// WHEN
	err = repo.DeleteRuleSet(t.Context(), source)

	// THEN
	require.NoError(t, err)
	assert.Empty(t, impl.knownRules)
	assert.True(t, impl.index.Empty())
}

func TestRepositoryDeleteRulesFromDifferentRuleSets(t *testing.T) {
	t.Parallel()

	// GIVEN
	mp := otel.GetMeterProvider()
	repo, err := newRepository(&ruleFactory{}, mp.Meter("test"))
	require.NoError(t, err)

	barSource := rule.RuleSet{ID: "bar"}
	bazSource := rule.RuleSet{ID: "baz"}
	fooSource := rule.RuleSet{ID: "foo"}

	rule1 := &ruleImpl{id: "1", source: barSource}
	rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "example.com", path: "/bar/1"})

	rule2 := &ruleImpl{id: "3", source: barSource}
	rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "*.example.com", path: "/bar/3"})

	rule3 := &ruleImpl{id: "4", source: barSource}
	rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "foo.com", path: "/bar/4"})

	rule4 := &ruleImpl{id: "2", source: bazSource}
	rule4.routes = append(rule4.routes, &routeImpl{rule: rule4, host: "bar.com", path: "/baz/2"})

	rule5 := &ruleImpl{id: "4", source: fooSource}
	rule5.routes = append(rule5.routes, &routeImpl{rule: rule5, host: "*", path: "/foo/4"})

	rules1 := []rule.Rule{rule1, rule2, rule3}
	rules2 := []rule.Rule{rule4}
	rules3 := []rule.Rule{rule5}

	impl := repo.(*repository)

	// WHEN
	require.NoError(t, repo.AddRuleSet(t.Context(), barSource, rules1))
	require.NoError(t, repo.AddRuleSet(t.Context(), bazSource, rules2))
	require.NoError(t, repo.AddRuleSet(t.Context(), fooSource, rules3))

	// THEN
	assert.Len(t, impl.knownRules, 5)
	assert.False(t, impl.index.Empty())

	// WHEN
	err = repo.DeleteRuleSet(t.Context(), barSource)

	// THEN
	require.NoError(t, err)
	assert.Len(t, impl.knownRules, 2)
	assert.ElementsMatch(t, impl.knownRules, []rule.Rule{rules2[0], rules3[0]})

	_, err = impl.index.FindEntry("example.com", "/bar/1", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.Error(t, err) //nolint:testifylint

	_, err = impl.index.FindEntry("foo.example.com", "/bar/3", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.Error(t, err) //nolint:testifylint

	_, err = impl.index.FindEntry("foo.com", "/bar/4", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.Error(t, err) //nolint:testifylint

	_, err = impl.index.FindEntry("bar.com", "/baz/2", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.NoError(t, err) //nolint:testifylint

	_, err = impl.index.FindEntry("foo.bar", "/foo/4", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.NoError(t, err) //nolint:testifylint

	// WHEN
	err = repo.DeleteRuleSet(t.Context(), fooSource)

	// THEN
	require.NoError(t, err)
	assert.Len(t, impl.knownRules, 1)
	assert.ElementsMatch(t, impl.knownRules, []rule.Rule{rules2[0]})

	_, err = impl.index.FindEntry("foo.bar", "/foo/4", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.Error(t, err) //nolint:testifylint

	_, err = impl.index.FindEntry("bar.com", "/baz/2", radixtrie.LookupMatcherFunc[rule.Route](func(_ rule.Route, _, _ []string) bool { return true }))
	assert.NoError(t, err) //nolint:testifylint

	// WHEN
	err = repo.DeleteRuleSet(t.Context(), bazSource)

	// THEN
	require.NoError(t, err)
	assert.Empty(t, impl.knownRules)
	assert.True(t, impl.index.Empty())
}

func TestRepositoryUpdateRuleSetSingle(t *testing.T) {
	t.Parallel()

	// GIVEN
	mp := otel.GetMeterProvider()
	repo, err := newRepository(&ruleFactory{}, mp.Meter("test"))
	require.NoError(t, err)

	impl := repo.(*repository)
	source := rule.RuleSet{ID: "1"}

	rule1 := &ruleImpl{id: "1", source: source, hash: []byte{1}}
	rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "example.com", path: "/bar/1"})
	rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "bar.example.com", path: "/bar/1a"})

	rule2 := &ruleImpl{id: "2", source: source, hash: []byte{1}}
	rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "example.com", path: "/bar/2"})

	rule3 := &ruleImpl{id: "3", source: source, hash: []byte{1}}
	rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "foo.example.com", path: "/bar/2"})

	rule4 := &ruleImpl{id: "4", source: source, hash: []byte{1}}
	rule4.routes = append(rule4.routes, &routeImpl{rule: rule4, host: "baz.example.com", path: "/bar/4"})

	initialRules := []rule.Rule{rule1, rule2, rule3, rule4}

	require.NoError(t, repo.AddRuleSet(t.Context(), source, initialRules))

	// rule 1 changed: example.com/bar/1a gone, bar.example.com/bar/1b added
	rule1 = &ruleImpl{id: "1", source: source, hash: []byte{2}}
	rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "example.com", path: "/bar/1"})
	rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "bar.example.com", path: "/bar/1b"})
	// rule with id 2 is deleted
	// rule 3 changed: foo.example.com/bar/2 gone, foo.example.com/foo/3 and /foo/4 added
	rule3 = &ruleImpl{id: "3", source: source, hash: []byte{2}}
	rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "foo.example.com", path: "/foo/3"})
	rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "foo.example.com", path: "/foo/4"})
	// rule 4 same as before, but compiled again and therefore represented by a new instance
	oldRule4 := rule4
	rule4 = &ruleImpl{id: "4", source: source, hash: []byte{1}}
	rule4.routes = append(rule4.routes, &routeImpl{rule: rule4, host: "baz.example.com", path: "/bar/4"})

	updatedRules := []rule.Rule{rule1, rule3, rule4}

	// WHEN
	err = repo.UpdateRuleSet(t.Context(), source, updatedRules)

	// THEN
	require.NoError(t, err)

	assert.Len(t, impl.knownRules, 3)
	assert.False(t, impl.index.Empty())
	assert.Contains(t, impl.knownRules, rule1)
	assert.Contains(t, impl.knownRules, rule3)
	assert.Contains(t, impl.knownRules, rule4)

	for _, knownRule := range impl.knownRules {
		assert.NotSame(t, initialRules[0], knownRule)
		assert.NotSame(t, initialRules[1], knownRule)
		assert.NotSame(t, initialRules[2], knownRule)
		assert.NotSame(t, oldRule4, knownRule)
	}

	entry, err := impl.index.FindEntry("example.com", "/bar/1",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.NoError(t, err)
	assert.Same(t, rule1, entry.Value.Rule())

	_, err = impl.index.FindEntry("bar.example.com", "/bar/1a",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.Error(t, err)

	entry, err = impl.index.FindEntry("bar.example.com", "/bar/1b",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.NoError(t, err)
	assert.Same(t, rule1, entry.Value.Rule())

	_, err = impl.index.FindEntry("example.com", "/bar/2",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.Error(t, err)

	_, err = impl.index.FindEntry("foo.example.com", "/bar/2",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.Error(t, err)

	entry, err = impl.index.FindEntry("foo.example.com", "/foo/3",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.NoError(t, err)
	assert.Same(t, rule3, entry.Value.Rule())

	entry, err = impl.index.FindEntry("foo.example.com", "/foo/4",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.NoError(t, err)
	assert.Same(t, rule3, entry.Value.Rule())

	entry, err = impl.index.FindEntry("baz.example.com", "/bar/4",
		radixtrie.LookupMatcherFunc[rule.Route](
			func(_ rule.Route, _, _ []string) bool { return true }))
	require.NoError(t, err)
	assert.Same(t, rule4, entry.Value.Rule())
	assert.NotSame(t, oldRule4, entry.Value.Rule())
}

func TestRepositoryUpdateRuleSetMultiple(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		initRules    []rule.Rule
		updatedRules []rule.Rule
		assert       func(t *testing.T, err error, repo *repository, initRules, updatedRules []rule.Rule)
	}{
		"successful update": {
			initRules: func() []rule.Rule {
				rule1 := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}, hash: []byte{1}}
				rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "example.com", path: "/bar/1"})
				rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "bar.example.com", path: "/bar/1a"})

				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{1}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "example.com", path: "/bar/2"})

				rule3 := &ruleImpl{id: "3", source: rule.RuleSet{ID: "2"}, hash: []byte{1}}
				rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "baz.example.com", path: "/bar/3"})

				return []rule.Rule{rule1, rule2, rule3}
			}(),
			updatedRules: func() []rule.Rule {
				// rule 2 changed: example.com/bar/2 gone, foo.example.com/foo/3 and /foo/4 added
				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{2}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "foo.example.com", path: "/foo/3"})
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "foo.example.com", path: "/foo/4"})

				// rule 3 same as before, but compiled again and therefore represented by a new instance
				rule3 := &ruleImpl{id: "3", source: rule.RuleSet{ID: "2"}, hash: []byte{1}}
				rule3.routes = append(rule3.routes, &routeImpl{rule: rule3, host: "baz.example.com", path: "/bar/3"})

				return []rule.Rule{rule2, rule3}
			}(),
			assert: func(t *testing.T, err error, repo *repository, initRules, updatedRules []rule.Rule) {
				t.Helper()

				require.NoError(t, err)

				assert.Len(t, repo.knownRules, 3)
				assert.False(t, repo.index.Empty())
				assert.Contains(t, repo.knownRules, initRules[0])
				assert.Contains(t, repo.knownRules, updatedRules[0])
				assert.Contains(t, repo.knownRules, updatedRules[1])

				for _, knownRule := range repo.knownRules {
					assert.NotSame(t, initRules[1], knownRule)
					assert.NotSame(t, initRules[2], knownRule)
				}

				entry, err := repo.index.FindEntry("example.com", "/bar/1",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Same(t, initRules[0], entry.Value.Rule())

				entry, err = repo.index.FindEntry("bar.example.com", "/bar/1a",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Same(t, initRules[0], entry.Value.Rule())

				_, err = repo.index.FindEntry("example.com", "/bar/2",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.Error(t, err)

				entry, err = repo.index.FindEntry("foo.example.com", "/foo/3",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Same(t, updatedRules[0], entry.Value.Rule())

				entry, err = repo.index.FindEntry("foo.example.com", "/foo/4",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Same(t, updatedRules[0], entry.Value.Rule())

				entry, err = repo.index.FindEntry("baz.example.com", "/bar/3",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Same(t, updatedRules[1], entry.Value.Rule())
				assert.NotSame(t, initRules[2], entry.Value.Rule())
			},
		},
		"rule attempts to provide a more specific host for an existing rule in a different rule set": {
			initRules: func() []rule.Rule {
				rule1 := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}, hash: []byte{1}}
				rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "*.example.com", path: "/bar/1"})

				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{1}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "example.com", path: "/bar/2"})

				return []rule.Rule{rule1, rule2}
			}(),
			updatedRules: func() []rule.Rule {
				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{2}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "foo.example.com", path: "/bar/1"})

				return []rule.Rule{rule2}
			}(),
			assert: func(t *testing.T, err error, repo *repository, _, _ []rule.Rule) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")

				assert.Len(t, repo.knownRules, 2)
				assert.False(t, repo.index.Empty())

				entry, err := repo.index.FindEntry("foo.example.com", "/bar/1",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Equal(t, "1", entry.Value.Rule().ID())

				entry, err = repo.index.FindEntry("example.com", "/bar/2",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Equal(t, "2", entry.Value.Rule().ID())
			},
		},
		"rule attempts to provide a more specific host and path for an existing rule in a different rule set": {
			initRules: func() []rule.Rule {
				rule1 := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}, hash: []byte{1}}
				rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "*.example.com", path: "/:bar/1"})

				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{1}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "example.com", path: "/bar/2"})

				return []rule.Rule{rule1, rule2}
			}(),
			updatedRules: func() []rule.Rule {
				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{2}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "foo.example.com", path: "/bar/1"})

				return []rule.Rule{rule2}
			}(),
			assert: func(t *testing.T, err error, repo *repository, _, _ []rule.Rule) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")

				entry, err := repo.index.FindEntry("foo.example.com", "/bar/1",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Equal(t, "1", entry.Value.Rule().ID())

				entry, err = repo.index.FindEntry("example.com", "/bar/2",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Equal(t, "2", entry.Value.Rule().ID())
			},
		},
		"rule attempts to provide a more generic host and path for an existing rule in a different rule set": {
			initRules: func() []rule.Rule {
				rule1 := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1"}, hash: []byte{1}}
				rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "foo.example.com", path: "/bar/1"})

				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{1}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "example.com", path: "/bar/2"})

				return []rule.Rule{rule1, rule2}
			}(),
			updatedRules: func() []rule.Rule {
				rule2 := &ruleImpl{id: "2", source: rule.RuleSet{ID: "2"}, hash: []byte{2}}
				rule2.routes = append(rule2.routes, &routeImpl{rule: rule2, host: "*.example.com", path: "/:bar/1"})

				return []rule.Rule{rule2}
			}(),
			assert: func(t *testing.T, err error, repo *repository, _, _ []rule.Rule) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrConfiguration)
				require.ErrorContains(t, err, "conflicting rules")

				entry, err := repo.index.FindEntry("foo.example.com", "/bar/1",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Equal(t, "1", entry.Value.Rule().ID())

				entry, err = repo.index.FindEntry("example.com", "/bar/2",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.NoError(t, err)
				assert.Equal(t, "2", entry.Value.Rule().ID())

				_, err = repo.index.FindEntry("bar.example.com", "/foo/2",
					radixtrie.LookupMatcherFunc[rule.Route](
						func(_ rule.Route, _, _ []string) bool { return true }))
				require.Error(t, err)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			mp := otel.GetMeterProvider()
			repo, err := newRepository(&ruleFactory{}, mp.Meter("test"))
			require.NoError(t, err)

			err = repo.AddRuleSet(t.Context(), rule.RuleSet{ID: "1"}, tc.initRules)
			require.NoError(t, err)

			// WHEN
			err = repo.UpdateRuleSet(t.Context(), rule.RuleSet{ID: "2"}, tc.updatedRules)

			// THEN
			tc.assert(t, err, repo.(*repository), tc.initRules, tc.updatedRules)
		})
	}
}

func TestRepositoryFindRule(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		requestURL       *url.URL
		addRules         func(t *testing.T, repo rule.Repository)
		configureFactory func(t *testing.T, factory *mocks.FactoryMock)
		assert           func(t *testing.T, err error, rul rule.Rule, captures map[string]string)
	}{
		"no matching rule": {
			requestURL: &url.URL{Scheme: "http", Host: "foo.bar", Path: "/baz"},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			assert: func(t *testing.T, err error, _ rule.Rule, _ map[string]string) {
				t.Helper()

				require.Error(t, err)
				require.ErrorIs(t, err, pipeline.ErrNoRuleFound)
			},
		},
		"matches default rule": {
			requestURL: &url.URL{Scheme: "http", Host: "foo.bar", Path: "/baz"},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(true)
				factory.EXPECT().DefaultRule().Return(&ruleImpl{id: "test", isDefault: true})
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, &ruleImpl{id: "test", isDefault: true}, rul)
				assert.Empty(t, captures)
			},
		},
		"simple upstream rule match": {
			requestURL: &url.URL{Scheme: "http", Host: "foo.bar", Path: "/baz/bar"},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				rule1 := &ruleImpl{id: "test", source: source, hash: []byte{1}}
				rule1.routes = append(rule1.routes, &routeImpl{rule: rule1, host: "*", path: "/baz/bar", matcher: andMatcher{}})

				err := repo.AddRuleSet(t.Context(), source, []rule.Rule{rule1})
				require.NoError(t, err)
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)

				impl, ok := rul.(*ruleImpl)
				require.True(t, ok)

				assert.Equal(t, "test", impl.id)
				assert.Equal(t, "1", impl.source.ID)
				assert.Empty(t, captures)
			},
		},
		"upstream rule match with backtracking due to constraints limitations within the rule set": {
			requestURL: &url.URL{Scheme: "http", Host: "foo.bar", Path: "/baz/bar"},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				rule1 := &ruleImpl{id: "rule1", source: source, hash: []byte{1}}
				rule1.routes = append(rule1.routes,
					&routeImpl{
						rule: rule1,
						host: "foo.bar",
						path: "/baz/:id",
						matcher: &pathParamMatcher{
							newExactMatcher("foo"),
							"id",
							v1beta1.EncodedSlashesOff,
						},
					},
				)

				rule2 := &ruleImpl{id: "rule2", source: source, hash: []byte{1}}
				rule2.routes = append(rule2.routes,
					&routeImpl{
						rule: rule2,
						host: "foo.bar",
						path: "/baz/:id",
						matcher: &pathParamMatcher{
							newExactMatcher("baz"),
							"id",
							v1beta1.EncodedSlashesOff,
						},
					},
				)

				rule3 := &ruleImpl{id: "rule3", source: source, hash: []byte{1}}
				rule3.routes = append(rule3.routes,
					&routeImpl{
						rule:    rule3,
						host:    "*.bar",
						path:    "/baz/**",
						matcher: andMatcher{},
					},
				)

				err := repo.AddRuleSet(t.Context(), source, []rule.Rule{rule1, rule2, rule3})
				require.NoError(t, err)
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)

				impl, ok := rul.(*ruleImpl)
				require.True(t, ok)

				assert.Equal(t, "rule3", impl.id)
				assert.Equal(t, "1", impl.source.ID)
				assert.Empty(t, captures)
			},
		},
		"upstream rule match with backtracking within the rule set": {
			requestURL: &url.URL{Scheme: "http", Host: "foo.bar", Path: "/baz/foo/bar/baz"},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				rule1 := &ruleImpl{id: "rule1", source: source, hash: []byte{1}}
				rule1.routes = append(rule1.routes,
					&routeImpl{
						rule:    rule1,
						host:    "foo.bar",
						path:    "/baz/foo/:id",
						matcher: &andMatcher{},
					},
				)

				rule2 := &ruleImpl{id: "rule2", source: source, hash: []byte{1}}
				rule2.routes = append(rule2.routes,
					&routeImpl{
						rule:    rule2,
						host:    "foo.bar",
						path:    "/baz/**",
						matcher: andMatcher{},
					},
				)

				err := repo.AddRuleSet(t.Context(), source, []rule.Rule{rule1, rule2})
				require.NoError(t, err)
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)

				impl, ok := rul.(*ruleImpl)
				require.True(t, ok)

				assert.Equal(t, "rule2", impl.id)
				assert.Equal(t, "1", impl.source.ID)
				assert.Empty(t, captures)
			},
		},
		"encoded unreserved character selects specific rule": {
			requestURL: &url.URL{
				Scheme:  "http",
				Host:    "example.com",
				Path:    "/api/admin/users",
				RawPath: "/api/%61dmin/users",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				protected := &ruleImpl{
					id:     "protected",
					source: source,
					hash:   []byte{1},
				}
				protected.routes = append(protected.routes, &routeImpl{
					rule:    protected,
					host:    "example.com",
					path:    "/api/admin/**",
					matcher: andMatcher{},
				})

				public := &ruleImpl{
					id:     "public",
					source: source,
					hash:   []byte{2},
				}
				public.routes = append(public.routes, &routeImpl{
					rule:    public,
					host:    "example.com",
					path:    "/api/**",
					matcher: andMatcher{},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{protected, public},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, "protected", rul.ID())
				assert.Empty(t, captures)
			},
		},
		"fully encoded unreserved segment selects specific rule": {
			requestURL: &url.URL{
				Scheme:  "http",
				Host:    "example.com",
				Path:    "/api/admin/users",
				RawPath: "/api/%61%64%6D%69%6E/users",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				protected := &ruleImpl{
					id:     "protected",
					source: source,
					hash:   []byte{1},
				}
				protected.routes = append(protected.routes, &routeImpl{
					rule:    protected,
					host:    "example.com",
					path:    "/api/admin/**",
					matcher: andMatcher{},
				})

				public := &ruleImpl{
					id:     "public",
					source: source,
					hash:   []byte{2},
				}
				public.routes = append(public.routes, &routeImpl{
					rule:    public,
					host:    "example.com",
					path:    "/api/**",
					matcher: andMatcher{},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{protected, public},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, "protected", rul.ID())
				assert.Empty(t, captures)
			},
		},
		"encoded slash in path parameter selects specific rule over fallback": {
			requestURL: &url.URL{
				Scheme:  "http",
				Host:    "example.com",
				Path:    "/files/admin/secret",
				RawPath: "/files/admin%2Fsecret",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				protected := &ruleImpl{id: "protected", source: source, hash: []byte{1}}
				protected.routes = append(protected.routes, &routeImpl{
					rule: protected,
					host: "example.com",
					path: "/files/:name",
					matcher: &pathParamMatcher{
						newExactMatcher("admin%2Fsecret"),
						"name",
						v1beta1.EncodedSlashesOff,
					},
				})

				public := &ruleImpl{id: "public", source: source, hash: []byte{2}}
				public.routes = append(public.routes, &routeImpl{
					rule:    public,
					host:    "example.com",
					path:    "/files/**",
					matcher: andMatcher{},
				})

				require.NoError(t, repo.AddRuleSet(t.Context(), source, []rule.Rule{protected, public}))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, "protected", rul.ID())
				assert.Equal(t, map[string]string{"name": "admin%2Fsecret"}, captures)
			},
		},
		"reserved encoded slash remains part of capture": {
			requestURL: &url.URL{
				Scheme:  "http",
				Host:    "example.com",
				Path:    "/files/admin/users",
				RawPath: "/files/admin%2Fusers",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				protected := &ruleImpl{
					id:     "protected",
					source: source,
					hash:   []byte{1},
				}
				protected.routes = append(protected.routes, &routeImpl{
					rule:    protected,
					host:    "example.com",
					path:    "/files/admin/users",
					matcher: andMatcher{},
				})

				public := &ruleImpl{
					id:     "public",
					source: source,
					hash:   []byte{2},
				}
				public.routes = append(public.routes, &routeImpl{
					rule: public,
					host: "example.com",
					path: "/files/:value",
					matcher: &pathParamMatcher{
						newExactMatcher("admin%2Fusers"),
						"value",
						v1beta1.EncodedSlashesOnNoDecode,
					},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{protected, public},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, "public", rul.ID())
				assert.Len(t, captures, 1)
				assert.Equal(t, "admin%2Fusers", captures["value"])
			},
		},
		"does not decode percent encoding twice": {
			requestURL: &url.URL{
				Scheme:  "http",
				Host:    "example.com",
				Path:    "/api/%61",
				RawPath: "/api/%2561",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				protected := &ruleImpl{
					id:     "protected",
					source: source,
					hash:   []byte{1},
				}
				protected.routes = append(protected.routes, &routeImpl{
					rule:    protected,
					host:    "example.com",
					path:    "/api/a",
					matcher: andMatcher{},
				})

				public := &ruleImpl{
					id:     "public",
					source: source,
					hash:   []byte{2},
				}
				public.routes = append(public.routes, &routeImpl{
					rule: public,
					host: "example.com",
					path: "/api/:value",
					matcher: &pathParamMatcher{
						newExactMatcher("%61"),
						"value",
						v1beta1.EncodedSlashesOnNoDecode,
					},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{protected, public},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				assert.Equal(t, "public", rul.ID())
				assert.Len(t, captures, 1)
				assert.Equal(t, "%2561", captures["value"])
			},
		},
		"matches a generic route constrained by its second path parameter after rejecting a more specific route": {
			requestURL: &url.URL{
				Scheme: "http",
				Host:   "example.com",
				Path:   "/confidential/public",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				specific := &ruleImpl{
					id:     "specific",
					source: source,
					hash:   []byte{1},
				}
				specific.routes = append(specific.routes, &routeImpl{
					rule: specific,
					host: "example.com",
					path: "/:tenant/public",
					matcher: andMatcher{
						methodMatcher{http.MethodPost},
					},
				})

				generic := &ruleImpl{
					id:     "generic",
					source: source,
					hash:   []byte{2},
				}
				generic.routes = append(generic.routes, &routeImpl{
					rule: generic,
					host: "example.com",
					path: "/:tenant/:resource",
					matcher: andMatcher{
						&pathParamMatcher{
							newExactMatcher("public"),
							"resource",
							v1beta1.EncodedSlashesOff,
						},
					},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{specific, generic},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, rul)

				assert.Equal(t, "generic", rul.ID())
				assert.Equal(t, map[string]string{
					"tenant":   "confidential",
					"resource": "public",
				}, captures)
			},
		},
		"rejects a route whose path parameter constraint does not match": {
			requestURL: &url.URL{
				Scheme: "http",
				Host:   "example.com",
				Path:   "/confidential/public",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				specific := &ruleImpl{
					id:     "specific",
					source: source,
					hash:   []byte{1},
				}
				specific.routes = append(specific.routes, &routeImpl{
					rule: specific,
					host: "example.com",
					path: "/:tenant/public",
					matcher: andMatcher{
						methodMatcher{http.MethodPost},
					},
				})

				generic := &ruleImpl{
					id:     "generic",
					source: source,
					hash:   []byte{2},
				}
				generic.routes = append(generic.routes, &routeImpl{
					rule: generic,
					host: "example.com",
					path: "/:tenant/:resource",
					matcher: andMatcher{
						&pathParamMatcher{
							newExactMatcher("public"),
							"tenant",
							v1beta1.EncodedSlashesOff,
						},
					},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{specific, generic},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, _ map[string]string) {
				t.Helper()

				require.ErrorIs(t, err, pipeline.ErrNoRuleFound)
				assert.Nil(t, rul)
			},
		},
		"selects the fallback route after other matching candidates fail their constraints": {
			requestURL: &url.URL{
				Scheme: "http",
				Host:   "example.com",
				Path:   "/confidential/public",
			},
			configureFactory: func(t *testing.T, factory *mocks.FactoryMock) {
				t.Helper()

				factory.EXPECT().HasDefaultRule().Return(false)
			},
			addRules: func(t *testing.T, repo rule.Repository) {
				t.Helper()

				source := rule.RuleSet{ID: "1"}

				// Structurally most specific route. It matches the path, but must
				// be rejected because the request uses GET.
				specific := &ruleImpl{
					id:     "specific",
					source: source,
					hash:   []byte{1},
				}
				specific.routes = append(specific.routes, &routeImpl{
					rule: specific,
					host: "example.com",
					path: "/:tenant/public",
					matcher: andMatcher{
						methodMatcher{http.MethodPost},
					},
				})

				// This route structurally matches, but its path parameter
				// constraint does not: the actual tenant is "confidential".
				constrained := &ruleImpl{
					id:     "constrained",
					source: source,
					hash:   []byte{2},
				}
				constrained.routes = append(constrained.routes, &routeImpl{
					rule: constrained,
					host: "example.com",
					path: "/:tenant/:resource",
					matcher: andMatcher{
						&pathParamMatcher{
							newExactMatcher("public"),
							"tenant",
							v1beta1.EncodedSlashesOff,
						},
					},
				})

				// This is the rule that should be selected after both more
				// specific alternatives have been rejected.
				fallback := &ruleImpl{
					id:     "fallback",
					source: source,
					hash:   []byte{3},
				}
				fallback.routes = append(fallback.routes, &routeImpl{
					rule:    fallback,
					host:    "example.com",
					path:    "/:tenant/**",
					matcher: andMatcher{},
				})

				require.NoError(t, repo.AddRuleSet(
					t.Context(),
					source,
					[]rule.Rule{specific, constrained, fallback},
				))
			},
			assert: func(t *testing.T, err error, rul rule.Rule, captures map[string]string) {
				t.Helper()

				require.NoError(t, err)
				require.NotNil(t, rul)

				assert.Equal(t, "fallback", rul.ID())
				assert.Equal(t, map[string]string{
					"tenant": "confidential",
				}, captures)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			addRules := x.IfThenElse(tc.addRules != nil,
				tc.addRules,
				func(t *testing.T, _ rule.Repository) { t.Helper() })

			factory := mocks.NewFactoryMock(t)
			tc.configureFactory(t, factory)

			mp := otel.GetMeterProvider()

			repo, err := newRepository(factory, mp.Meter("test"))
			require.NoError(t, err)

			addRules(t, repo)

			req := &pipeline.Request{Method: http.MethodGet, URL: &pipeline.URL{URL: *tc.requestURL}}
			ctx := mocks2.NewContextMock(t)
			ctx.EXPECT().Context().Maybe().Return(t.Context())
			ctx.EXPECT().Request().Return(req)

			// WHEN
			rul, err := repo.FindRule(ctx)

			// THEN
			tc.assert(t, err, rul, req.URL.Captures)
		})
	}
}

func TestRepositoryCollectMetrics(t *testing.T) {
	t.Parallel()

	for uc, tc := range map[string]struct {
		rules  []rule.Rule
		assert func(t *testing.T, dp []metricdata.DataPoint[int64])
	}{
		"no ruleset loaded": {
			assert: func(t *testing.T, dp []metricdata.DataPoint[int64]) {
				t.Helper()

				require.Empty(t, dp)
			},
		},
		"single ruleset with a single rule": {
			rules: func() []rule.Rule {
				rul := &ruleImpl{id: "1", source: rule.RuleSet{ID: "1", Provider: "test-provider", Name: "test"}}
				rul.routes = append(rul.routes, &routeImpl{rule: rul, host: "example.com", path: "/1/:some"})

				return []rule.Rule{rul}
			}(),
			assert: func(t *testing.T, dp []metricdata.DataPoint[int64]) {
				t.Helper()

				require.Len(t, dp, 1)
				assertDataPointForRuleSet(t, dp, rule.RuleSet{ID: "1", Provider: "test-provider", Name: "test"}, 1)
			},
		},
		"single ruleset with multiple rules": {
			rules: func() []rule.Rule {
				rs1 := rule.RuleSet{ID: "2", Provider: "test-provider", Name: "test rs"}

				rul1 := &ruleImpl{id: "1", source: rs1}
				rul1.routes = append(rul1.routes, &routeImpl{rule: rul1, host: "example.com", path: "/1/foo"})

				rul2 := &ruleImpl{id: "1", source: rs1}
				rul2.routes = append(rul2.routes, &routeImpl{rule: rul2, host: "example.com", path: "/2/:some"})

				return []rule.Rule{rul1, rul2}
			}(),
			assert: func(t *testing.T, dp []metricdata.DataPoint[int64]) {
				t.Helper()

				require.Len(t, dp, 1)
				assertDataPointForRuleSet(t, dp, rule.RuleSet{ID: "2", Provider: "test-provider", Name: "test rs"}, 2)
			},
		},
		"multiple rulesets with multiple rules, each": {
			rules: func() []rule.Rule {
				rs1 := rule.RuleSet{ID: "3", Provider: "some-provider", Name: "rs 1"}
				rs2 := rule.RuleSet{ID: "4", Provider: "other-provider", Name: "rs 2"}

				rul1 := &ruleImpl{id: "1", source: rs1}
				rul1.routes = append(rul1.routes, &routeImpl{rule: rul1, host: "example.com", path: "/1/foo"})

				rul2 := &ruleImpl{id: "2", source: rs1}
				rul2.routes = append(rul2.routes, &routeImpl{rule: rul2, host: "example.com", path: "/2/:some"})

				rul3 := &ruleImpl{id: "3", source: rs2}
				rul3.routes = append(rul3.routes, &routeImpl{rule: rul3, host: "example.com", path: "/3/foo"})

				rul4 := &ruleImpl{id: "4", source: rs2}
				rul4.routes = append(rul4.routes, &routeImpl{rule: rul4, host: "example.com", path: "/4/:some"})

				rul5 := &ruleImpl{id: "5", source: rs2}
				rul5.routes = append(rul5.routes, &routeImpl{rule: rul5, host: "example.com", path: "/5/:some"})

				return []rule.Rule{rul1, rul2, rul3, rul4, rul5}
			}(),
			assert: func(t *testing.T, dp []metricdata.DataPoint[int64]) {
				t.Helper()

				require.Len(t, dp, 2)

				assertDataPointForRuleSet(t, dp, rule.RuleSet{ID: "3", Provider: "some-provider", Name: "rs 1"}, 2)
				assertDataPointForRuleSet(t, dp, rule.RuleSet{ID: "4", Provider: "other-provider", Name: "rs 2"}, 3)
			},
		},
	} {
		t.Run(uc, func(t *testing.T) {
			// GIVEN
			reader := metric.NewManualReader()
			mp := metric.NewMeterProvider(
				metric.WithResource(resource.Default()),
				metric.WithReader(reader),
			)
			factory := mocks.NewFactoryMock(t)
			factory.EXPECT().HasDefaultRule().Return(false)

			repo, err := newRepository(factory, mp.Meter("test"))
			require.NoError(t, err)

			for _, rul := range tc.rules {
				err = repo.AddRuleSet(t.Context(), rul.Source(), []rule.Rule{rul})
				require.NoError(t, err)
			}

			var (
				rm metricdata.ResourceMetrics
				dp []metricdata.DataPoint[int64]
			)

			// WHEN
			require.NoError(t, reader.Collect(t.Context(), &rm))

			// THEN
			if len(rm.ScopeMetrics) > 0 {
				require.Len(t, rm.ScopeMetrics, 1)

				sm := rm.ScopeMetrics[0]
				require.Len(t, sm.Metrics, 1)

				assert.Equal(t, "rules.loaded", sm.Metrics[0].Name)
				assert.Equal(t, "{rule}", sm.Metrics[0].Unit)
				assert.Equal(t, "Number of loaded rules", sm.Metrics[0].Description)

				data, ok := sm.Metrics[0].Data.(metricdata.Gauge[int64])
				require.True(t, ok)

				dp = data.DataPoints
			}

			tc.assert(t, dp)
		})
	}
}

func assertDataPointForRuleSet(t *testing.T, points []metricdata.DataPoint[int64], rs rule.RuleSet, expValue int64) {
	t.Helper()

	var mdp metricdata.DataPoint[int64]

	for _, dp := range points {
		if res, present := dp.Attributes.Value(ruleSetIDKey); present && res.AsString() == rs.ID {
			mdp = dp

			break
		}
	}

	require.NotEmpty(t, mdp)

	require.Equal(t, 3, mdp.Attributes.Len())

	assert.Equal(t, expValue, mdp.Value)
	val, present := mdp.Attributes.Value(ruleSetNameKey)
	require.True(t, present)
	assert.Equal(t, rs.Name, val.AsString())

	val, present = mdp.Attributes.Value(ruleSetProviderKey)
	require.True(t, present)
	assert.Equal(t, rs.Provider, val.AsString())
}
