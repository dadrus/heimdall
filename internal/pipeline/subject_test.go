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
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSubjectHash(t *testing.T) {
	t.Parallel()

	// GIVEN
	for name, tc := range map[string]struct {
		subject Subject
		want    string
	}{
		"empty subject": {
			subject: Subject{},
			want:    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		"single principal": {
			subject: Subject{"default": &Principal{ID: "foo"}},
			want:    "54cb6000904cfa510686e473a03faa691f2e2be9a22c88aa3be8f0f8420c2872",
		},
		"multiple principals": {
			subject: Subject{
				"default": &Principal{ID: "foo", Attributes: map[string]any{"baz": "bar"}},
				"other":   &Principal{ID: "bar"},
			},
			want: "087a25f0f22ee645b75fbe2a4ee3a039bd98f62de54e7b02a6a186c04d8bf100",
		},
	} {
		t.Run(name, func(t *testing.T) {
			// WHEN
			hash := tc.subject.Hash()

			// THEN
			require.Equal(t, tc.want, hex.EncodeToString(hash))
		})
	}
}
