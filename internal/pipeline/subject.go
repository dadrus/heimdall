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
	"crypto/sha256"
	"slices"

	"github.com/dadrus/heimdall/internal/x/stringx"
)

type Subject map[string]*Principal

func (s Subject) ID() string {
	if principal, ok := s["default"]; ok {
		return principal.ID
	}

	return ""
}

func (s Subject) Attributes() map[string]any {
	if principal, ok := s["default"]; ok {
		return principal.Attributes
	}

	return map[string]any{}
}

func (s Subject) Hash() []byte {
	hash := sha256.New()

	if len(s) <= 1 {
		for name, principal := range s {
			hash.Write(stringx.ToBytes(name))
			hash.Write(principal.Hash())
		}
	} else {
		names := make([]string, 0, len(s))

		for name := range s {
			names = append(names, name)
		}

		slices.Sort(names)

		for _, name := range names {
			hash.Write(stringx.ToBytes(name))
			hash.Write(s[name].Hash())
		}
	}

	var result [sha256.Size]byte

	return hash.Sum(result[:0])
}
