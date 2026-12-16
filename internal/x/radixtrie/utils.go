// Copyright 2022-2025 Dimitrij Drus <dadrus@gmx.de>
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

package radixtrie

import (
	"fmt"
	"strings"
)

func commonPrefixLen(a, b string) int {
	n := 0
	for n < len(a) && n < len(b) && a[n] == b[n] {
		n++
	}

	return n
}

func reverseHost(s string) string {
	parts := strings.Split(s, ".")

	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}

	return strings.Join(parts, ".")
}

// ValidatePathWildcardNames checks that named wildcards are unique within a path pattern.
func ValidatePathWildcardNames(path string) error {
	names := make(map[string]struct{})

	for segment := range strings.SplitSeq(path, "/") {
		if len(segment) < 2 || (segment[0] != ':' && segment[0] != '*') || segment[1:] == "*" {
			continue
		}

		name := segment[1:]
		if _, exists := names[name]; exists {
			return fmt.Errorf("%w: duplicate parameter name '%s' in '%s'", ErrInvalidPath, name, path)
		}

		names[name] = struct{}{}
	}

	return nil
}
