// Copyright 2026, Pulumi Corporation.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"runtime/debug"
	"testing"

	"github.com/blang/semver"
	"github.com/stretchr/testify/assert"
)

func TestModuleVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		info debug.BuildInfo
		want string
	}{
		{
			name: "dependency with a release version",
			info: debug.BuildInfo{
				Main: debug.Module{Path: "example.com/pack"},
				Deps: []*debug.Module{{Path: "other/module", Version: "v9.9.9"}, {Path: modulePath, Version: "v1.22.0"}},
			},
			want: "1.22.0",
		},
		{
			name: "dependency with a pseudo-version",
			info: debug.BuildInfo{
				Main: debug.Module{Path: "example.com/pack"},
				Deps: []*debug.Module{{Path: modulePath, Version: "v0.0.0-20260913154910-abcdef123456"}},
			},
			want: "0.0.0-20260913154910-abcdef123456",
		},
		{
			name: "main module",
			info: debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "v1.23.0"}},
			want: "1.23.0",
		},
		{
			name: "development build",
			info: debug.BuildInfo{Main: debug.Module{Path: modulePath, Version: "(devel)"}},
			want: "",
		},
		{
			name: "module not linked",
			info: debug.BuildInfo{Main: debug.Module{Path: "example.com/pack"}},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := moduleVersion(&tt.info)

			assert.Equal(t, tt.want, got)
			if got != "" {
				// The engine parses the version with semver.ParseTolerant.
				_, err := semver.ParseTolerant(got)
				assert.NoError(t, err)
			}
		})
	}
}
