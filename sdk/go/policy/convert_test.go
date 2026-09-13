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
	"math"
	"testing"
	"time"

	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
)

func TestConvertOptions_CustomTimeouts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		seconds float64
		want    time.Duration
	}{
		{name: "zero means the provider default", seconds: 0, want: 0},
		{name: "fractional seconds", seconds: 1.5, want: 1500 * time.Millisecond},
		{name: "longest representable timeout is capped", seconds: 1e10, want: time.Duration(math.MaxInt64)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := convertOptions(&pulumirpc.AnalyzerResourceOptions{
				CustomTimeouts: &pulumirpc.AnalyzerResourceOptions_CustomTimeouts{
					Create: tt.seconds, Update: tt.seconds, Delete: tt.seconds,
				},
			})

			assert.Equal(t, PolicyCustomTimeouts{Create: tt.want, Update: tt.want, Delete: tt.want}, got.CustomTimeouts)
		})
	}
}

func TestConvertOptions_NilOptions_ReturnsZeroValue(t *testing.T) {
	t.Parallel()

	assert.Equal(t, PolicyResourceOptions{}, convertOptions(nil))
}
