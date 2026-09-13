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
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForEachIndex_VisitsEveryIndexOnce(t *testing.T) {
	t.Parallel()

	const n = 1000
	var calls [n]atomic.Int32

	err := forEachIndex(n, func(i int) error {
		calls[i].Add(1)
		return nil
	})

	require.NoError(t, err)
	for i := range calls {
		assert.Equalf(t, int32(1), calls[i].Load(), "index %d", i)
	}
}

func TestForEachIndex_SeveralFailures_ReturnsLowestIndexError(t *testing.T) {
	t.Parallel()

	err := forEachIndex(1000, func(i int) error {
		if i == 300 || i == 700 {
			return fmt.Errorf("index %d", i)
		}
		return nil
	})

	assert.EqualError(t, err, "index 300")
}

func TestForEachIndex_Panic_ReturnsError(t *testing.T) {
	t.Parallel()

	err := forEachIndex(100, func(i int) error {
		if i == 5 {
			panic(errors.New("boom"))
		}
		return nil
	})

	assert.EqualError(t, err, "panic: boom")
}

func TestForEachIndex_Zero_CallsNothing(t *testing.T) {
	t.Parallel()

	err := forEachIndex(0, func(int) error { return errors.New("must not be called") })

	assert.NoError(t, err)
}
