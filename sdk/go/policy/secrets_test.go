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
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/urn"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
	"github.com/stretchr/testify/assert"
)

func TestPreserveSecrets(t *testing.T) {
	t.Parallel()

	secret := func(v property.Value) property.Value { return v.WithSecret(true) }
	str := func(s string) property.Value { return property.New(s) }
	object := func(m map[string]property.Value) property.Value { return property.New(props(m)) }
	list := func(vs ...property.Value) property.Value { return property.New(vs) }

	tests := []struct {
		name     string
		original property.Map
		updated  property.Map
		want     property.Map
	}{
		{
			name:     "replaced secret stays secret",
			original: props(map[string]property.Value{"password": secret(str("old"))}),
			updated:  props(map[string]property.Value{"password": str("new")}),
			want:     props(map[string]property.Value{"password": secret(str("new"))}),
		},
		{
			name:     "secret replaced with a map stays secret",
			original: props(map[string]property.Value{"password": secret(str("old"))}),
			updated:  props(map[string]property.Value{"password": object(map[string]property.Value{"k": str("v")})}),
			want: props(map[string]property.Value{
				"password": secret(object(map[string]property.Value{"k": str("v")})),
			}),
		},
		{
			name: "map holding a secret replaced with a string becomes secret",
			original: props(map[string]property.Value{
				"creds": object(map[string]property.Value{"password": secret(str("hunter2")), "user": str("u")}),
			}),
			updated: props(map[string]property.Value{"creds": str("u:hunter2")}),
			want:    props(map[string]property.Value{"creds": secret(str("u:hunter2"))}),
		},
		{
			name:     "removed secret is not added back",
			original: props(map[string]property.Value{"password": secret(str("old")), "name": str("n")}),
			updated:  props(map[string]property.Value{"name": str("n2")}),
			want:     props(map[string]property.Value{"name": str("n2")}),
		},
		{
			name: "nested map entries match by key",
			original: props(map[string]property.Value{
				"auth": object(map[string]property.Value{"token": secret(str("t")), "user": str("u")}),
			}),
			updated: props(map[string]property.Value{
				"auth": object(map[string]property.Value{"token": str("t2"), "user": str("u2"), "new": str("n")}),
			}),
			want: props(map[string]property.Value{
				"auth": object(map[string]property.Value{"token": secret(str("t2")), "user": str("u2"), "new": str("n")}),
			}),
		},
		{
			name:     "array holding a secret becomes secret as a whole",
			original: props(map[string]property.Value{"keys": list(str("a"), secret(str("s3cr3t")))}),
			updated:  props(map[string]property.Value{"keys": list(str("s3cr3t"))}),
			want:     props(map[string]property.Value{"keys": secret(list(str("s3cr3t")))}),
		},
		{
			name:     "array without secrets is unchanged",
			original: props(map[string]property.Value{"keys": list(str("a"), str("b"))}),
			updated:  props(map[string]property.Value{"keys": list(str("b"))}),
			want:     props(map[string]property.Value{"keys": list(str("b"))}),
		},
		{
			name:     "value that is already secret stays secret",
			original: props(map[string]property.Value{"name": str("n")}),
			updated:  props(map[string]property.Value{"name": secret(str("n2"))}),
			want:     props(map[string]property.Value{"name": secret(str("n2"))}),
		},
		{
			name:     "no secrets leaves values unchanged",
			original: props(map[string]property.Value{"name": str("n"), "size": property.New(1.0)}),
			updated:  props(map[string]property.Value{"name": str("n2"), "size": property.New(property.Computed)}),
			want:     props(map[string]property.Value{"name": str("n2"), "size": property.New(property.Computed)}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := preserveSecrets(tt.original, tt.updated)
			assert.Truef(t, mapsEqual(tt.want, got), "want %#v\ngot  %#v", tt.want, got)
		})
	}
}

func TestPreserveSecrets_UpdatedMapMetadata_Kept(t *testing.T) {
	t.Parallel()

	dependency := urn.URN("urn:pulumi:dev::project::pkg:index:Res::dep")
	original := props(map[string]property.Value{
		"auth": property.New(props(map[string]property.Value{"token": property.New("t").WithSecret(true)})),
	})
	updated := props(map[string]property.Value{
		"auth": property.New(props(map[string]property.Value{"token": property.New("t2")})).
			WithDependencies([]urn.URN{dependency}),
	})

	got := preserveSecrets(original, updated)

	assert.Equal(t, []urn.URN{dependency}, got.Get("auth").Dependencies())
	assert.False(t, got.Get("auth").Secret())
	assert.True(t, got.Get("auth").AsMap().Get("token").Secret())
}
