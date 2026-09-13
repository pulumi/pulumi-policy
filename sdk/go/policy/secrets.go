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

import "github.com/pulumi/pulumi/sdk/v3/go/property"

// preserveSecrets marks values in updated secret wherever original held a secret, so that a remediation cannot write
// a secret, or a value derived from one, to state in plaintext.
//
// Maps are matched key by key. When the original value at a path contains a secret and the updated value at that
// path is not a map, such as an array whose elements may have moved or a value of another kind, the whole updated
// value is marked secret. Secrecy follows paths, not values: a key that exists only in updated, or a key whose
// original value held no secret, is left unchanged even if the remediation copied a secret into it. Remediations that
// move secret values must mark them with WithSecret.
//
// Each level calls HasSecrets, so the cost is O(n * d) for n values nested d levels deep.
func preserveSecrets(original, updated property.Map) property.Map {
	return preserveSecretValue(property.New(original), property.New(updated)).AsMap()
}

func preserveSecretValue(original, updated property.Value) property.Value {
	switch {
	case original.Secret():
		return updated.WithSecret(true)
	case !original.HasSecrets():
		return updated
	case original.IsMap() && updated.IsMap():
		originalMap, updatedMap := original.AsMap(), updated.AsMap()
		merged := make(map[string]property.Value, updatedMap.Len())
		for key, value := range updatedMap.All {
			if originalValue, ok := originalMap.GetOk(key); ok {
				value = preserveSecretValue(originalValue, value)
			}
			merged[key] = value
		}
		return property.New(property.NewMap(merged)).
			WithSecret(updated.Secret()).
			WithDependencies(updated.Dependencies())
	default:
		return updated.WithSecret(true)
	}
}
