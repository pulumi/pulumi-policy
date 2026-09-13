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

import "fmt"

// NotApplicableError marks a policy as not applicable to the resource or stack being validated.
type NotApplicableError struct {
	// Reason explains why the policy does not apply. It may be empty.
	Reason string
}

func (e *NotApplicableError) Error() string {
	if e.Reason == "" {
		return "policy does not apply"
	}
	return "policy does not apply: " + e.Reason
}

// NotApplicable returns an error that marks the policy as not applicable. The reason may be empty.
func NotApplicable(reason string) error {
	return &NotApplicableError{Reason: reason}
}

// UnknownValueError reports that a policy needs a property value that is unknown during preview, such as an ID the
// provider assigns on create. The engine then shows an advisory diagnostic instead of failing the preview.
// DecodeProps returns this error. Policies that read property.Map values directly can return it too.
type UnknownValueError struct {
	// Path is the property path of the unknown value, e.g. ".tags.owner" or ".rules[0]". It is empty when the path
	// is not known.
	Path string
}

func (e *UnknownValueError) Error() string {
	if e.Path == "" {
		return "a value can't be known during preview"
	}
	return fmt.Sprintf("value at %s can't be known during preview", e.Path)
}
