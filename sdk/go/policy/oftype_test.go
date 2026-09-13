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
	"context"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type randomStringProps struct {
	Length int `pulumi:"length"`
}

func stringArgs(length float64) ResourceValidationArgs {
	return ResourceValidationArgs{
		Type:  testStringType,
		URN:   testURN("res"),
		Props: props(map[string]property.Value{"length": property.New(length)}),
	}
}

func assertNotApplicableForType(t *testing.T, err error, resourceType string) {
	t.Helper()
	var notApplicable *NotApplicableError
	require.ErrorAs(t, err, &notApplicable)
	assert.Equal(t, "Policy only applies to resources of type '"+resourceType+"'", notApplicable.Reason)
}

func TestValidateResourceOfType_OtherType_NotApplicableWithoutCallingValidate(t *testing.T) {
	t.Parallel()

	called := false
	validate := ValidateResourceOfType(testPetType,
		func(context.Context, randomStringProps, ResourceValidationArgs, ReportViolation) error {
			called = true
			return nil
		})

	err := validate(context.Background(), stringArgs(5), func(string, string) {})

	assertNotApplicableForType(t, err, testPetType)
	assert.False(t, called)
}

func TestValidateResourceOfType_MatchingType_PassesDecodedProps(t *testing.T) {
	t.Parallel()

	var got randomStringProps
	var gotURN string
	validate := ValidateResourceOfType(testStringType,
		func(_ context.Context, p randomStringProps, args ResourceValidationArgs, _ ReportViolation) error {
			got, gotURN = p, args.URN
			return nil
		})

	require.NoError(t, validate(context.Background(), stringArgs(5), func(string, string) {}))

	assert.Equal(t, randomStringProps{Length: 5}, got)
	assert.Equal(t, testURN("res"), gotURN)
}

func TestValidateResourceOfType_DecodeFails_ReturnsError(t *testing.T) {
	t.Parallel()

	validate := ValidateResourceOfType(testStringType,
		func(context.Context, randomStringProps, ResourceValidationArgs, ReportViolation) error { return nil })

	err := validate(context.Background(), stringArgs(1.5), func(string, string) {})

	assert.EqualError(t, err, "policy: cannot decode number into int at .length: not a whole number in range")
}

func TestRemediateResourceOfType_TypeFiltering(t *testing.T) {
	t.Parallel()

	remediate := RemediateResourceOfType(testStringType,
		func(_ context.Context, p randomStringProps, args ResourceValidationArgs) (*property.Map, error) {
			updated := args.Props.Set("length", property.New(float64(p.Length*2)))
			return &updated, nil
		})

	got, err := remediate(context.Background(), stringArgs(5))
	require.NoError(t, err)
	assert.Equal(t, 10.0, got.Get("length").AsNumber())

	args := stringArgs(5)
	args.Type = testPetType
	got, err = remediate(context.Background(), args)
	assertNotApplicableForType(t, err, testStringType)
	assert.Nil(t, got)
}

func TestValidateRemediateResourceOfType_EachSideDiscardsTheOtherOutput(t *testing.T) {
	t.Parallel()

	validate, remediate := ValidateRemediateResourceOfType(testStringType,
		func(
			_ context.Context, p randomStringProps, args ResourceValidationArgs, report ReportViolation,
		) (*property.Map, error) {
			if p.Length < 10 {
				report("too short", "")
				updated := args.Props.Set("length", property.New(10.0))
				return &updated, nil
			}
			return nil, nil
		})

	var reports []string
	require.NoError(t, validate(context.Background(), stringArgs(5), func(message, _ string) {
		reports = append(reports, message)
	}))
	assert.Equal(t, []string{"too short"}, reports)

	got, err := remediate(context.Background(), stringArgs(5))
	require.NoError(t, err)
	assert.Equal(t, 10.0, got.Get("length").AsNumber())

	args := stringArgs(5)
	args.Type = testPetType
	assertNotApplicableForType(t, validate(context.Background(), args, func(string, string) {}), testStringType)
	_, err = remediate(context.Background(), args)
	assertNotApplicableForType(t, err, testStringType)
}

func TestValidateStackResourcesOfType_FiltersResourcesInOrder(t *testing.T) {
	t.Parallel()

	resources := []*PolicyResource{
		{Type: testStringType, URN: "urn:a", Props: props(map[string]property.Value{"length": property.New(1.0)})},
		{Type: testPetType, URN: "urn:b"},
		{Type: testStringType, URN: "urn:c", Props: props(map[string]property.Value{"length": property.New(3.0)})},
	}
	var gotProps []randomStringProps
	var gotURNs []string
	validate := ValidateStackResourcesOfType(testStringType,
		func(_ context.Context, p []randomStringProps, args StackValidationArgs, _ ReportViolation) error {
			gotProps = p
			for _, r := range args.Resources {
				gotURNs = append(gotURNs, r.URN)
			}
			return nil
		})

	args := StackValidationArgs{Resources: resources}
	require.NoError(t, validate(context.Background(), args, func(string, string) {}))

	assert.Equal(t, []randomStringProps{{Length: 1}, {Length: 3}}, gotProps)
	assert.Equal(t, []string{"urn:a", "urn:c"}, gotURNs)
	assert.Len(t, args.Resources, 3)
}

func TestValidateStackResourcesOfType_NoMatchingResources_NotApplicable(t *testing.T) {
	t.Parallel()

	validate := ValidateStackResourcesOfType(testStringType,
		func(context.Context, []randomStringProps, StackValidationArgs, ReportViolation) error { return nil })

	err := validate(context.Background(), StackValidationArgs{
		Resources: []*PolicyResource{{Type: testPetType}},
	}, func(string, string) {})

	assertNotApplicableForType(t, err, testStringType)
}
