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
	"errors"
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func setting(key string, value property.Value) ResourceRemediation {
	return func(_ context.Context, args ResourceValidationArgs) (*property.Map, error) {
		updated := args.Props.Set(key, value)
		return &updated, nil
	}
}

func TestRemediate_RunsOnlyAtRemediateLevel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		packLevel   EnforcementLevel
		policyLevel EnforcementLevel
		configLevel *pulumirpc.EnforcementLevel
		wantRun     bool
	}{
		{name: "policy remediate level runs", policyLevel: EnforcementLevelRemediate, wantRun: true},
		{name: "pack remediate level runs", packLevel: EnforcementLevelRemediate, wantRun: true},
		{name: "default advisory level does not run"},
		{name: "mandatory level does not run", policyLevel: EnforcementLevelMandatory},
		{
			name:        "advisory config overrides remediate policy",
			policyLevel: EnforcementLevelRemediate,
			configLevel: ptr(pulumirpc.EnforcementLevel_ADVISORY),
		},
		{
			name:        "remediate config enables remediation",
			policyLevel: EnforcementLevelAdvisory,
			configLevel: ptr(pulumirpc.EnforcementLevel_REMEDIATE),
			wantRun:     true,
		},
		{
			name:        "disabled config skips remediation",
			policyLevel: EnforcementLevelRemediate,
			configLevel: ptr(pulumirpc.EnforcementLevel_DISABLED),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := newTestAnalyzer(t, PolicyPackArgs{
				EnforcementLevel: tt.packLevel,
				Policies: []Policy{&ResourceValidationPolicy{
					Name:              "p",
					EnforcementLevel:  tt.policyLevel,
					RemediateResource: setting("length", property.New(10.0)),
				}},
			})
			if tt.configLevel != nil {
				configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {EnforcementLevel: *tt.configLevel}})
			}

			resp, err := a.Remediate(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
			require.NoError(t, err)

			if tt.wantRun {
				assert.Len(t, resp.GetRemediations(), 1)
			} else {
				assert.Empty(t, resp.GetRemediations())
			}
		})
	}
}

func TestRemediate_PolicyWithoutRemediateResource_ReportsNotApplicable(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "validation-only",
		EnforcementLevel: EnforcementLevelRemediate,
		ValidateResource: reporting(""),
	}}})

	resp, err := a.Remediate(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Empty(t, resp.GetRemediations())
	require.Len(t, resp.GetNotApplicable(), 1)
	assertProtoEqual(t, &pulumirpc.PolicyNotApplicable{
		PolicyName: "validation-only",
		Reason:     "Policy does not implement RemediateResource",
	}, resp.GetNotApplicable()[0])
}

func TestRemediate_MultiplePolicies_EachSeesPreviousResult(t *testing.T) {
	t.Parallel()

	var secondSaw property.Value
	a := newTestAnalyzer(t, PolicyPackArgs{
		EnforcementLevel: EnforcementLevelRemediate,
		Version:          "3.0.0",
		Policies: []Policy{
			&ResourceValidationPolicy{
				Name:              "length",
				Description:       "Sets the length.",
				RemediateResource: setting("length", property.New(10.0)),
			},
			&ResourceValidationPolicy{
				Name:        "special",
				Description: "Disables special characters.",
				RemediateResource: func(ctx context.Context, args ResourceValidationArgs) (*property.Map, error) {
					secondSaw = args.Props.Get("length")
					return setting("special", property.New(false))(ctx, args)
				},
			},
		},
	})
	req := analyzeRequest(t, testStringType, "res", props(map[string]property.Value{"length": property.New(5.0)}))

	resp, err := a.Remediate(context.Background(), req)
	require.NoError(t, err)

	assert.Equal(t, 10.0, secondSaw.AsNumber())
	require.Len(t, resp.GetRemediations(), 2)
	first, second := resp.GetRemediations()[0], resp.GetRemediations()[1]
	assert.Equal(t, "length", first.GetPolicyName())
	assert.Equal(t, testPackName, first.GetPolicyPackName())
	assert.Equal(t, "3.0.0", first.GetPolicyPackVersion())
	assert.Equal(t, "Sets the length.", first.GetDescription())
	assert.Empty(t, first.GetDiagnostic())
	assert.True(t, mapsEqual(props(map[string]property.Value{
		"length": property.New(10.0),
	}), unmarshalTestProps(t, first.GetProperties())))
	assert.Equal(t, "special", second.GetPolicyName())
	assert.True(t, mapsEqual(props(map[string]property.Value{
		"length":  property.New(10.0),
		"special": property.New(false),
	}), unmarshalTestProps(t, second.GetProperties())))
}

func TestRemediate_NilResult_ReturnsNoRemediation(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelRemediate,
		RemediateResource: func(context.Context, ResourceValidationArgs) (*property.Map, error) {
			return nil, nil
		},
	}}})

	resp, err := a.Remediate(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Empty(t, resp.GetRemediations())
	assert.Empty(t, resp.GetNotApplicable())
}

func TestRemediate_ReplacingSecretValues_KeepsThemSecret(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelRemediate,
		RemediateResource: func(context.Context, ResourceValidationArgs) (*property.Map, error) {
			updated := props(map[string]property.Value{
				"password": property.New("new"),
				"nested": property.New(props(map[string]property.Value{
					"token": property.New("t2"),
					"plain": property.New("p2"),
					"added": property.New("n"),
				})),
				"list":  property.New([]property.Value{property.New("a2"), property.New("b2"), property.New("c2")}),
				"added": property.New("z"),
			})
			return &updated, nil
		},
	}}})
	req := analyzeRequest(t, testStringType, "res", props(map[string]property.Value{
		"password": property.New("old").WithSecret(true),
		"nested": property.New(props(map[string]property.Value{
			"token": property.New("t").WithSecret(true),
			"plain": property.New("p"),
		})),
		"list": property.New([]property.Value{property.New("a").WithSecret(true), property.New("b")}),
	}))

	resp, err := a.Remediate(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, resp.GetRemediations(), 1)
	got := unmarshalTestProps(t, resp.GetRemediations()[0].GetProperties())
	assert.True(t, got.Get("password").Secret())
	assert.Equal(t, "new", got.Get("password").AsString())
	nested := got.Get("nested").AsMap()
	assert.True(t, nested.Get("token").Secret())
	assert.False(t, nested.Get("plain").Secret())
	assert.False(t, nested.Get("added").Secret())
	// Array elements cannot be matched after a remediation, so a list that held a secret becomes secret as a whole.
	assert.True(t, got.Get("list").Secret())
	assert.False(t, got.Get("added").Secret())
}

func TestRemediate_InternalKeys_VisibleToRemediation(t *testing.T) {
	t.Parallel()

	var got property.Map
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelRemediate,
		RemediateResource: func(_ context.Context, args ResourceValidationArgs) (*property.Map, error) {
			got = args.Props
			return nil, nil
		},
	}}})
	req := analyzeRequest(t, testStringType, "res", props(map[string]property.Value{
		"__defaults": property.New([]property.Value{property.New("length")}),
	}))

	_, err := a.Remediate(context.Background(), req)
	require.NoError(t, err)

	_, hasDefaults := got.GetOk("__defaults")
	assert.True(t, hasDefaults)
}

func TestRemediate_ResultWithComputedValue_KeepsItComputed(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:              "p",
		EnforcementLevel:  EnforcementLevelRemediate,
		RemediateResource: setting("length", property.New(10.0)),
	}}})
	req := analyzeRequest(t, testPetType, "pet", props(map[string]property.Value{
		"prefix": property.New(property.Computed),
	}))

	resp, err := a.Remediate(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, resp.GetRemediations(), 1)
	assert.True(t, unmarshalTestProps(t, resp.GetRemediations()[0].GetProperties()).Get("prefix").IsComputed())
}

func TestRemediate_UnknownValue_ReturnsDiagnostic(t *testing.T) {
	t.Parallel()

	type pet struct {
		Prefix string `pulumi:"prefix"`
	}
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		Description:      "Fixes prefixes.",
		EnforcementLevel: EnforcementLevelRemediate,
		RemediateResource: RemediateResourceOfType(testPetType,
			func(context.Context, pet, ResourceValidationArgs) (*property.Map, error) {
				return nil, errors.New("must not run")
			}),
	}}})
	req := analyzeRequest(t, testPetType, "pet", props(map[string]property.Value{
		"prefix": property.New(property.Computed),
	}))

	resp, err := a.Remediate(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, resp.GetRemediations(), 1)
	assertProtoEqual(t, &pulumirpc.Remediation{
		PolicyName:        "p",
		PolicyPackName:    testPackName,
		PolicyPackVersion: defaultVersion,
		Description:       "Fixes prefixes.",
		Diagnostic: "can't run remediation 'p' from policy pack 'test-pack@v0.0.1' during preview: " +
			"value at .prefix can't be known during preview",
	}, resp.GetRemediations()[0])
}

func TestRemediate_NotApplicable_ReportsReason(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelRemediate,
		RemediateResource: RemediateResourceOfType(testPetType,
			func(context.Context, struct{}, ResourceValidationArgs) (*property.Map, error) {
				return nil, errors.New("must not run")
			}),
	}}})

	resp, err := a.Remediate(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Empty(t, resp.GetRemediations())
	require.Len(t, resp.GetNotApplicable(), 1)
	assert.Equal(t, "Policy only applies to resources of type '"+testPetType+"'", resp.GetNotApplicable()[0].GetReason())
}

func TestRemediate_PolicyFails_ReturnsUnknownStatus(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		remediation ResourceRemediation
		wantMessage string
	}{
		{
			name: "error",
			remediation: func(context.Context, ResourceValidationArgs) (*property.Map, error) {
				updated := property.Map{}
				return &updated, errors.New("boom")
			},
			wantMessage: "Error remediating resource with remediation 'p' from policy pack 'test-pack@v0.0.1':\nboom",
		},
		{
			name: "panic",
			remediation: func(context.Context, ResourceValidationArgs) (*property.Map, error) {
				panic("kaboom")
			},
			wantMessage: "panic: kaboom",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
				Name:              "p",
				EnforcementLevel:  EnforcementLevelRemediate,
				RemediateResource: tt.remediation,
			}}})

			_, err := a.Remediate(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))

			assert.Equal(t, codes.Unknown, status.Code(err))
			assert.Contains(t, status.Convert(err).Message(), tt.wantMessage)
		})
	}
}

func TestRemediate_NoPolicyAtRemediateLevel_SkipsDecodingProperties(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:              "p",
		EnforcementLevel:  EnforcementLevelMandatory,
		RemediateResource: setting("length", property.New(10.0)),
	}}})
	req := analyzeRequest(t, testStringType, "res", property.Map{})
	req.Properties = undecodableProps(t)

	resp, err := a.Remediate(context.Background(), req)
	require.NoError(t, err)
	assert.Empty(t, resp.GetRemediations())

	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {EnforcementLevel: pulumirpc.EnforcementLevel_REMEDIATE}})
	_, err = a.Remediate(context.Background(), req)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}
