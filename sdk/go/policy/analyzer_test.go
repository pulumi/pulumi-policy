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
	"slices"
	"strings"
	"testing"

	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestNewAnalyzer_InvalidArguments_ReturnsError(t *testing.T) {
	t.Parallel()

	resourcePolicy := func(modify func(p *ResourceValidationPolicy)) PolicyPackArgs {
		p := &ResourceValidationPolicy{Name: "p", ValidateResource: reporting("")}
		modify(p)
		return PolicyPackArgs{Policies: []Policy{p}}
	}

	tests := []struct {
		name     string
		packName string
		args     PolicyPackArgs
		wantErr  string
	}{
		{
			name:    "empty pack name",
			wantErr: `invalid policy pack name ""`,
		},
		{
			name:     "pack name with a space",
			packName: "my pack",
			wantErr:  `invalid policy pack name "my pack"`,
		},
		{
			name:     "pack name longer than 100 characters",
			packName: strings.Repeat("a", 101),
			wantErr:  "invalid policy pack name",
		},
		{
			name:     "invalid pack enforcement level",
			packName: "pack",
			args:     PolicyPackArgs{EnforcementLevel: "strict"},
			wantErr:  `invalid enforcement level "strict" for policy pack "pack"`,
		},
		{
			name:     "nil policy",
			packName: "pack",
			args:     PolicyPackArgs{Policies: []Policy{nil}},
			wantErr:  "policy 0: policy is nil",
		},
		{
			name:     "nil resource policy pointer",
			packName: "pack",
			args:     PolicyPackArgs{Policies: []Policy{(*ResourceValidationPolicy)(nil)}},
			wantErr:  "policy is a nil *ResourceValidationPolicy",
		},
		{
			name:     "nil stack policy pointer",
			packName: "pack",
			args:     PolicyPackArgs{Policies: []Policy{(*StackValidationPolicy)(nil)}},
			wantErr:  "policy is a nil *StackValidationPolicy",
		},
		{
			name:     "resource policy without callbacks",
			packName: "pack",
			args:     PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{Name: "p"}}},
			wantErr:  `resource policy "p" must set ValidateResource or RemediateResource`,
		},
		{
			name:     "stack policy without callback",
			packName: "pack",
			args:     PolicyPackArgs{Policies: []Policy{&StackValidationPolicy{Name: "p"}}},
			wantErr:  `stack policy "p" must set ValidateStack`,
		},
		{
			name:     "empty policy name",
			packName: "pack",
			args:     resourcePolicy(func(p *ResourceValidationPolicy) { p.Name = "" }),
			wantErr:  "policy name must not be empty",
		},
		{
			name:     "reserved policy name",
			packName: "pack",
			args:     resourcePolicy(func(p *ResourceValidationPolicy) { p.Name = "all" }),
			wantErr:  `invalid policy name "all": "all" is a reserved name`,
		},
		{
			name:     "invalid policy enforcement level",
			packName: "pack",
			args:     resourcePolicy(func(p *ResourceValidationPolicy) { p.EnforcementLevel = "strict" }),
			wantErr:  `policy "p": invalid enforcement level "strict"`,
		},
		{
			name:     "invalid severity",
			packName: "pack",
			args:     resourcePolicy(func(p *ResourceValidationPolicy) { p.Severity = "urgent" }),
			wantErr:  `policy "p": invalid severity "urgent"`,
		},
		{
			name:     "config schema declares enforcementLevel",
			packName: "pack",
			args: resourcePolicy(func(p *ResourceValidationPolicy) {
				p.ConfigSchema = &PolicyConfigSchema{Properties: map[string]map[string]any{"enforcementLevel": {}}}
			}),
			wantErr: "enforcementLevel cannot be declared in ConfigSchema.Properties",
		},
		{
			name:     "config schema requires enforcementLevel",
			packName: "pack",
			args: resourcePolicy(func(p *ResourceValidationPolicy) {
				p.ConfigSchema = &PolicyConfigSchema{Required: []string{"enforcementLevel"}}
			}),
			wantErr: "enforcementLevel cannot be listed in ConfigSchema.Required",
		},
		{
			name:     "config schema that is not JSON-serializable",
			packName: "pack",
			args: resourcePolicy(func(p *ResourceValidationPolicy) {
				p.ConfigSchema = &PolicyConfigSchema{Properties: map[string]map[string]any{"x": {"default": make(chan int)}}}
			}),
			wantErr: `policy "p": config schema`,
		},
		{
			name:     "initial config with invalid enforcement level",
			packName: "pack",
			args:     PolicyPackArgs{InitialConfig: PolicyPackConfig{"p": {EnforcementLevel: "strict"}}},
			wantErr:  `initial config for policy "p": invalid enforcement level "strict"`,
		},
		{
			name:     "initial config with enforcementLevel property",
			packName: "pack",
			args: PolicyPackArgs{InitialConfig: PolicyPackConfig{
				"p": {Properties: map[string]any{"enforcementLevel": "mandatory"}},
			}},
			wantErr: "set PolicyConfig.EnforcementLevel instead",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := newAnalyzer(tt.packName, tt.args)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestNewAnalyzer_PackNameAtMaximumLength_Succeeds(t *testing.T) {
	t.Parallel()

	_, err := newAnalyzer(strings.Repeat("a", 100), PolicyPackArgs{})
	require.NoError(t, err)
}

// fullyPopulatedArgs sets every field that GetAnalyzerInfo reports, with non-zero values.
func fullyPopulatedArgs() PolicyPackArgs {
	return PolicyPackArgs{
		EnforcementLevel: EnforcementLevelMandatory,
		Version:          "1.2.3",
		Description:      "Pack description",
		DisplayName:      "Pack",
		Readme:           "# Pack",
		Provider:         "random",
		Tags:             []string{"security"},
		Repository:       "https://example.com/pack",
		Policies: []Policy{
			&ResourceValidationPolicy{
				Name:             "resource-policy",
				Description:      "Resource description",
				EnforcementLevel: EnforcementLevelRemediate,
				DisplayName:      "Resource policy",
				Severity:         SeverityHigh,
				Framework: &PolicyComplianceFramework{
					Name:          "cis",
					Version:       "1.4",
					Reference:     "2.1.1",
					Specification: "Enable encryption",
				},
				Tags:             []string{"strings"},
				RemediationSteps: "Increase the length.",
				URL:              "https://example.com/resource-policy",
				ConfigSchema: &PolicyConfigSchema{
					Properties: map[string]map[string]any{
						"minLength": {"type": "integer", "default": 8},
						"charset":   {"type": "string", "enum": []string{"alpha", "numeric"}},
					},
					Required: []string{"minLength"},
				},
				ValidateResource: reporting(""),
			},
			&StackValidationPolicy{
				Name:          "stack-policy",
				Description:   "Stack description",
				Severity:      SeverityLow,
				ValidateStack: noStackValidation,
			},
		},
		InitialConfig: PolicyPackConfig{
			"resource-policy": {EnforcementLevel: EnforcementLevelMandatory, Properties: map[string]any{"minLength": 12}},
		},
	}
}

func TestGetAnalyzerInfo_WithoutStackConfiguration_ReturnsPackMetadata(t *testing.T) {
	t.Parallel()

	// `pulumi policy publish` calls GetAnalyzerInfo without calling ConfigureStack first.
	a := newTestAnalyzer(t, fullyPopulatedArgs())

	info, err := a.GetAnalyzerInfo(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)

	want := &pulumirpc.AnalyzerInfo{
		Name:           testPackName,
		DisplayName:    "Pack",
		Version:        "1.2.3",
		SupportsConfig: true,
		Description:    "Pack description",
		Readme:         "# Pack",
		Provider:       "random",
		Tags:           []string{"security"},
		Repository:     "https://example.com/pack",
		Policies: []*pulumirpc.PolicyInfo{
			{
				Name:             "resource-policy",
				DisplayName:      "Resource policy",
				Description:      "Resource description",
				EnforcementLevel: pulumirpc.EnforcementLevel_REMEDIATE,
				ConfigSchema: &pulumirpc.PolicyConfigSchema{
					Properties: mustStruct(t, map[string]any{
						"minLength": map[string]any{"type": "integer", "default": 8},
						"charset":   map[string]any{"type": "string", "enum": []any{"alpha", "numeric"}},
					}),
					Required: []string{"minLength"},
				},
				PolicyType: pulumirpc.PolicyType_POLICY_TYPE_RESOURCE,
				Severity:   pulumirpc.PolicySeverity_POLICY_SEVERITY_HIGH,
				Framework: &pulumirpc.PolicyComplianceFramework{
					Name:          "cis",
					Version:       "1.4",
					Reference:     "2.1.1",
					Specification: "Enable encryption",
				},
				Tags:             []string{"strings"},
				RemediationSteps: "Increase the length.",
				Url:              "https://example.com/resource-policy",
			},
			{
				Name:             "stack-policy",
				Description:      "Stack description",
				EnforcementLevel: pulumirpc.EnforcementLevel_MANDATORY,
				PolicyType:       pulumirpc.PolicyType_POLICY_TYPE_STACK,
				Severity:         pulumirpc.PolicySeverity_POLICY_SEVERITY_LOW,
			},
		},
		InitialConfig: map[string]*pulumirpc.PolicyConfig{
			"resource-policy": {
				EnforcementLevel: pulumirpc.EnforcementLevel_MANDATORY,
				Properties:       mustStruct(t, map[string]any{"minLength": 12}),
			},
		},
	}
	assertProtoEqual(t, want, info)
}

// TestGetAnalyzerInfo_FullyPopulatedPack_SetsEveryProtoField fails when analyzer.proto gains a field that
// buildAnalyzerInfo does not map, so that the Go SDK does not silently fall behind the Node.js and Python SDKs.
func TestGetAnalyzerInfo_FullyPopulatedPack_SetsEveryProtoField(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, fullyPopulatedArgs())
	info, err := a.GetAnalyzerInfo(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)

	assertAllFieldsSet(t, info)
	resourcePolicy := info.GetPolicies()[0]
	// PolicyInfo.message is not set by the Node.js or Python SDKs either.
	assertAllFieldsSet(t, resourcePolicy, "message")
	assertAllFieldsSet(t, resourcePolicy.GetFramework())
	assertAllFieldsSet(t, resourcePolicy.GetConfigSchema())
	assertAllFieldsSet(t, info.GetInitialConfig()["resource-policy"])
}

func assertAllFieldsSet(t *testing.T, msg proto.Message, ignored ...protoreflect.Name) {
	t.Helper()
	m := msg.ProtoReflect()
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		field := fields.Get(i)
		if slices.Contains(ignored, field.Name()) {
			continue
		}
		assert.Truef(t, m.Has(field), "%s is not set; map it or list it as ignored", field.FullName())
	}
}

func TestGetAnalyzerInfo_InitialConfig_OmitsEmptyEntries(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{InitialConfig: PolicyPackConfig{
		"level-only":      {EnforcementLevel: EnforcementLevelDisabled},
		"properties-only": {Properties: map[string]any{"tags": []string{"owner"}}},
		"empty":           {},
	}})

	info, err := a.GetAnalyzerInfo(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)

	assertProtoEqual(t, &pulumirpc.AnalyzerInfo{
		Name:           testPackName,
		Version:        defaultVersion,
		SupportsConfig: true,
		InitialConfig: map[string]*pulumirpc.PolicyConfig{
			"level-only": {EnforcementLevel: pulumirpc.EnforcementLevel_DISABLED},
			"properties-only": {
				Properties: mustStruct(t, map[string]any{"tags": []any{"owner"}}),
			},
		},
	}, info)
}

func TestGetAnalyzerInfo_CallerMutatesResult_LaterCallsUnaffected(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, fullyPopulatedArgs())
	first, err := a.GetAnalyzerInfo(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
	first.Policies[0].Name = "changed"

	second, err := a.GetAnalyzerInfo(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
	assert.Equal(t, "resource-policy", second.GetPolicies()[0].GetName())
}

func TestConfigure_UnknownEnforcementLevel_ReturnsInvalidArgument(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{})
	_, err := a.Configure(context.Background(), &pulumirpc.ConfigureAnalyzerRequest{
		PolicyConfig: map[string]*pulumirpc.PolicyConfig{"p": {EnforcementLevel: pulumirpc.EnforcementLevel(99)}},
	})

	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.ErrorContains(t, err, `config for policy "p": unknown enforcement level 99`)
}

func TestHandshakeAndCancel_ReturnEmptyResponses(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{})

	_, err := a.Handshake(context.Background(), &pulumirpc.AnalyzerHandshakeRequest{EngineAddress: "127.0.0.1:1"})
	require.NoError(t, err)
	_, err = a.Cancel(context.Background(), &emptypb.Empty{})
	require.NoError(t, err)
}
