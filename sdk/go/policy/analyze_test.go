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
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAnalyze_EnforcementLevelResolution(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		packLevel   EnforcementLevel
		policyLevel EnforcementLevel
		configLevel *pulumirpc.EnforcementLevel
		// want is nil when the policy must not run.
		want *pulumirpc.EnforcementLevel
	}{
		{
			name: "defaults to advisory",
			want: ptr(pulumirpc.EnforcementLevel_ADVISORY),
		},
		{
			name:      "pack level applies to a policy without a level",
			packLevel: EnforcementLevelMandatory,
			want:      ptr(pulumirpc.EnforcementLevel_MANDATORY),
		},
		{
			name:        "policy level overrides pack level",
			packLevel:   EnforcementLevelMandatory,
			policyLevel: EnforcementLevelAdvisory,
			want:        ptr(pulumirpc.EnforcementLevel_ADVISORY),
		},
		{
			name:        "config overrides policy level",
			policyLevel: EnforcementLevelMandatory,
			configLevel: ptr(pulumirpc.EnforcementLevel_ADVISORY),
			want:        ptr(pulumirpc.EnforcementLevel_ADVISORY),
		},
		{
			name:        "config enables a disabled policy",
			policyLevel: EnforcementLevelDisabled,
			configLevel: ptr(pulumirpc.EnforcementLevel_MANDATORY),
			want:        ptr(pulumirpc.EnforcementLevel_MANDATORY),
		},
		{
			name:        "config disables a policy",
			policyLevel: EnforcementLevelMandatory,
			configLevel: ptr(pulumirpc.EnforcementLevel_DISABLED),
		},
		{
			name:        "disabled policy does not run",
			policyLevel: EnforcementLevelDisabled,
		},
		{
			name:      "disabled pack level does not run policies without a level",
			packLevel: EnforcementLevelDisabled,
		},
		{
			name:        "remediate level reports as mandatory",
			policyLevel: EnforcementLevelRemediate,
			want:        ptr(pulumirpc.EnforcementLevel_MANDATORY),
		},
		{
			name:        "remediate config reports as mandatory",
			policyLevel: EnforcementLevelAdvisory,
			configLevel: ptr(pulumirpc.EnforcementLevel_REMEDIATE),
			want:        ptr(pulumirpc.EnforcementLevel_MANDATORY),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ran := false
			a := newTestAnalyzer(t, PolicyPackArgs{
				EnforcementLevel: tt.packLevel,
				Policies: []Policy{&ResourceValidationPolicy{
					Name:             "p",
					EnforcementLevel: tt.policyLevel,
					ValidateResource: func(_ context.Context, _ ResourceValidationArgs, report ReportViolation) error {
						ran = true
						report("violation", "")
						return nil
					},
				}},
			})
			if tt.configLevel != nil {
				configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {EnforcementLevel: *tt.configLevel}})
			}

			resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
			require.NoError(t, err)

			if tt.want == nil {
				assert.False(t, ran)
				assert.Empty(t, resp.GetDiagnostics())
				return
			}
			require.Len(t, resp.GetDiagnostics(), 1)
			assert.Equal(t, *tt.want, resp.GetDiagnostics()[0].GetEnforcementLevel())
		})
	}
}

func TestAnalyze_ReportViolation_BuildsDiagnostics(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{
		Version: "2.0.0",
		Policies: []Policy{&ResourceValidationPolicy{
			Name:             "min-length",
			Description:      "Strings must be long.",
			EnforcementLevel: EnforcementLevelMandatory,
			Severity:         SeverityCritical,
			ValidateResource: func(_ context.Context, _ ResourceValidationArgs, report ReportViolation) error {
				report("", "")
				report("length is 5", "urn:custom")
				return nil
			},
		}},
	})

	resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 2)
	assertProtoEqual(t, &pulumirpc.AnalyzeDiagnostic{
		PolicyName:        "min-length",
		PolicyPackName:    testPackName,
		PolicyPackVersion: "2.0.0",
		Description:       "Strings must be long.",
		Message:           "Strings must be long.",
		EnforcementLevel:  pulumirpc.EnforcementLevel_MANDATORY,
		Severity:          pulumirpc.PolicySeverity_POLICY_SEVERITY_CRITICAL,
	}, resp.GetDiagnostics()[0])
	assertProtoEqual(t, &pulumirpc.AnalyzeDiagnostic{
		PolicyName:        "min-length",
		PolicyPackName:    testPackName,
		PolicyPackVersion: "2.0.0",
		Description:       "Strings must be long.",
		Message:           "Strings must be long.\nlength is 5",
		EnforcementLevel:  pulumirpc.EnforcementLevel_MANDATORY,
		Urn:               "urn:custom",
		Severity:          pulumirpc.PolicySeverity_POLICY_SEVERITY_CRITICAL,
	}, resp.GetDiagnostics()[1])
}

func TestAnalyze_PolicyWithoutValidateResource_ReportsNotApplicable(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "remediation-only",
		RemediateResource: func(context.Context, ResourceValidationArgs) (*property.Map, error) {
			return nil, nil
		},
	}}})

	resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Empty(t, resp.GetDiagnostics())
	require.Len(t, resp.GetNotApplicable(), 1)
	assertProtoEqual(t, &pulumirpc.PolicyNotApplicable{
		PolicyName: "remediation-only",
		Reason:     "Policy does not implement ValidateResource",
	}, resp.GetNotApplicable()[0])
}

func TestAnalyze_WrappedNotApplicableError_ReportsReason(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(context.Context, ResourceValidationArgs, ReportViolation) error {
			return fmt.Errorf("checking: %w", NotApplicable("only for production stacks"))
		},
	}}})

	resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	require.Len(t, resp.GetNotApplicable(), 1)
	assert.Equal(t, "only for production stacks", resp.GetNotApplicable()[0].GetReason())
}

func TestAnalyze_ValidateResourceOfTypeForOtherType_ReportsNotApplicable(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: ValidateResourceOfType(testPetType,
			func(context.Context, struct{}, ResourceValidationArgs, ReportViolation) error {
				return errors.New("must not run")
			}),
	}}})

	resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	require.Len(t, resp.GetNotApplicable(), 1)
	assert.Equal(t, "Policy only applies to resources of type '"+testPetType+"'",
		resp.GetNotApplicable()[0].GetReason())
}

func TestAnalyze_UnknownValueDuringPreview_ReportsAdvisoryAndContinues(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&ResourceValidationPolicy{
			Name:             "prefix",
			Description:      "Prefixes must be short.",
			EnforcementLevel: EnforcementLevelMandatory,
			Severity:         SeverityHigh,
			ValidateResource: func(_ context.Context, args ResourceValidationArgs, report ReportViolation) error {
				report("reported before the unknown value", "")
				var decoded struct {
					Prefix string `pulumi:"prefix"`
				}
				return DecodeProps(args.Props, &decoded)
			},
		},
		&ResourceValidationPolicy{Name: "next", ValidateResource: reporting("next ran")},
	}})
	req := analyzeRequest(t, testPetType, "pet", props(map[string]property.Value{
		"prefix": property.New(property.Computed),
	}))

	resp, err := a.Analyze(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 3)
	assert.Equal(t, "Prefixes must be short.\nreported before the unknown value", resp.GetDiagnostics()[0].GetMessage())
	assertProtoEqual(t, &pulumirpc.AnalyzeDiagnostic{
		PolicyName:        "prefix",
		PolicyPackName:    testPackName,
		PolicyPackVersion: defaultVersion,
		Description:       "Prefixes must be short.",
		Message: "can't run policy 'prefix' from policy pack 'test-pack@v0.0.1' during preview: " +
			"value at .prefix can't be known during preview",
		EnforcementLevel: pulumirpc.EnforcementLevel_ADVISORY,
		Severity:         pulumirpc.PolicySeverity_POLICY_SEVERITY_HIGH,
	}, resp.GetDiagnostics()[1])
	assert.Equal(t, "\nnext ran", resp.GetDiagnostics()[2].GetMessage())
}

func TestAnalyze_PolicyReturnsError_ReturnsUnknownStatus(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(context.Context, ResourceValidationArgs, ReportViolation) error {
			return errors.New("boom")
		},
	}}})

	_, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))

	assert.Equal(t, codes.Unknown, status.Code(err))
	assert.Equal(t, "Error validating resource with policy 'p' from policy pack 'test-pack@v0.0.1':\nboom",
		status.Convert(err).Message())
}

func TestAnalyze_PolicyPanics_ReturnsErrorWithStack(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(context.Context, ResourceValidationArgs, ReportViolation) error {
			panic("kaboom")
		},
	}}})

	_, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))

	assert.Equal(t, codes.Unknown, status.Code(err))
	assert.Contains(t, err.Error(), "panic: kaboom")
	assert.Contains(t, err.Error(), "goroutine ")
}

func TestAnalyze_RequestFields_PassedToPolicy(t *testing.T) {
	t.Parallel()

	var got ResourceValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			got = args
			return nil
		},
	}}})
	_, err := a.ConfigureStack(context.Background(), &pulumirpc.AnalyzerStackConfigureRequest{
		Tags: map[string]string{"env": "prod"},
	})
	require.NoError(t, err)
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {
		EnforcementLevel: pulumirpc.EnforcementLevel_MANDATORY,
		Properties:       mustStruct(t, map[string]any{"minLength": 10}),
	}})
	req := &pulumirpc.AnalyzeRequest{
		Type: testStringType,
		Urn:  testURN("res"),
		Name: "res",
		Properties: marshalTestProps(t, props(map[string]property.Value{
			"length":   property.New(8.0),
			"password": property.New("hunter2").WithSecret(true),
		})),
		Options: &pulumirpc.AnalyzerResourceOptions{
			Protect:                    true,
			IgnoreChanges:              []string{"length"},
			DeleteBeforeReplace:        false,
			DeleteBeforeReplaceDefined: true,
			AdditionalSecretOutputs:    []string{"result"},
			Aliases:                    []string{"urn:old"},
			CustomTimeouts:             &pulumirpc.AnalyzerResourceOptions_CustomTimeouts{Create: 1, Update: 2, Delete: 3},
			Parent:                     "urn:parent",
		},
		Provider: &pulumirpc.AnalyzerProviderResource{
			Type:       "pulumi:providers:random",
			Urn:        "urn:provider",
			Name:       "default",
			Properties: marshalTestProps(t, props(map[string]property.Value{"version": property.New("4.0.0")})),
		},
	}

	_, err = a.Analyze(context.Background(), req)
	require.NoError(t, err)

	assert.Equal(t, testStringType, got.Type)
	assert.Equal(t, testURN("res"), got.URN)
	assert.Equal(t, "res", got.Name)
	assert.Equal(t, 8.0, got.Props.Get("length").AsNumber())
	assert.True(t, got.Props.Get("password").Secret())
	assert.Equal(t, "hunter2", got.Props.Get("password").AsString())
	assert.Equal(t, PolicyResourceOptions{
		Protect:             true,
		IgnoreChanges:       []string{"length"},
		DeleteBeforeReplace: ptr(false),
		Aliases:             []string{"urn:old"},
		CustomTimeouts: PolicyCustomTimeouts{
			Create: time.Second, Update: 2 * time.Second, Delete: 3 * time.Second,
		},
		AdditionalSecretOutputs: []string{"result"},
		Parent:                  "urn:parent",
	}, got.Opts)
	require.NotNil(t, got.Provider)
	assert.Equal(t, "pulumi:providers:random", got.Provider.Type)
	assert.Equal(t, "urn:provider", got.Provider.URN)
	assert.Equal(t, "default", got.Provider.Name)
	assert.Equal(t, "4.0.0", got.Provider.Props.Get("version").AsString())
	assert.Equal(t, map[string]string{"env": "prod"}, got.StackTags)

	var config struct {
		MinLength int `json:"minLength"`
	}
	require.NoError(t, got.GetConfig(&config))
	assert.Equal(t, 10, config.MinLength)
}

func TestAnalyze_DeleteBeforeReplaceNotDefined_IsNil(t *testing.T) {
	t.Parallel()

	var got ResourceValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			got = args
			return nil
		},
	}}})
	req := analyzeRequest(t, testStringType, "res", property.Map{})
	req.Options.DeleteBeforeReplace = true

	_, err := a.Analyze(context.Background(), req)
	require.NoError(t, err)

	assert.Nil(t, got.Opts.DeleteBeforeReplace)
	assert.Nil(t, got.Provider)
}

func TestAnalyze_InternalKeys_HiddenFromValidation(t *testing.T) {
	t.Parallel()

	var got property.Map
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			got = args.Props
			return nil
		},
	}}})
	req := analyzeRequest(t, testStringType, "res", props(map[string]property.Value{
		"__defaults": property.New([]property.Value{property.New("length")}),
		"length":     property.New(5.0),
	}))

	_, err := a.Analyze(context.Background(), req)
	require.NoError(t, err)

	_, hasDefaults := got.GetOk("__defaults")
	assert.False(t, hasDefaults)
	assert.Equal(t, 5.0, got.Get("length").AsNumber())
}

func TestAnalyze_MissingResourceOptions_ReturnsCLIUpgradeError(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		ValidateResource: reporting(""),
	}}})
	req := analyzeRequest(t, testStringType, "res", property.Map{})
	req.Options = nil

	_, err := a.Analyze(context.Background(), req)

	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "A more recent version of the Pulumi CLI is required")
}

func TestAnalyze_PolicyMutatesArgs_LaterPolicySeesOriginal(t *testing.T) {
	t.Parallel()

	var got ResourceValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&ResourceValidationPolicy{
			Name: "mutator",
			ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
				args.StackTags["env"] = "mutated"
				args.Opts.IgnoreChanges[0] = "mutated"
				args.Opts.Aliases[0] = "mutated"
				args.Opts.AdditionalSecretOutputs[0] = "mutated"
				*args.Opts.DeleteBeforeReplace = true
				args.Config[1] = 'X'
				args.Provider.Name = "mutated"
				return nil
			},
		},
		&ResourceValidationPolicy{
			Name: "observer",
			ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
				got = args
				return nil
			},
		},
	}})
	_, err := a.ConfigureStack(context.Background(), &pulumirpc.AnalyzerStackConfigureRequest{
		Tags: map[string]string{"env": "prod"},
	})
	require.NoError(t, err)
	shared := mustStruct(t, map[string]any{"minLength": 10})
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{
		"mutator":  {Properties: shared},
		"observer": {Properties: shared},
	})
	req := analyzeRequest(t, testStringType, "res", property.Map{})
	req.Options.IgnoreChanges = []string{"length"}
	req.Options.Aliases = []string{"urn:old"}
	req.Options.AdditionalSecretOutputs = []string{"result"}
	req.Options.DeleteBeforeReplaceDefined = true
	req.Provider = &pulumirpc.AnalyzerProviderResource{Name: "default"}

	_, err = a.Analyze(context.Background(), req)
	require.NoError(t, err)

	assert.Equal(t, map[string]string{"env": "prod"}, got.StackTags)
	assert.Equal(t, []string{"length"}, got.Opts.IgnoreChanges)
	assert.Equal(t, []string{"urn:old"}, got.Opts.Aliases)
	assert.Equal(t, []string{"result"}, got.Opts.AdditionalSecretOutputs)
	assert.Equal(t, ptr(false), got.Opts.DeleteBeforeReplace)
	assert.JSONEq(t, `{"minLength": 10}`, string(got.Config))
	assert.Equal(t, "default", got.Provider.Name)
}

func TestAnalyze_ConfigPropertiesWithEnforcementLevel_GetConfigOmitsIt(t *testing.T) {
	t.Parallel()

	var got map[string]any
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			return args.GetConfig(&got)
		},
	}}})
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {
		Properties: mustStruct(t, map[string]any{"enforcementLevel": "mandatory", "minLength": 3}),
	}})

	_, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Equal(t, map[string]any{"minLength": 3.0}, got)
}

func TestAnalyze_NoConfig_GetConfigLeavesTargetUnchanged(t *testing.T) {
	t.Parallel()

	config := struct {
		MinLength int `json:"minLength"`
	}{MinLength: 7}
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			assert.Empty(t, args.Config)
			return args.GetConfig(&config)
		},
	}}})

	_, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Equal(t, 7, config.MinLength)
}

func TestAnalyze_ReportsFromGoroutines_AllCollected(t *testing.T) {
	t.Parallel()

	const reporters = 20
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, _ ResourceValidationArgs, report ReportViolation) error {
			var wg sync.WaitGroup
			for i := range reporters {
				wg.Add(1)
				go func() {
					defer wg.Done()
					report(fmt.Sprint(i), "")
				}()
			}
			wg.Wait()
			return nil
		},
	}}})

	resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)

	assert.Len(t, resp.GetDiagnostics(), reporters)
}

func TestAnalyze_ReportAfterPolicyReturns_IsDropped(t *testing.T) {
	t.Parallel()

	var late ReportViolation
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&ResourceValidationPolicy{
			Name: "first",
			ValidateResource: func(_ context.Context, _ ResourceValidationArgs, report ReportViolation) error {
				late = report
				report("on time", "")
				return nil
			},
		},
		&ResourceValidationPolicy{
			Name: "second",
			ValidateResource: func(context.Context, ResourceValidationArgs, ReportViolation) error {
				late("reported by first while second runs", "")
				return nil
			},
		},
	}})

	resp, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
	require.NoError(t, err)
	late("reported after the response", "")

	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, "first", resp.GetDiagnostics()[0].GetPolicyName())
	assert.Equal(t, "\non time", resp.GetDiagnostics()[0].GetMessage())
}

// TestAnalyze_ConcurrentWithReconfiguration_NoDataRace is meaningful under `go test -race`.
func TestAnalyze_ConcurrentWithReconfiguration_NoDataRace(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelMandatory,
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, report ReportViolation) error {
			var config map[string]any
			if err := args.GetConfig(&config); err != nil {
				return err
			}
			report(args.StackTags["env"], "")
			return nil
		},
	}}})
	req := analyzeRequest(t, testStringType, "res", props(map[string]property.Value{"length": property.New(5.0)}))
	ctx := context.Background()

	const workers, iterations = 8, 50
	errs := make(chan error, workers*2)
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range iterations {
				resp, err := a.Analyze(ctx, req)
				if err != nil {
					errs <- err
					return
				}
				if n := len(resp.GetDiagnostics()); n != 1 {
					errs <- fmt.Errorf("got %d diagnostics, want 1", n)
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := range iterations {
				level := pulumirpc.EnforcementLevel_MANDATORY
				if i%2 == 0 {
					level = pulumirpc.EnforcementLevel_ADVISORY
				}
				config := map[string]*pulumirpc.PolicyConfig{"p": {
					EnforcementLevel: level,
					Properties:       mustStruct(t, map[string]any{"iteration": i}),
				}}
				if _, err := a.Configure(ctx, &pulumirpc.ConfigureAnalyzerRequest{PolicyConfig: config}); err != nil {
					errs <- err
					return
				}
				tags := map[string]string{"env": fmt.Sprintf("%d-%d", worker, i)}
				if _, err := a.ConfigureStack(ctx, &pulumirpc.AnalyzerStackConfigureRequest{Tags: tags}); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Error(err)
	}
}

func TestAnalyze_ComputedValueReadWithAsMethod_ReportsAdvisory(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelMandatory,
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			_ = args.Props.Get("prefix").AsString()
			return nil
		},
	}}})
	req := analyzeRequest(t, testPetType, "pet", props(map[string]property.Value{
		"prefix": property.New(property.Computed),
	}))

	resp, err := a.Analyze(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, pulumirpc.EnforcementLevel_ADVISORY, resp.GetDiagnostics()[0].GetEnforcementLevel())
	assert.Equal(t, "can't run policy 'p' from policy pack 'test-pack@v0.0.1' during preview: "+
		"a value can't be known during preview", resp.GetDiagnostics()[0].GetMessage())
}

func TestAnalyze_OtherTypeAssertionPanic_ReturnsUnknownStatus(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			var v any = args.Props.Len()
			_ = v.(string)
			return nil
		},
	}}})

	_, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))

	assert.Equal(t, codes.Unknown, status.Code(err))
	assert.Contains(t, err.Error(), "interface conversion: interface {} is int, not string")
}

func TestAnalyze_NoPolicyRuns_SkipsDecodingProperties(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelDisabled,
		ValidateResource: reporting("violation"),
	}}})
	req := analyzeRequest(t, testStringType, "res", property.Map{})
	req.Properties = undecodableProps(t)

	resp, err := a.Analyze(context.Background(), req)
	require.NoError(t, err)
	assert.Empty(t, resp.GetDiagnostics())

	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {EnforcementLevel: pulumirpc.EnforcementLevel_MANDATORY}})
	_, err = a.Analyze(context.Background(), req)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestAnalyze_PolicyMutatesItsConfig_NextCallSeesOriginal(t *testing.T) {
	t.Parallel()

	var configs []string
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&ResourceValidationPolicy{
		Name: "p",
		ValidateResource: func(_ context.Context, args ResourceValidationArgs, _ ReportViolation) error {
			configs = append(configs, string(args.Config))
			args.Config[1] = 'X'
			return nil
		},
	}}})
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {
		Properties: mustStruct(t, map[string]any{"minLength": 10}),
	}})

	for range 2 {
		_, err := a.Analyze(context.Background(), analyzeRequest(t, testStringType, "res", property.Map{}))
		require.NoError(t, err)
	}

	require.Len(t, configs, 2)
	assert.JSONEq(t, `{"minLength": 10}`, configs[1])
}
