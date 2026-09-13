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
	"testing"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func stackResource(t *testing.T, typ, name string, m property.Map) *pulumirpc.AnalyzerResource {
	t.Helper()
	return &pulumirpc.AnalyzerResource{
		Type:       typ,
		Urn:        testURN(name),
		Name:       name,
		Properties: marshalTestProps(t, m),
		Options:    &pulumirpc.AnalyzerResourceOptions{},
	}
}

func capturingStackPolicy(name string, got *StackValidationArgs) *StackValidationPolicy {
	return &StackValidationPolicy{
		Name: name,
		ValidateStack: func(_ context.Context, args StackValidationArgs, _ ReportViolation) error {
			*got = args
			return nil
		},
	}
}

func TestAnalyzeStack_ResourceGraph_LinksParentsAndDependencies(t *testing.T) {
	t.Parallel()

	var got StackValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{capturingStackPolicy("p", &got)}})
	parent := stackResource(t, testStringType, "a", props(map[string]property.Value{"length": property.New(1.0)}))
	child := stackResource(t, testPetType, "b", property.Map{})
	child.Parent = parent.Urn
	child.Dependencies = []string{parent.Urn, "urn:missing"}
	child.PropertyDependencies = map[string]*pulumirpc.AnalyzerPropertyDependencies{
		"prefix": {Urns: []string{parent.Urn, "urn:missing"}},
	}
	orphan := stackResource(t, testPetType, "c", property.Map{})
	orphan.Parent = "urn:missing"

	_, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{
		Resources: []*pulumirpc.AnalyzerResource{parent, child, orphan},
	})
	require.NoError(t, err)

	require.Len(t, got.Resources, 3)
	a0, b, c := got.Resources[0], got.Resources[1], got.Resources[2]
	assert.Equal(t, 1.0, a0.Props.Get("length").AsNumber())
	assert.Nil(t, a0.Parent)
	assert.Equal(t, []*PolicyResource{}, a0.Dependencies)
	assert.Same(t, a0, b.Parent)
	require.Len(t, b.Dependencies, 1)
	assert.Same(t, a0, b.Dependencies[0])
	require.Len(t, b.PropertyDependencies["prefix"], 1)
	assert.Same(t, a0, b.PropertyDependencies["prefix"][0])
	assert.Nil(t, c.Parent)
}

func TestAnalyzeStack_EnforcementLevels(t *testing.T) {
	t.Parallel()

	resourcePolicyRan := false
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&StackValidationPolicy{
			Name:             "remediate",
			EnforcementLevel: EnforcementLevelRemediate,
			ValidateStack: func(_ context.Context, _ StackValidationArgs, report ReportViolation) error {
				report("violation", "")
				return nil
			},
		},
		&StackValidationPolicy{
			Name:             "disabled",
			EnforcementLevel: EnforcementLevelDisabled,
			ValidateStack: func(context.Context, StackValidationArgs, ReportViolation) error {
				return errors.New("must not run")
			},
		},
		&ResourceValidationPolicy{
			Name: "resource",
			ValidateResource: func(context.Context, ResourceValidationArgs, ReportViolation) error {
				resourcePolicyRan = true
				return nil
			},
		},
	}})

	resp, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{})
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, "remediate", resp.GetDiagnostics()[0].GetPolicyName())
	assert.Equal(t, pulumirpc.EnforcementLevel_MANDATORY, resp.GetDiagnostics()[0].GetEnforcementLevel())
	assert.False(t, resourcePolicyRan)
}

func TestAnalyzeStack_StackTagsConfigAndViolationURN_PassedThrough(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&StackValidationPolicy{
		Name:        "p",
		Description: "Stack rule.",
		ValidateStack: func(_ context.Context, args StackValidationArgs, report ReportViolation) error {
			var config struct {
				MaxResources int `json:"maxResources"`
			}
			if err := args.GetConfig(&config); err != nil {
				return err
			}
			if len(args.Resources) > config.MaxResources {
				report(args.StackTags["env"], args.Resources[0].URN)
			}
			return nil
		},
	}}})
	_, err := a.ConfigureStack(context.Background(), &pulumirpc.AnalyzerStackConfigureRequest{
		Tags: map[string]string{"env": "prod"},
	})
	require.NoError(t, err)
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {
		Properties: mustStruct(t, map[string]any{"maxResources": 0}),
	}})

	resp, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{
		Resources: []*pulumirpc.AnalyzerResource{stackResource(t, testStringType, "a", property.Map{})},
	})
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, "Stack rule.\nprod", resp.GetDiagnostics()[0].GetMessage())
	assert.Equal(t, testURN("a"), resp.GetDiagnostics()[0].GetUrn())
	assert.Equal(t, pulumirpc.EnforcementLevel_ADVISORY, resp.GetDiagnostics()[0].GetEnforcementLevel())
}

func TestAnalyzeStack_PolicyMutatesResources_LaterPolicySeesOriginal(t *testing.T) {
	t.Parallel()

	var got StackValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&StackValidationPolicy{
			Name: "mutator",
			ValidateStack: func(_ context.Context, args StackValidationArgs, _ ReportViolation) error {
				args.Resources[0].Name = "mutated"
				args.Resources[1].Parent = nil
				return nil
			},
		},
		capturingStackPolicy("observer", &got),
	}})
	parent := stackResource(t, testStringType, "a", property.Map{})
	child := stackResource(t, testPetType, "b", property.Map{})
	child.Parent = parent.Urn

	_, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{
		Resources: []*pulumirpc.AnalyzerResource{parent, child},
	})
	require.NoError(t, err)

	assert.Equal(t, "a", got.Resources[0].Name)
	assert.Same(t, got.Resources[0], got.Resources[1].Parent)
}

func TestAnalyzeStack_UnknownValue_ReportsAdvisoryWithResourceURN(t *testing.T) {
	t.Parallel()

	type randomString struct {
		Result string `pulumi:"result"`
	}
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&StackValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelMandatory,
		ValidateStack: ValidateStackResourcesOfType(testStringType,
			func(context.Context, []randomString, StackValidationArgs, ReportViolation) error {
				return errors.New("must not run")
			}),
	}}})

	resp, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{
		Resources: []*pulumirpc.AnalyzerResource{stackResource(t, testStringType, "a", props(map[string]property.Value{
			"result": property.New(property.Computed),
		}))},
	})
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, pulumirpc.EnforcementLevel_ADVISORY, resp.GetDiagnostics()[0].GetEnforcementLevel())
	assert.Equal(t, "can't run policy 'p' from policy pack 'test-pack@v0.0.1' during preview: resource "+
		testURN("a")+": value at .result can't be known during preview", resp.GetDiagnostics()[0].GetMessage())
}

func TestAnalyzeStack_PolicyReturnsError_ReturnsUnknownStatus(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&StackValidationPolicy{
		Name: "p",
		ValidateStack: func(context.Context, StackValidationArgs, ReportViolation) error {
			return errors.New("boom")
		},
	}}})

	_, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{})

	assert.Equal(t, codes.Unknown, status.Code(err))
	assert.Equal(t, "Error validating stack with policy 'p' from policy pack 'test-pack@v0.0.1':\nboom",
		status.Convert(err).Message())
}

func TestAnalyzeStack_MissingResourceOptions_ReturnsCLIUpgradeError(t *testing.T) {
	t.Parallel()

	var got StackValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{capturingStackPolicy("p", &got)}})
	r := stackResource(t, testStringType, "a", property.Map{})
	r.Options = nil

	_, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{
		Resources: []*pulumirpc.AnalyzerResource{r},
	})

	assert.Equal(t, codes.FailedPrecondition, status.Code(err))
}

func TestAnalyzeStack_PolicyMutatesTagsAndConfig_LaterPolicySeesOriginal(t *testing.T) {
	t.Parallel()

	var got StackValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&StackValidationPolicy{
			Name: "mutator",
			ValidateStack: func(_ context.Context, args StackValidationArgs, _ ReportViolation) error {
				args.StackTags["env"] = "mutated"
				args.Config[1] = 'X'
				return nil
			},
		},
		capturingStackPolicy("observer", &got),
	}})
	_, err := a.ConfigureStack(context.Background(), &pulumirpc.AnalyzerStackConfigureRequest{
		Tags: map[string]string{"env": "prod"},
	})
	require.NoError(t, err)
	shared := mustStruct(t, map[string]any{"maxResources": 3})
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{
		"mutator":  {Properties: shared},
		"observer": {Properties: shared},
	})

	_, err = a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{})
	require.NoError(t, err)
	_, err = a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{})
	require.NoError(t, err)

	assert.Equal(t, map[string]string{"env": "prod"}, got.StackTags)
	assert.JSONEq(t, `{"maxResources": 3}`, string(got.Config))
}

func TestAnalyzeStack_NoPolicyRuns_SkipsDecodingResources(t *testing.T) {
	t.Parallel()

	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&StackValidationPolicy{
		Name:             "p",
		EnforcementLevel: EnforcementLevelDisabled,
		ValidateStack:    noStackValidation,
	}}})
	r := stackResource(t, testStringType, "a", property.Map{})
	r.Properties = undecodableProps(t)
	req := &pulumirpc.AnalyzeStackRequest{Resources: []*pulumirpc.AnalyzerResource{r}}

	_, err := a.AnalyzeStack(context.Background(), req)
	require.NoError(t, err)

	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {EnforcementLevel: pulumirpc.EnforcementLevel_MANDATORY}})
	_, err = a.AnalyzeStack(context.Background(), req)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestAnalyzeStack_ManyResources_DecodedInRequestOrder(t *testing.T) {
	t.Parallel()

	const n = 200
	var got StackValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{capturingStackPolicy("p", &got)}})
	req := &pulumirpc.AnalyzeStackRequest{}
	for i := range n {
		req.Resources = append(req.Resources, stackResource(t, testStringType, fmt.Sprintf("r%d", i),
			props(map[string]property.Value{"length": property.New(float64(i))})))
	}

	_, err := a.AnalyzeStack(context.Background(), req)
	require.NoError(t, err)

	require.Len(t, got.Resources, n)
	for i, r := range got.Resources {
		assert.Equal(t, testURN(fmt.Sprintf("r%d", i)), r.URN)
		assert.Equal(t, float64(i), r.Props.Get("length").AsNumber())
	}
}

func TestAnalyzeStack_UndecodableResources_ReportsFirstInRequestOrder(t *testing.T) {
	t.Parallel()

	var got StackValidationArgs
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{capturingStackPolicy("p", &got)}})
	req := &pulumirpc.AnalyzeStackRequest{}
	for i := range 10 {
		r := stackResource(t, testStringType, fmt.Sprintf("r%d", i), property.Map{})
		if i == 3 || i == 7 {
			r.Properties = undecodableProps(t)
		}
		req.Resources = append(req.Resources, r)
	}

	_, err := a.AnalyzeStack(context.Background(), req)

	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.Contains(t, err.Error(), testURN("r3"))
}

func TestAnalyzeStack_ReportAfterPolicyReturns_IsDropped(t *testing.T) {
	t.Parallel()

	var late ReportViolation
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{
		&StackValidationPolicy{
			Name: "first",
			ValidateStack: func(_ context.Context, _ StackValidationArgs, report ReportViolation) error {
				late = report
				report("on time", "")
				return nil
			},
		},
		&StackValidationPolicy{
			Name: "second",
			ValidateStack: func(context.Context, StackValidationArgs, ReportViolation) error {
				late("reported by first while second runs", "")
				return nil
			},
		},
	}})

	resp, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{})
	require.NoError(t, err)

	require.Len(t, resp.GetDiagnostics(), 1)
	assert.Equal(t, "\non time", resp.GetDiagnostics()[0].GetMessage())
}

func TestAnalyzeStack_PolicyMutatesItsConfig_NextCallSeesOriginal(t *testing.T) {
	t.Parallel()

	var configs []string
	a := newTestAnalyzer(t, PolicyPackArgs{Policies: []Policy{&StackValidationPolicy{
		Name: "p",
		ValidateStack: func(_ context.Context, args StackValidationArgs, _ ReportViolation) error {
			configs = append(configs, string(args.Config))
			args.Config[1] = 'X'
			return nil
		},
	}}})
	configurePolicies(t, a, map[string]*pulumirpc.PolicyConfig{"p": {
		Properties: mustStruct(t, map[string]any{"maxResources": 3}),
	}})

	for range 2 {
		_, err := a.AnalyzeStack(context.Background(), &pulumirpc.AnalyzeStackRequest{})
		require.NoError(t, err)
	}

	require.Len(t, configs, 2)
	assert.JSONEq(t, `{"maxResources": 3}`, configs[1])
}
