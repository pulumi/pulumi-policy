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

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/plugin"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	testPackName   = "test-pack"
	testStringType = "random:index/randomString:RandomString"
	testPetType    = "random:index/randomPet:RandomPet"
)

func ptr[T any](v T) *T { return &v }

func testURN(name string) string {
	return "urn:pulumi:dev::project::" + testStringType + "::" + name
}

func props(values map[string]property.Value) property.Map {
	return property.NewMap(values)
}

func mapsEqual(a, b property.Map) bool {
	return property.New(a).Equals(property.New(b))
}

func newTestAnalyzer(t *testing.T, args PolicyPackArgs) *analyzer {
	t.Helper()
	a, err := newAnalyzer(testPackName, args)
	require.NoError(t, err)
	return a
}

func marshalTestProps(t *testing.T, m property.Map) *structpb.Struct {
	t.Helper()
	s, err := plugin.MarshalProperties(resource.ToResourcePropertyMap(m), plugin.MarshalOptions{
		KeepUnknowns: true,
		KeepSecrets:  true,
	})
	require.NoError(t, err)
	return s
}

func unmarshalTestProps(t *testing.T, s *structpb.Struct) property.Map {
	t.Helper()
	m, err := unmarshalProps(s, false)
	require.NoError(t, err)
	return m
}

func analyzeRequest(t *testing.T, typ, name string, m property.Map) *pulumirpc.AnalyzeRequest {
	t.Helper()
	return &pulumirpc.AnalyzeRequest{
		Type:       typ,
		Urn:        testURN(name),
		Name:       name,
		Properties: marshalTestProps(t, m),
		Options:    &pulumirpc.AnalyzerResourceOptions{},
	}
}

func configurePolicies(t *testing.T, a *analyzer, config map[string]*pulumirpc.PolicyConfig) {
	t.Helper()
	_, err := a.Configure(context.Background(), &pulumirpc.ConfigureAnalyzerRequest{PolicyConfig: config})
	require.NoError(t, err)
}

func mustStruct(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return s
}

// undecodableProps returns properties with an unknown signature, which fail to decode.
func undecodableProps(t *testing.T) *structpb.Struct {
	t.Helper()
	return mustStruct(t, map[string]any{
		"x": map[string]any{"4dabf18193072939515e22adb298388d": "not-a-signature"},
	})
}

// reporting returns a validation that reports one violation with message.
func reporting(message string) ResourceValidation {
	return func(_ context.Context, _ ResourceValidationArgs, reportViolation ReportViolation) error {
		reportViolation(message, "")
		return nil
	}
}

func noStackValidation(context.Context, StackValidationArgs, ReportViolation) error { return nil }

func assertProtoEqual(t *testing.T, want, got proto.Message) {
	t.Helper()
	assert.Truef(t, proto.Equal(want, got), "want:\n%s\ngot:\n%s", prototext.Format(want), prototext.Format(got))
}
