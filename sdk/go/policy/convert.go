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
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"

	"github.com/pulumi/pulumi/sdk/v3/go/common/resource"
	"github.com/pulumi/pulumi/sdk/v3/go/common/resource/plugin"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"google.golang.org/protobuf/types/known/structpb"
)

// marshalEnforcementLevel expects a level that passed isValid.
func marshalEnforcementLevel(l EnforcementLevel) pulumirpc.EnforcementLevel {
	switch l {
	case EnforcementLevelMandatory:
		return pulumirpc.EnforcementLevel_MANDATORY
	case EnforcementLevelRemediate:
		return pulumirpc.EnforcementLevel_REMEDIATE
	case EnforcementLevelDisabled:
		return pulumirpc.EnforcementLevel_DISABLED
	default:
		return pulumirpc.EnforcementLevel_ADVISORY
	}
}

func convertEnforcementLevel(l pulumirpc.EnforcementLevel) (EnforcementLevel, error) {
	switch l {
	case pulumirpc.EnforcementLevel_ADVISORY:
		return EnforcementLevelAdvisory, nil
	case pulumirpc.EnforcementLevel_MANDATORY:
		return EnforcementLevelMandatory, nil
	case pulumirpc.EnforcementLevel_REMEDIATE:
		return EnforcementLevelRemediate, nil
	case pulumirpc.EnforcementLevel_DISABLED:
		return EnforcementLevelDisabled, nil
	default:
		return "", fmt.Errorf("unknown enforcement level %d", l)
	}
}

func marshalSeverity(s Severity) pulumirpc.PolicySeverity {
	switch s {
	case SeverityLow:
		return pulumirpc.PolicySeverity_POLICY_SEVERITY_LOW
	case SeverityMedium:
		return pulumirpc.PolicySeverity_POLICY_SEVERITY_MEDIUM
	case SeverityHigh:
		return pulumirpc.PolicySeverity_POLICY_SEVERITY_HIGH
	case SeverityCritical:
		return pulumirpc.PolicySeverity_POLICY_SEVERITY_CRITICAL
	default:
		return pulumirpc.PolicySeverity_POLICY_SEVERITY_UNSPECIFIED
	}
}

// unmarshalProps decodes properties sent by the engine. The engine keeps unknowns and secrets; internal keys such as
// "__defaults" are skipped for validation and kept for remediation, matching what the engine expects back.
func unmarshalProps(props *structpb.Struct, skipInternalKeys bool) (property.Map, error) {
	m, err := plugin.UnmarshalProperties(props, plugin.MarshalOptions{
		KeepUnknowns:     true,
		KeepSecrets:      true,
		SkipInternalKeys: skipInternalKeys,
	})
	if err != nil {
		return property.Map{}, err
	}
	return resource.FromResourcePropertyMap(m), nil
}

func marshalProps(props property.Map) (*structpb.Struct, error) {
	return plugin.MarshalProperties(resource.ToResourcePropertyMap(props), plugin.MarshalOptions{
		KeepUnknowns: true,
		KeepSecrets:  true,
	})
}

func convertOptions(opts *pulumirpc.AnalyzerResourceOptions) PolicyResourceOptions {
	result := PolicyResourceOptions{
		Protect:                 opts.GetProtect(),
		IgnoreChanges:           slices.Clone(opts.GetIgnoreChanges()),
		Aliases:                 slices.Clone(opts.GetAliases()),
		AdditionalSecretOutputs: slices.Clone(opts.GetAdditionalSecretOutputs()),
		Parent:                  opts.GetParent(),
	}
	if opts.GetDeleteBeforeReplaceDefined() {
		deleteBeforeReplace := opts.GetDeleteBeforeReplace()
		result.DeleteBeforeReplace = &deleteBeforeReplace
	}
	if timeouts := opts.GetCustomTimeouts(); timeouts != nil {
		result.CustomTimeouts = PolicyCustomTimeouts{
			Create: seconds(timeouts.GetCreate()),
			Update: seconds(timeouts.GetUpdate()),
			Delete: seconds(timeouts.GetDelete()),
		}
	}
	return result
}

// seconds converts a timeout in seconds to a Duration. Timeouts longer than about 292 years are capped instead of
// overflowing to negative durations.
func seconds(s float64) time.Duration {
	if d := s * float64(time.Second); d < float64(math.MaxInt64) {
		return time.Duration(d)
	}
	return time.Duration(math.MaxInt64)
}

// jsonStruct converts a JSON-serializable Go value into a protobuf Struct. It round-trips through encoding/json
// because structpb.NewStruct rejects common Go types such as []string.
func jsonStruct(v any) (*structpb.Struct, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("expected a JSON object: %w", err)
	}
	return structpb.NewStruct(m)
}

// configJSON returns a policy's configuration properties as a JSON object without the reserved enforcementLevel key,
// or nil when no properties remain.
func configJSON(props *structpb.Struct) (json.RawMessage, error) {
	fields := props.AsMap()
	delete(fields, enforcementLevelKey)
	if len(fields) == 0 {
		return nil, nil
	}
	return json.Marshal(fields)
}
