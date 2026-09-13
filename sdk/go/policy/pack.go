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
	"errors"
	"fmt"
	"regexp"
	"slices"
)

// This file holds the policy pack rules that do not depend on the Analyzer protocol: validation and enforcement
// level resolution.

const (
	defaultVersion      = "0.0.1"
	reservedPolicyName  = "all"
	enforcementLevelKey = "enforcementLevel"
)

var policyPackNameRE = regexp.MustCompile(`^[a-zA-Z0-9-_.]{1,100}$`)

// configuredPolicy is the configuration the engine sent for one policy.
type configuredPolicy struct {
	enforcementLevel EnforcementLevel
	properties       json.RawMessage
}

func (l EnforcementLevel) isValid() bool {
	switch l {
	case EnforcementLevelAdvisory, EnforcementLevelMandatory, EnforcementLevelRemediate, EnforcementLevelDisabled:
		return true
	default:
		return false
	}
}

func (s Severity) isValid() bool {
	switch s {
	case "", SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	default:
		return false
	}
}

// validatePack checks the pack's arguments and returns its default enforcement level.
func validatePack(name string, args PolicyPackArgs) (EnforcementLevel, error) {
	if !policyPackNameRE.MatchString(name) {
		return "", fmt.Errorf("invalid policy pack name %q: names must be 1 to 100 alphanumerics, hyphens, "+
			"underscores, or periods", name)
	}

	defaultLevel := args.EnforcementLevel
	if defaultLevel == "" {
		defaultLevel = EnforcementLevelAdvisory
	}
	if !defaultLevel.isValid() {
		return "", fmt.Errorf("invalid enforcement level %q for policy pack %q", defaultLevel, name)
	}

	for i, p := range args.Policies {
		if err := validatePolicy(p); err != nil {
			return "", fmt.Errorf("policy %d: %w", i, err)
		}
	}

	for policyName, c := range args.InitialConfig {
		if c.EnforcementLevel != "" && !c.EnforcementLevel.isValid() {
			return "", fmt.Errorf("initial config for policy %q: invalid enforcement level %q",
				policyName, c.EnforcementLevel)
		}
		if _, ok := c.Properties[enforcementLevelKey]; ok {
			return "", fmt.Errorf("initial config for policy %q: set PolicyConfig.EnforcementLevel instead of the %q "+
				"property", policyName, enforcementLevelKey)
		}
	}

	return defaultLevel, nil
}

func validatePolicy(p Policy) error {
	switch p := p.(type) {
	case *ResourceValidationPolicy:
		if p == nil {
			return errors.New("policy is a nil *ResourceValidationPolicy")
		}
		if p.ValidateResource == nil && p.RemediateResource == nil {
			return fmt.Errorf("resource policy %q must set ValidateResource or RemediateResource", p.Name)
		}
	case *StackValidationPolicy:
		if p == nil {
			return errors.New("policy is a nil *StackValidationPolicy")
		}
		if p.ValidateStack == nil {
			return fmt.Errorf("stack policy %q must set ValidateStack", p.Name)
		}
	default:
		return errors.New("policy is nil")
	}

	m := p.metadata()
	switch {
	case m.name == "":
		return errors.New("policy name must not be empty")
	case m.name == reservedPolicyName:
		return fmt.Errorf("invalid policy name %q: %q is a reserved name", m.name, reservedPolicyName)
	case m.enforcementLevel != "" && !m.enforcementLevel.isValid():
		return fmt.Errorf("policy %q: invalid enforcement level %q", m.name, m.enforcementLevel)
	case !m.severity.isValid():
		return fmt.Errorf("policy %q: invalid severity %q", m.name, m.severity)
	}
	if schema := m.configSchema; schema != nil {
		if _, ok := schema.Properties[enforcementLevelKey]; ok {
			return fmt.Errorf("policy %q: %s cannot be declared in ConfigSchema.Properties", m.name, enforcementLevelKey)
		}
		if slices.Contains(schema.Required, enforcementLevelKey) {
			return fmt.Errorf("policy %q: %s cannot be listed in ConfigSchema.Required", m.name, enforcementLevelKey)
		}
	}
	return nil
}

// resolveEnforcementLevel returns the configured level when the policy has configuration, then the policy's level,
// then the pack default.
func resolveEnforcementLevel(
	config map[string]configuredPolicy, m policyMetadata, packLevel EnforcementLevel,
) EnforcementLevel {
	if c, ok := config[m.name]; ok {
		return c.enforcementLevel
	}
	if m.enforcementLevel != "" {
		return m.enforcementLevel
	}
	return packLevel
}
