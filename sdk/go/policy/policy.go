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
	"encoding/json"
	"time"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

// EnforcementLevel indicates what happens when a policy is violated.
type EnforcementLevel string

const (
	// EnforcementLevelAdvisory prints a warning and lets the deployment proceed.
	EnforcementLevelAdvisory EnforcementLevel = "advisory"
	// EnforcementLevelMandatory fails the deployment.
	EnforcementLevelMandatory EnforcementLevel = "mandatory"
	// EnforcementLevelRemediate runs the policy's remediation, which fixes the resource instead of reporting it.
	EnforcementLevelRemediate EnforcementLevel = "remediate"
	// EnforcementLevelDisabled skips the policy.
	EnforcementLevelDisabled EnforcementLevel = "disabled"
)

// Severity indicates the impact of a policy violation.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// PolicyPackArgs configures a policy pack.
type PolicyPackArgs struct {
	// Policies are the policies in the pack. Each element is a *ResourceValidationPolicy or a *StackValidationPolicy.
	Policies []Policy

	// EnforcementLevel is the default for policies that don't set their own. Defaults to EnforcementLevelAdvisory.
	EnforcementLevel EnforcementLevel

	// Version is reported to the engine. The version in PulumiPolicy.yaml takes precedence. Defaults to "0.0.1".
	Version string

	// Description overrides the description in PulumiPolicy.yaml.
	Description string

	// DisplayName is a human-readable name for the pack.
	DisplayName string

	// Readme is README text for the pack.
	Readme string

	// Provider is the cloud provider or platform the pack targets, e.g. "aws".
	Provider string

	// Tags are tags for the pack.
	Tags []string

	// Repository is the URL of the repository that defines the pack.
	Repository string

	// InitialConfig is the pack's default configuration, keyed by policy name.
	InitialConfig PolicyPackConfig
}

// PolicyPackConfig maps policy names to their configuration.
type PolicyPackConfig map[string]PolicyConfig

// PolicyConfig is the configuration of a single policy.
type PolicyConfig struct {
	// EnforcementLevel overrides the policy's enforcement level when set.
	EnforcementLevel EnforcementLevel

	// Properties are the policy's configuration values. They must be JSON-serializable and must not contain the
	// reserved key "enforcementLevel".
	Properties map[string]any
}

// Policy is a policy in a policy pack. It is implemented by *ResourceValidationPolicy and *StackValidationPolicy.
type Policy interface {
	metadata() policyMetadata
}

// PolicyConfigSchema describes a policy's configuration.
type PolicyConfigSchema struct {
	// Properties maps each configuration property to its JSON schema, e.g. {"type": "integer", "default": 14}.
	Properties map[string]map[string]any

	// Required lists the configuration properties that must be set.
	Required []string
}

// PolicyComplianceFramework identifies the compliance framework a policy belongs to.
type PolicyComplianceFramework struct {
	Name          string
	Version       string
	Reference     string
	Specification string
}

// ResourceValidationPolicy validates, and optionally remediates, individual resources before the engine creates or
// updates them.
type ResourceValidationPolicy struct {
	// Name identifies the policy. It must be unique within the pack and must not be "all".
	Name string

	// Description is a brief description of the rule, e.g. "S3 buckets must enable default encryption."
	Description string

	// EnforcementLevel overrides the pack's default enforcement level when set.
	EnforcementLevel EnforcementLevel

	// ConfigSchema describes the policy's configuration.
	ConfigSchema *PolicyConfigSchema

	// DisplayName is a human-readable name for the policy.
	DisplayName string

	// Severity is the impact of a violation.
	Severity Severity

	// Framework is the compliance framework the policy belongs to.
	Framework *PolicyComplianceFramework

	// Tags are tags for the policy.
	Tags []string

	// RemediationSteps describes how to fix a violation.
	RemediationSteps string

	// URL links to more information about the policy.
	URL string

	// ValidateResource reports violations for a resource. At least one of ValidateResource and RemediateResource
	// must be set.
	ValidateResource ResourceValidation

	// RemediateResource returns fixed properties for a resource. It runs only when the policy's enforcement level is
	// EnforcementLevelRemediate, before any validation.
	RemediateResource ResourceRemediation
}

// StackValidationPolicy validates all resources in a stack after the program finishes.
type StackValidationPolicy struct {
	// Name identifies the policy. It must be unique within the pack and must not be "all".
	Name string

	// Description is a brief description of the rule.
	Description string

	// EnforcementLevel overrides the pack's default enforcement level when set. Stack policies cannot remediate, so
	// EnforcementLevelRemediate reports violations as mandatory.
	EnforcementLevel EnforcementLevel

	// ConfigSchema describes the policy's configuration.
	ConfigSchema *PolicyConfigSchema

	// DisplayName is a human-readable name for the policy.
	DisplayName string

	// Severity is the impact of a violation.
	Severity Severity

	// Framework is the compliance framework the policy belongs to.
	Framework *PolicyComplianceFramework

	// Tags are tags for the policy.
	Tags []string

	// RemediationSteps describes how to fix a violation.
	RemediationSteps string

	// URL links to more information about the policy.
	URL string

	// ValidateStack reports violations for the stack. It must be set.
	ValidateStack StackValidation
}

// ReportViolation reports a policy violation. The message adds detail to the policy's description and may be empty.
// The urn identifies the violating resource and may be empty; stack policies set it to point at a specific resource.
// ReportViolation may be called from multiple goroutines, but not after the policy callback returns.
type ReportViolation func(message string, urn string)

// ResourceValidation validates a resource and reports violations through reportViolation. Returning an error made by
// NotApplicable marks the policy as not applicable. Returning *UnknownValueError reports that the policy can't run
// during preview. Any other error fails the deployment.
type ResourceValidation func(ctx context.Context, args ResourceValidationArgs, reportViolation ReportViolation) error

// ResourceRemediation returns the properties that replace the resource's properties, or nil to leave them unchanged.
// A returned value that replaces a secret value at the same property path stays secret. Errors follow the same rules
// as ResourceValidation.
type ResourceRemediation func(ctx context.Context, args ResourceValidationArgs) (*property.Map, error)

// StackValidation validates a stack and reports violations through reportViolation. Errors follow the same rules as
// ResourceValidation.
type StackValidation func(ctx context.Context, args StackValidationArgs, reportViolation ReportViolation) error

// ResourceValidationArgs describes the resource being validated or remediated.
type ResourceValidationArgs struct {
	// Type is the resource's type token, e.g. "aws:s3/bucket:Bucket".
	Type string

	// Props are the resource's input properties. Values may be secret, and during preview some may be computed.
	// Check Value.IsComputed before calling an As method, or decode with DecodeProps, which returns
	// *UnknownValueError. A policy that calls an As method on a computed value is reported as unable to run during
	// preview.
	Props property.Map

	// URN is the resource's URN.
	URN string

	// Name is the resource's name.
	Name string

	// Opts are the resource's options.
	Opts PolicyResourceOptions

	// Provider is the resource's provider, if known.
	Provider *PolicyProviderResource

	// StackTags are the tags of the stack being deployed.
	StackTags map[string]string

	// Config is the policy's configuration as a JSON object, or empty when the policy has none. Use GetConfig to
	// decode it.
	Config json.RawMessage
}

// GetConfig decodes the policy's configuration into target, which must be a pointer. It leaves target unchanged when
// the policy has no configuration.
func (a ResourceValidationArgs) GetConfig(target any) error {
	return decodeConfig(a.Config, target)
}

// StackValidationArgs describes the stack being validated.
type StackValidationArgs struct {
	// Resources are the resources in the stack.
	Resources []*PolicyResource

	// StackTags are the tags of the stack being deployed.
	StackTags map[string]string

	// Config is the policy's configuration as a JSON object, or empty when the policy has none. Use GetConfig to
	// decode it.
	Config json.RawMessage
}

// GetConfig decodes the policy's configuration into target, which must be a pointer. It leaves target unchanged when
// the policy has no configuration.
func (a StackValidationArgs) GetConfig(target any) error {
	return decodeConfig(a.Config, target)
}

// PolicyResource is a resource in a stack.
type PolicyResource struct {
	// Type is the resource's type token.
	Type string

	// Props are the resource's output properties.
	Props property.Map

	// URN is the resource's URN.
	URN string

	// Name is the resource's name.
	Name string

	// Opts are the resource's options.
	Opts PolicyResourceOptions

	// Provider is the resource's provider, if known.
	Provider *PolicyProviderResource

	// Parent is the resource's parent, or nil.
	Parent *PolicyResource

	// Dependencies are the resources this resource depends on.
	Dependencies []*PolicyResource

	// PropertyDependencies maps each property to the resources it depends on.
	PropertyDependencies map[string][]*PolicyResource
}

// PolicyResourceOptions are the options a resource was registered with.
type PolicyResourceOptions struct {
	// Protect prevents the resource from being deleted.
	Protect bool

	// IgnoreChanges lists properties whose changes are ignored.
	IgnoreChanges []string

	// DeleteBeforeReplace is nil when the option is not set.
	DeleteBeforeReplace *bool

	// Aliases are URNs that refer to the same resource.
	Aliases []string

	// CustomTimeouts are the timeouts for create, update, and delete.
	CustomTimeouts PolicyCustomTimeouts

	// AdditionalSecretOutputs lists output properties that are always secret.
	AdditionalSecretOutputs []string

	// Parent is the URN of the resource's parent, or empty.
	Parent string
}

// PolicyCustomTimeouts are resource operation timeouts. Zero means the provider default.
type PolicyCustomTimeouts struct {
	Create time.Duration
	Update time.Duration
	Delete time.Duration
}

// PolicyProviderResource is the provider of a resource.
type PolicyProviderResource struct {
	// Type is the provider's type token, e.g. "pulumi:providers:aws".
	Type string

	// Props are the provider's properties.
	Props property.Map

	// URN is the provider's URN.
	URN string

	// Name is the provider's name.
	Name string
}

// policyMetadata holds the fields shared by all policy kinds.
type policyMetadata struct {
	name             string
	description      string
	enforcementLevel EnforcementLevel
	configSchema     *PolicyConfigSchema
	displayName      string
	severity         Severity
	framework        *PolicyComplianceFramework
	tags             []string
	remediationSteps string
	url              string
}

func (p *ResourceValidationPolicy) metadata() policyMetadata {
	return policyMetadata{
		name:             p.Name,
		description:      p.Description,
		enforcementLevel: p.EnforcementLevel,
		configSchema:     p.ConfigSchema,
		displayName:      p.DisplayName,
		severity:         p.Severity,
		framework:        p.Framework,
		tags:             p.Tags,
		remediationSteps: p.RemediationSteps,
		url:              p.URL,
	}
}

func (p *StackValidationPolicy) metadata() policyMetadata {
	return policyMetadata{
		name:             p.Name,
		description:      p.Description,
		enforcementLevel: p.EnforcementLevel,
		configSchema:     p.ConfigSchema,
		displayName:      p.DisplayName,
		severity:         p.Severity,
		framework:        p.Framework,
		tags:             p.Tags,
		remediationSteps: p.RemediationSteps,
		url:              p.URL,
	}
}

func decodeConfig(config json.RawMessage, target any) error {
	if len(config) == 0 {
		return nil
	}
	return json.Unmarshal(config, target)
}
