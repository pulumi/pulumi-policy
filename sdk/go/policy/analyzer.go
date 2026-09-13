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
	"errors"
	"fmt"
	"maps"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
	pulumirpc "github.com/pulumi/pulumi/sdk/v3/proto/go"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"
)

const cliUpgradeMessage = "A more recent version of the Pulumi CLI is required. " +
	"To upgrade, see https://www.pulumi.com/docs/get-started/install/"

// analyzer implements the Analyzer gRPC service for one policy pack.
//
// The engine calls Configure and ConfigureStack, then Analyze, AnalyzeStack, and Remediate, which gRPC may run
// concurrently. Configuration lives in immutable maps behind atomic pointers: a request loads one consistent
// snapshot without locking, and a new configuration replaces the pointer.
//
// The engine calls every RPC for every resource, whether or not the pack has a policy that applies. Each RPC
// therefore decodes resource properties only once a policy is about to run.
type analyzer struct {
	pulumirpc.UnsafeAnalyzerServer

	name         string
	version      string
	defaultLevel EnforcementLevel
	policies     []Policy
	info         *pulumirpc.AnalyzerInfo

	config    atomic.Pointer[map[string]configuredPolicy]
	stackTags atomic.Pointer[map[string]string]
}

func newAnalyzer(name string, args PolicyPackArgs) (*analyzer, error) {
	defaultLevel, err := validatePack(name, args)
	if err != nil {
		return nil, err
	}

	version := args.Version
	if version == "" {
		version = defaultVersion
	}

	info, err := buildAnalyzerInfo(name, version, defaultLevel, args)
	if err != nil {
		return nil, err
	}

	a := &analyzer{
		name:         name,
		version:      version,
		defaultLevel: defaultLevel,
		policies:     slices.Clone(args.Policies),
		info:         info,
	}
	config := map[string]configuredPolicy{}
	a.config.Store(&config)
	stackTags := map[string]string{}
	a.stackTags.Store(&stackTags)
	return a, nil
}

// buildAnalyzerInfo expects arguments that passed validatePack.
func buildAnalyzerInfo(
	name, version string, defaultLevel EnforcementLevel, args PolicyPackArgs,
) (*pulumirpc.AnalyzerInfo, error) {
	info := &pulumirpc.AnalyzerInfo{
		Name:           name,
		DisplayName:    args.DisplayName,
		Version:        version,
		SupportsConfig: true,
		Description:    args.Description,
		Readme:         args.Readme,
		Provider:       args.Provider,
		Tags:           slices.Clone(args.Tags),
		Repository:     args.Repository,
	}

	for _, p := range args.Policies {
		m := p.metadata()
		level := m.enforcementLevel
		if level == "" {
			level = defaultLevel
		}
		policyInfo := &pulumirpc.PolicyInfo{
			Name:             m.name,
			DisplayName:      m.displayName,
			Description:      m.description,
			EnforcementLevel: marshalEnforcementLevel(level),
			Severity:         marshalSeverity(m.severity),
			Tags:             slices.Clone(m.tags),
			RemediationSteps: m.remediationSteps,
			Url:              m.url,
		}
		switch p.(type) {
		case *ResourceValidationPolicy:
			policyInfo.PolicyType = pulumirpc.PolicyType_POLICY_TYPE_RESOURCE
		case *StackValidationPolicy:
			policyInfo.PolicyType = pulumirpc.PolicyType_POLICY_TYPE_STACK
		}
		if schema := m.configSchema; schema != nil {
			properties, err := jsonStruct(schema.Properties)
			if err != nil {
				return nil, fmt.Errorf("policy %q: config schema: %w", m.name, err)
			}
			policyInfo.ConfigSchema = &pulumirpc.PolicyConfigSchema{
				Properties: properties,
				Required:   slices.Clone(schema.Required),
			}
		}
		if f := m.framework; f != nil {
			policyInfo.Framework = &pulumirpc.PolicyComplianceFramework{
				Name:          f.Name,
				Version:       f.Version,
				Reference:     f.Reference,
				Specification: f.Specification,
			}
		}
		info.Policies = append(info.Policies, policyInfo)
	}

	for policyName, c := range args.InitialConfig {
		if c.EnforcementLevel == "" && len(c.Properties) == 0 {
			continue
		}
		config := &pulumirpc.PolicyConfig{}
		if c.EnforcementLevel != "" {
			config.EnforcementLevel = marshalEnforcementLevel(c.EnforcementLevel)
		}
		if len(c.Properties) > 0 {
			properties, err := jsonStruct(c.Properties)
			if err != nil {
				return nil, fmt.Errorf("initial config for policy %q: %w", policyName, err)
			}
			config.Properties = properties
		}
		if info.InitialConfig == nil {
			info.InitialConfig = map[string]*pulumirpc.PolicyConfig{}
		}
		info.InitialConfig[policyName] = config
	}

	return info, nil
}

func (a *analyzer) describe(kind, policyName string) string {
	return fmt.Sprintf("%s '%s' from policy pack '%s@v%s'", kind, policyName, a.name, a.version)
}

func (a *analyzer) Handshake(
	context.Context, *pulumirpc.AnalyzerHandshakeRequest,
) (*pulumirpc.AnalyzerHandshakeResponse, error) {
	return &pulumirpc.AnalyzerHandshakeResponse{}, nil
}

func (a *analyzer) GetAnalyzerInfo(context.Context, *emptypb.Empty) (*pulumirpc.AnalyzerInfo, error) {
	return proto.Clone(a.info).(*pulumirpc.AnalyzerInfo), nil
}

func (a *analyzer) GetPluginInfo(context.Context, *emptypb.Empty) (*pulumirpc.PluginInfo, error) {
	return &pulumirpc.PluginInfo{Version: sdkVersion()}, nil
}

func (a *analyzer) Configure(
	_ context.Context, req *pulumirpc.ConfigureAnalyzerRequest,
) (*emptypb.Empty, error) {
	config := make(map[string]configuredPolicy, len(req.GetPolicyConfig()))
	for policyName, c := range req.GetPolicyConfig() {
		level, err := convertEnforcementLevel(c.GetEnforcementLevel())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "config for policy %q: %v", policyName, err)
		}
		properties, err := configJSON(c.GetProperties())
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "config for policy %q: %v", policyName, err)
		}
		config[policyName] = configuredPolicy{enforcementLevel: level, properties: properties}
	}
	a.config.Store(&config)
	return &emptypb.Empty{}, nil
}

func (a *analyzer) ConfigureStack(
	_ context.Context, req *pulumirpc.AnalyzerStackConfigureRequest,
) (*pulumirpc.AnalyzerStackConfigureResponse, error) {
	tags := maps.Clone(req.GetTags())
	if tags == nil {
		tags = map[string]string{}
	}
	a.stackTags.Store(&tags)
	return &pulumirpc.AnalyzerStackConfigureResponse{}, nil
}

func (a *analyzer) Cancel(context.Context, *emptypb.Empty) (*emptypb.Empty, error) {
	return &emptypb.Empty{}, nil
}

func (a *analyzer) Analyze(
	ctx context.Context, req *pulumirpc.AnalyzeRequest,
) (*pulumirpc.AnalyzeResponse, error) {
	config, stackTags := *a.config.Load(), *a.stackTags.Load()

	result := &analyzeResult{}
	var input *resourceInput
	for _, p := range a.policies {
		rp, ok := p.(*ResourceValidationPolicy)
		if !ok {
			continue
		}
		m := rp.metadata()
		level := resolveEnforcementLevel(config, m, a.defaultLevel)
		if level == EnforcementLevelDisabled {
			continue
		}
		if rp.ValidateResource == nil {
			result.addNotApplicable(m.name, "Policy does not implement ValidateResource")
			continue
		}
		if level == EnforcementLevelRemediate {
			// A violation that remains after remediation ran is reported as mandatory.
			level = EnforcementLevelMandatory
		}

		if input == nil {
			decoded, err := newResourceInput(req.GetType(), req.GetUrn(), req.GetName(), req.GetProperties(),
				req.GetOptions(), req.GetProvider(), true)
			if err != nil {
				return nil, err
			}
			input = &decoded
		}

		args := input.validationArgs(stackTags, config[m.name].properties)
		sink := result.newSink()
		err := callPolicy(func() error { return rp.ValidateResource(ctx, args, a.reportViolation(sink, m, level)) })
		sink.close()
		if err := a.handleValidationError(result, m, "resource", err); err != nil {
			return nil, err
		}
	}
	return result.response(), nil
}

func (a *analyzer) AnalyzeStack(
	ctx context.Context, req *pulumirpc.AnalyzeStackRequest,
) (*pulumirpc.AnalyzeResponse, error) {
	config, stackTags := *a.config.Load(), *a.stackTags.Load()

	result := &analyzeResult{}
	var inputs []stackResourceInput
	for _, p := range a.policies {
		sp, ok := p.(*StackValidationPolicy)
		if !ok {
			continue
		}
		m := sp.metadata()
		level := resolveEnforcementLevel(config, m, a.defaultLevel)
		if level == EnforcementLevelDisabled {
			continue
		}
		if level == EnforcementLevelRemediate {
			// Stack policies cannot remediate, so the level is treated as mandatory.
			level = EnforcementLevelMandatory
		}

		if inputs == nil {
			decoded, err := newStackResourceInputs(req.GetResources())
			if err != nil {
				return nil, err
			}
			inputs = decoded
		}

		// Each policy gets its own resource graph so that one policy cannot change what the next one sees.
		args := StackValidationArgs{
			Resources: buildStackResources(inputs),
			StackTags: maps.Clone(stackTags),
			Config:    slices.Clone(config[m.name].properties),
		}
		sink := result.newSink()
		err := callPolicy(func() error { return sp.ValidateStack(ctx, args, a.reportViolation(sink, m, level)) })
		sink.close()
		if err := a.handleValidationError(result, m, "stack", err); err != nil {
			return nil, err
		}
	}
	return result.response(), nil
}

func (a *analyzer) Remediate(
	ctx context.Context, req *pulumirpc.AnalyzeRequest,
) (*pulumirpc.RemediateResponse, error) {
	config, stackTags := *a.config.Load(), *a.stackTags.Load()

	resp := &pulumirpc.RemediateResponse{}
	var input *resourceInput
	for _, p := range a.policies {
		rp, ok := p.(*ResourceValidationPolicy)
		if !ok {
			continue
		}
		m := rp.metadata()
		if resolveEnforcementLevel(config, m, a.defaultLevel) != EnforcementLevelRemediate {
			continue
		}
		if rp.RemediateResource == nil {
			resp.NotApplicable = append(resp.NotApplicable, &pulumirpc.PolicyNotApplicable{
				PolicyName: m.name,
				Reason:     "Policy does not implement RemediateResource",
			})
			continue
		}

		if input == nil {
			decoded, err := newResourceInput(req.GetType(), req.GetUrn(), req.GetName(), req.GetProperties(),
				req.GetOptions(), req.GetProvider(), false)
			if err != nil {
				return nil, err
			}
			input = &decoded
		}

		// Remediations run in order, and each one sees the properties produced by the previous one.
		args := input.validationArgs(stackTags, config[m.name].properties)
		var remediated *property.Map
		err := callPolicy(func() error {
			var err error
			remediated, err = rp.RemediateResource(ctx, args)
			return err
		})

		remediation := &pulumirpc.Remediation{
			PolicyName:        m.name,
			PolicyPackName:    a.name,
			PolicyPackVersion: a.version,
			Description:       m.description,
		}
		var notApplicable *NotApplicableError
		var unknown *UnknownValueError
		switch {
		case err == nil && remediated == nil:
			continue
		case err == nil:
			props := preserveSecrets(input.props, *remediated)
			marshaled, marshalErr := marshalProps(props)
			if marshalErr != nil {
				return nil, status.Errorf(codes.Unknown, "Error remediating resource with %s:\n%v",
					a.describe("remediation", m.name), marshalErr)
			}
			input.props = props
			remediation.Properties = marshaled
		case errors.As(err, &unknown):
			remediation.Diagnostic = fmt.Sprintf("can't run %s during preview: %v",
				a.describe("remediation", m.name), err)
		case errors.As(err, &notApplicable):
			resp.NotApplicable = append(resp.NotApplicable, &pulumirpc.PolicyNotApplicable{
				PolicyName: m.name,
				Reason:     notApplicable.Reason,
			})
			continue
		default:
			return nil, status.Errorf(codes.Unknown, "Error remediating resource with %s:\n%v",
				a.describe("remediation", m.name), err)
		}
		resp.Remediations = append(resp.Remediations, remediation)
	}
	return resp, nil
}

func (a *analyzer) reportViolation(sink *reportSink, m policyMetadata, level EnforcementLevel) ReportViolation {
	return func(message, urn string) {
		text := m.description
		if message != "" {
			text += "\n" + message
		}
		sink.addDiagnostic(&pulumirpc.AnalyzeDiagnostic{
			PolicyName:        m.name,
			PolicyPackName:    a.name,
			PolicyPackVersion: a.version,
			Description:       m.description,
			Message:           text,
			EnforcementLevel:  marshalEnforcementLevel(level),
			Urn:               urn,
			Severity:          marshalSeverity(m.severity),
		})
	}
}

// handleValidationError records not-applicable and unknown-value outcomes and converts any other error into the
// gRPC error returned to the engine.
func (a *analyzer) handleValidationError(result *analyzeResult, m policyMetadata, target string, err error) error {
	if err == nil {
		return nil
	}
	var unknown *UnknownValueError
	if errors.As(err, &unknown) {
		result.addDiagnostic(&pulumirpc.AnalyzeDiagnostic{
			PolicyName:        m.name,
			PolicyPackName:    a.name,
			PolicyPackVersion: a.version,
			Description:       m.description,
			Message:           fmt.Sprintf("can't run %s during preview: %v", a.describe("policy", m.name), err),
			EnforcementLevel:  pulumirpc.EnforcementLevel_ADVISORY,
			Severity:          marshalSeverity(m.severity),
		})
		return nil
	}
	var notApplicable *NotApplicableError
	if errors.As(err, &notApplicable) {
		result.addNotApplicable(m.name, notApplicable.Reason)
		return nil
	}
	return status.Errorf(codes.Unknown, "Error validating %s with %s:\n%v", target, a.describe("policy", m.name), err)
}

// callPolicy runs user code and converts a panic into an error, so that one faulty policy fails its request instead
// of crashing the policy pack process. Reading a computed property with an As method, such as AsString, panics in
// the property package; that panic becomes *UnknownValueError, as reading an unknown value does in the other SDKs.
func callPolicy(call func() error) (err error) {
	defer func() {
		r := recover()
		switch {
		case r == nil:
		case isComputedAccess(r):
			err = &UnknownValueError{}
		default:
			err = fmt.Errorf("panic: %v\n%s", r, debug.Stack())
		}
	}()
	return call()
}

func isComputedAccess(r any) bool {
	err, ok := r.(error)
	if !ok {
		return false
	}
	var typeAssertion *runtime.TypeAssertionError
	return errors.As(err, &typeAssertion) && strings.Contains(typeAssertion.Error(), " is property.computed,")
}

// analyzeResult collects the outcome of one Analyze or AnalyzeStack request. mu guards every field and every sink's
// closed flag.
type analyzeResult struct {
	mu            sync.Mutex
	sealed        bool
	diagnostics   []*pulumirpc.AnalyzeDiagnostic
	notApplicable []*pulumirpc.PolicyNotApplicable
}

// reportSink accepts violations for one policy call. A policy may report from goroutines it starts; reports that
// arrive after the call returns are dropped, even while a later policy runs.
type reportSink struct {
	result *analyzeResult
	closed bool
}

func (r *analyzeResult) newSink() *reportSink {
	return &reportSink{result: r}
}

func (s *reportSink) addDiagnostic(d *pulumirpc.AnalyzeDiagnostic) {
	s.result.mu.Lock()
	defer s.result.mu.Unlock()
	if !s.closed && !s.result.sealed {
		s.result.diagnostics = append(s.result.diagnostics, d)
	}
}

func (s *reportSink) close() {
	s.result.mu.Lock()
	defer s.result.mu.Unlock()
	s.closed = true
}

func (r *analyzeResult) addDiagnostic(d *pulumirpc.AnalyzeDiagnostic) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.sealed {
		r.diagnostics = append(r.diagnostics, d)
	}
}

func (r *analyzeResult) addNotApplicable(policyName, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.sealed {
		r.notApplicable = append(r.notApplicable, &pulumirpc.PolicyNotApplicable{
			PolicyName: policyName,
			Reason:     reason,
		})
	}
}

func (r *analyzeResult) response() *pulumirpc.AnalyzeResponse {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sealed = true
	return &pulumirpc.AnalyzeResponse{Diagnostics: r.diagnostics, NotApplicable: r.notApplicable}
}

// resourceInput is a decoded resource from a request. Its property maps are immutable and shared by every policy
// that runs for the request.
type resourceInput struct {
	typ      string
	urn      string
	name     string
	props    property.Map
	options  *pulumirpc.AnalyzerResourceOptions
	provider *providerInput
}

type providerInput struct {
	typ   string
	urn   string
	name  string
	props property.Map
}

func newResourceInput(
	typ, urn, name string,
	props *structpb.Struct,
	options *pulumirpc.AnalyzerResourceOptions,
	provider *pulumirpc.AnalyzerProviderResource,
	skipInternalKeys bool,
) (resourceInput, error) {
	if options == nil {
		return resourceInput{}, status.Error(codes.FailedPrecondition, cliUpgradeMessage)
	}
	decoded, err := unmarshalProps(props, skipInternalKeys)
	if err != nil {
		return resourceInput{}, status.Errorf(codes.InvalidArgument, "decoding properties of %s: %v", urn, err)
	}
	input := resourceInput{typ: typ, urn: urn, name: name, props: decoded, options: options}
	if provider != nil {
		providerProps, err := unmarshalProps(provider.GetProperties(), true)
		if err != nil {
			return resourceInput{}, status.Errorf(codes.InvalidArgument, "decoding properties of provider %s: %v",
				provider.GetUrn(), err)
		}
		input.provider = &providerInput{
			typ:   provider.GetType(),
			urn:   provider.GetUrn(),
			name:  provider.GetName(),
			props: providerProps,
		}
	}
	return input, nil
}

// validationArgs builds the arguments for one policy call. Mutable fields are copied so that a policy cannot change
// what later policies see.
func (r resourceInput) validationArgs(stackTags map[string]string, config json.RawMessage) ResourceValidationArgs {
	return ResourceValidationArgs{
		Type:      r.typ,
		Props:     r.props,
		URN:       r.urn,
		Name:      r.name,
		Opts:      convertOptions(r.options),
		Provider:  r.provider.resource(),
		StackTags: maps.Clone(stackTags),
		Config:    slices.Clone(config),
	}
}

func (p *providerInput) resource() *PolicyProviderResource {
	if p == nil {
		return nil
	}
	return &PolicyProviderResource{Type: p.typ, Props: p.props, URN: p.urn, Name: p.name}
}

type stackResourceInput struct {
	resourceInput
	parent               string
	dependencies         []string
	propertyDependencies map[string]*pulumirpc.AnalyzerPropertyDependencies
}

// newStackResourceInputs decodes the resources of an AnalyzeStack request in parallel. Decoding dominates the cost of
// the request: about 0.5 ms per 12 KB resource, so a 10,000 resource stack takes seconds on one core.
func newStackResourceInputs(resources []*pulumirpc.AnalyzerResource) ([]stackResourceInput, error) {
	inputs := make([]stackResourceInput, len(resources))
	err := forEachIndex(len(resources), func(i int) error {
		r := resources[i]
		input, err := newResourceInput(r.GetType(), r.GetUrn(), r.GetName(), r.GetProperties(),
			r.GetOptions(), r.GetProvider(), true)
		if err != nil {
			return err
		}
		inputs[i] = stackResourceInput{
			resourceInput:        input,
			parent:               r.GetParent(),
			dependencies:         r.GetDependencies(),
			propertyDependencies: r.GetPropertyDependencies(),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return inputs, nil
}

// buildStackResources links resources to their parents and dependencies by URN. URNs that name no resource in the
// request are dropped. It runs in O(n + e) for n resources and e dependency edges.
func buildStackResources(inputs []stackResourceInput) []*PolicyResource {
	resources := make([]*PolicyResource, len(inputs))
	byURN := make(map[string]*PolicyResource, len(inputs))
	for i, input := range inputs {
		r := &PolicyResource{
			Type:     input.typ,
			Props:    input.props,
			URN:      input.urn,
			Name:     input.name,
			Opts:     convertOptions(input.options),
			Provider: input.provider.resource(),
		}
		resources[i] = r
		byURN[input.urn] = r
	}
	for i, input := range inputs {
		r := resources[i]
		if input.parent != "" {
			r.Parent = byURN[input.parent]
		}
		r.Dependencies = lookupResources(byURN, input.dependencies)
		r.PropertyDependencies = make(map[string][]*PolicyResource, len(input.propertyDependencies))
		for key, deps := range input.propertyDependencies {
			r.PropertyDependencies[key] = lookupResources(byURN, deps.GetUrns())
		}
	}
	return resources
}

func lookupResources(byURN map[string]*PolicyResource, urns []string) []*PolicyResource {
	found := make([]*PolicyResource, 0, len(urns))
	for _, urn := range urns {
		if r, ok := byURN[urn]; ok {
			found = append(found, r)
		}
	}
	return found
}
