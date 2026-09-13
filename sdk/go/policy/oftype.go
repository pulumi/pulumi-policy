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
	"fmt"

	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

// ValidateResourceOfType returns a ResourceValidation that runs validate only for resources whose type token equals
// resourceType, e.g. "aws:s3/bucket:Bucket". It decodes the resource's properties into T with DecodeProps on every
// call, so each policy that uses it pays for its own decode. For any other resource type, the policy is reported as
// not applicable.
func ValidateResourceOfType[T any](
	resourceType string,
	validate func(ctx context.Context, props T, args ResourceValidationArgs, reportViolation ReportViolation) error,
) ResourceValidation {
	return func(ctx context.Context, args ResourceValidationArgs, reportViolation ReportViolation) error {
		props, err := decodeOfType[T](resourceType, args.Type, args.Props)
		if err != nil {
			return err
		}
		return validate(ctx, props, args, reportViolation)
	}
}

// RemediateResourceOfType returns a ResourceRemediation that runs remediate only for resources whose type token
// equals resourceType. It decodes the resource's properties into T with DecodeProps. The remediation returns the
// replacement property map, typically built with args.Props.Set, or nil to leave the resource unchanged.
func RemediateResourceOfType[T any](
	resourceType string,
	remediate func(ctx context.Context, props T, args ResourceValidationArgs) (*property.Map, error),
) ResourceRemediation {
	return func(ctx context.Context, args ResourceValidationArgs) (*property.Map, error) {
		props, err := decodeOfType[T](resourceType, args.Type, args.Props)
		if err != nil {
			return nil, err
		}
		return remediate(ctx, props, args)
	}
}

// ValidateRemediateResourceOfType returns a validation and a remediation built from one function, for policies that
// both report and fix the same problem. During remediation, reported violations are discarded. During validation,
// the returned properties are discarded.
func ValidateRemediateResourceOfType[T any](
	resourceType string,
	validateRemediate func(
		ctx context.Context, props T, args ResourceValidationArgs, reportViolation ReportViolation,
	) (*property.Map, error),
) (ResourceValidation, ResourceRemediation) {
	validate := func(ctx context.Context, args ResourceValidationArgs, reportViolation ReportViolation) error {
		props, err := decodeOfType[T](resourceType, args.Type, args.Props)
		if err != nil {
			return err
		}
		_, err = validateRemediate(ctx, props, args, reportViolation)
		return err
	}
	remediate := func(ctx context.Context, args ResourceValidationArgs) (*property.Map, error) {
		props, err := decodeOfType[T](resourceType, args.Type, args.Props)
		if err != nil {
			return nil, err
		}
		return validateRemediate(ctx, props, args, func(string, string) {})
	}
	return validate, remediate
}

// ValidateStackResourcesOfType returns a StackValidation that runs validate with the stack's resources whose type
// token equals resourceType. props[i] holds the decoded properties of args.Resources[i], and args.Resources contains
// only the matching resources. When the stack has no matching resources, the policy is reported as not applicable.
//
// Every call decodes the matching resources again, in parallel on up to GOMAXPROCS goroutines, so that each policy
// receives values it may modify.
func ValidateStackResourcesOfType[T any](
	resourceType string,
	validate func(ctx context.Context, props []T, args StackValidationArgs, reportViolation ReportViolation) error,
) StackValidation {
	return func(ctx context.Context, args StackValidationArgs, reportViolation ReportViolation) error {
		var resources []*PolicyResource
		for _, r := range args.Resources {
			if r.Type == resourceType {
				resources = append(resources, r)
			}
		}
		if len(resources) == 0 {
			return notApplicableType(resourceType)
		}

		props := make([]T, len(resources))
		err := forEachIndex(len(resources), func(i int) error {
			if err := DecodeProps(resources[i].Props, &props[i]); err != nil {
				return fmt.Errorf("resource %s: %w", resources[i].URN, err)
			}
			return nil
		})
		if err != nil {
			return err
		}
		args.Resources = resources
		return validate(ctx, props, args, reportViolation)
	}
}

func decodeOfType[T any](resourceType, actualType string, props property.Map) (T, error) {
	var decoded T
	if actualType != resourceType {
		return decoded, notApplicableType(resourceType)
	}
	if err := DecodeProps(props, &decoded); err != nil {
		return decoded, err
	}
	return decoded, nil
}

func notApplicableType(resourceType string) error {
	return NotApplicable(fmt.Sprintf("Policy only applies to resources of type '%s'", resourceType))
}
