// Copyright 2026, Pulumi Corporation.  All rights reserved.

package main

import (
	"context"
	"fmt"

	"github.com/pulumi/pulumi-policy/sdk/go/policy"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

const (
	randomStringType = "random:index/randomString:RandomString"
	randomPetType    = "random:index/randomPet:RandomPet"
)

type randomString struct {
	Length int `pulumi:"length"`
}

type randomPet struct {
	Prefix string `pulumi:"prefix"`
}

func main() {
	policy.Main("go-policy-pack", policy.PolicyPackArgs{
		Policies: []policy.Policy{
			&policy.ResourceValidationPolicy{
				Name:        "min-length",
				Description: "Random strings must meet the minimum length.",
				Severity:    policy.SeverityMedium,
				ConfigSchema: &policy.PolicyConfigSchema{
					Properties: map[string]map[string]any{
						"minLength": {"type": "integer", "default": 6},
					},
				},
				ValidateResource: policy.ValidateResourceOfType(randomStringType,
					func(_ context.Context, s randomString, args policy.ResourceValidationArgs,
						reportViolation policy.ReportViolation,
					) error {
						var config struct {
							MinLength int `json:"minLength"`
						}
						if err := args.GetConfig(&config); err != nil {
							return err
						}
						if s.Length < config.MinLength {
							reportViolation(fmt.Sprintf("%s: length %d is below the minimum of %d",
								args.Name, s.Length, config.MinLength), "")
						}
						return nil
					}),
			},
			&policy.ResourceValidationPolicy{
				Name:             "pet-prefix-length",
				Description:      "Pet prefixes must be at most 64 characters.",
				EnforcementLevel: policy.EnforcementLevelMandatory,
				ValidateResource: policy.ValidateResourceOfType(randomPetType,
					func(_ context.Context, pet randomPet, _ policy.ResourceValidationArgs,
						reportViolation policy.ReportViolation,
					) error {
						if len(pet.Prefix) > 64 {
							reportViolation("prefix is too long", "")
						}
						return nil
					}),
			},
			&policy.StackValidationPolicy{
				Name:        "max-random-strings",
				Description: "Stacks must not exceed the maximum number of random strings.",
				ConfigSchema: &policy.PolicyConfigSchema{
					Properties: map[string]map[string]any{
						"maxResources": {"type": "integer", "default": 10},
					},
				},
				ValidateStack: policy.ValidateStackResourcesOfType(randomStringType,
					func(_ context.Context, strings []randomString, args policy.StackValidationArgs,
						reportViolation policy.ReportViolation,
					) error {
						var config struct {
							MaxResources int `json:"maxResources"`
						}
						if err := args.GetConfig(&config); err != nil {
							return err
						}
						if len(strings) > config.MaxResources {
							reportViolation(fmt.Sprintf("found %d random strings; the maximum is %d",
								len(strings), config.MaxResources), args.Resources[0].URN)
						}
						return nil
					}),
			},
			&policy.ResourceValidationPolicy{
				Name:             "override-special",
				Description:      "The secretive random string uses '_' as its only special character.",
				EnforcementLevel: policy.EnforcementLevelDisabled,
				RemediateResource: policy.RemediateResourceOfType(randomStringType,
					func(_ context.Context, _ randomString, args policy.ResourceValidationArgs) (*property.Map, error) {
						if args.Name != "secretive" {
							return nil, nil
						}
						updated := args.Props.Set("overrideSpecial", property.New("_"))
						return &updated, nil
					}),
			},
		},
	})
}
