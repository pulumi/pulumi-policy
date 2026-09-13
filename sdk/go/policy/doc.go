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

// Package policy is the Go SDK for writing Pulumi policy packs.
//
// A policy pack is a program that serves the Pulumi Analyzer gRPC protocol. The Pulumi engine starts it during
// `pulumi preview` and `pulumi up` and sends it every resource to validate or remediate. The engine can start the
// pack from a directory containing PulumiPolicy.yaml with `runtime: go`, or from a prebuilt binary passed to
// `--policy-pack`.
//
// A minimal policy pack:
//
//	type bucketArgs struct {
//		ACL string `pulumi:"acl"`
//	}
//
//	func main() {
//		policy.Main("aws-go", policy.PolicyPackArgs{
//			Policies: []policy.Policy{
//				&policy.ResourceValidationPolicy{
//					Name:             "s3-no-public-read",
//					Description:      "Prohibits public read access on S3 buckets.",
//					EnforcementLevel: policy.EnforcementLevelMandatory,
//					ValidateResource: policy.ValidateResourceOfType("aws:s3/bucket:Bucket",
//						func(ctx context.Context, bucket bucketArgs, args policy.ResourceValidationArgs,
//							reportViolation policy.ReportViolation,
//						) error {
//							if bucket.ACL == "public-read" {
//								reportViolation("You cannot set public-read on an S3 bucket.", "")
//							}
//							return nil
//						}),
//				},
//			},
//		})
//	}
//
// The engine may send requests concurrently, so policy callbacks must be safe for concurrent use. Each callback
// receives its own copy of the arguments; resource properties are immutable [property.Map] values.
package policy
