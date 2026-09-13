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

package policy_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/pulumi/pulumi-policy/sdk/go/policy"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

type bucketArgs struct {
	ACL string `pulumi:"acl"`
}

// allowedACL is a policy validation under test. Config supplies the allowed values.
var allowedACL = policy.ValidateResourceOfType("aws:s3/bucket:Bucket",
	func(_ context.Context, bucket bucketArgs, args policy.ResourceValidationArgs,
		reportViolation policy.ReportViolation,
	) error {
		var config struct {
			Allowed []string `json:"allowed"`
		}
		if err := args.GetConfig(&config); err != nil {
			return err
		}
		if !slices.Contains(config.Allowed, bucket.ACL) {
			reportViolation(fmt.Sprintf("acl %q is not allowed", bucket.ACL), "")
		}
		return nil
	})

// A policy callback is a plain function, so a unit test can call it with hand-built arguments. The engine fills in
// config schema defaults before a real run; a test passes the config it needs explicitly.
func ExampleValidateResourceOfType_unitTest() {
	args := policy.ResourceValidationArgs{
		Type:   "aws:s3/bucket:Bucket",
		Name:   "logs",
		Props:  property.NewMap(map[string]property.Value{"acl": property.New("public-read")}),
		Config: json.RawMessage(`{"allowed": ["private"]}`),
	}

	err := allowedACL(context.Background(), args, func(message, _ string) {
		fmt.Println("violation:", message)
	})
	fmt.Println("error:", err)

	args.Type = "aws:s3/bucketPolicy:BucketPolicy"
	err = allowedACL(context.Background(), args, func(string, string) {})
	fmt.Println("error:", err)

	// Output:
	// violation: acl "public-read" is not allowed
	// error: <nil>
	// error: policy does not apply: Policy only applies to resources of type 'aws:s3/bucket:Bucket'
}
