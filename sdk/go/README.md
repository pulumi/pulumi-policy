# Pulumi Policy Go SDK

`github.com/pulumi/pulumi-policy/sdk/go/policy` lets you write Pulumi policy packs in Go. It follows the
semantics of the Node.js and Python SDKs: the same enforcement levels, configuration, remediation, and
diagnostics.

## Install

```sh
go get github.com/pulumi/pulumi-policy/sdk/go
```

The module requires Go 1.25 or later.

## Write a policy pack

A policy pack is a `main` package that calls `policy.Main`:

```go
package main

import (
	"context"
	"fmt"

	"github.com/pulumi/pulumi-policy/sdk/go/policy"
	"github.com/pulumi/pulumi/sdk/v3/go/property"
)

type bucketArgs struct {
	ACL string `pulumi:"acl"`
}

func main() {
	policy.Main("aws-go", policy.PolicyPackArgs{
		Policies: []policy.Policy{
			&policy.ResourceValidationPolicy{
				Name:             "s3-no-public-read",
				Description:      "Prohibits public read access on S3 buckets.",
				EnforcementLevel: policy.EnforcementLevelMandatory,
				Severity:         policy.SeverityHigh,
				ValidateResource: policy.ValidateResourceOfType("aws:s3/bucket:Bucket",
					func(_ context.Context, bucket bucketArgs, args policy.ResourceValidationArgs,
						reportViolation policy.ReportViolation,
					) error {
						if bucket.ACL == "public-read" {
							reportViolation(fmt.Sprintf("%s sets acl to public-read.", args.Name), "")
						}
						return nil
					}),
				RemediateResource: policy.RemediateResourceOfType("aws:s3/bucket:Bucket",
					func(_ context.Context, bucket bucketArgs, args policy.ResourceValidationArgs) (*property.Map, error) {
						if bucket.ACL != "public-read" {
							return nil, nil
						}
						updated := args.Props.Set("acl", property.New("private"))
						return &updated, nil
					}),
			},
		},
	})
}
```

Add a `PulumiPolicy.yaml` next to `go.mod`:

```yaml
runtime: go
version: 0.1.0
description: AWS policies written in Go.
```

## Run a policy pack

The Pulumi CLI accepts either form:

- The pack directory: `pulumi preview --policy-pack ./my-pack`. The CLI builds the pack with the Go language
  host on every run.
- A prebuilt binary: `go build -o bin/my-pack ./my-pack`, then `pulumi preview --policy-pack ./bin/my-pack`.
  This skips the build step. If a `PulumiPolicy.yaml` sits next to the binary, the CLI reads it.

## Behavior

| Topic | Behavior |
|---|---|
| Enforcement level | The level comes from `--policy-pack-config` first, then `Policy.EnforcementLevel`, then `PolicyPackArgs.EnforcementLevel`, then `advisory`. |
| Remediation | `RemediateResource` runs only at level `remediate`. Remediations run in order, and each one sees the previous result. |
| Secrets | `Props` values keep their secret flag. In a remediation result, a map entry that replaces a secret stays secret. An array, or a value of another kind, that replaces data holding a secret becomes secret as a whole. New keys are not marked. |
| Unknown values | During preview, some values are computed. `DecodeProps` and the `...OfType` helpers return `*policy.UnknownValueError` for them, which the engine reports as an advisory "can't run policy during preview" diagnostic. Calling an `As` method, such as `AsString`, on a computed value is reported the same way. |
| Not applicable | Return `policy.NotApplicable(reason)`. The `...OfType` helpers do this for other resource types. |
| Configuration | `args.GetConfig(&target)` decodes the policy's configuration JSON. The CLI fills in defaults from `ConfigSchema`. |
| Errors and panics | Any other error, or a panic, fails the request with the policy name and the error text. |
| Concurrency | The engine may call a policy concurrently. Each call gets its own copy of the arguments; `property.Map` values are immutable. |
| Version | The `version` in `PulumiPolicy.yaml` wins over `PolicyPackArgs.Version`, which defaults to `0.0.1`. |

## Decoding properties

`policy.DecodeProps(props, &target)` decodes a `property.Map` into Go values. Struct fields match by their
`pulumi` tag, then their `json` tag, then their field name. Integers must be whole and in range. Use
`property.Value` fields to read a value as is, including computed values.
