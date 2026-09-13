# Go policy SDK

This document records why the Go SDK lives in `sdk/go` and implements the Analyzer protocol itself.

## Problem

Policy packs can be written in TypeScript, JavaScript, and Python. Go users have no supported SDK. The Pulumi CLI
can already start a Go policy pack in two ways: a directory whose `PulumiPolicy.yaml` sets `runtime: go`, which the
Go language host builds and runs, or a prebuilt binary passed to `--policy-pack`.

## Invariants

1. Enforcement levels resolve in the same order as the Node.js and Python SDKs: configuration, then the policy,
   then the pack default, then `advisory`.
2. A remediation runs only when its policy's level is `remediate`.
3. A remediated value that replaces data holding a secret stays secret.
4. One policy's call cannot change the arguments another policy receives.
5. An unknown value during preview produces an advisory diagnostic and does not fail the preview.
6. `GetAnalyzerInfo` works before `ConfigureStack`, because `pulumi policy publish` never calls `ConfigureStack`.

## Decision

`sdk/go` is a standalone Go module that implements the `pulumirpc.AnalyzerServer` interface. It depends on the
Pulumi Go SDK only for protocol types, property marshaling, and `rpcutil`. It requires
`github.com/pulumi/pulumi/sdk/v3` v3.220.0 or later, the oldest release checked that has every Analyzer field the
SDK maps, and Go 1.25, which the patched gRPC release requires.

Resource properties are exposed as `property.Map`, which is immutable and keeps secret and computed flags.
Configuration and stack tags are immutable maps behind `atomic.Pointer`, so concurrent requests read a consistent
snapshot without locks. The engine calls `Analyze`, `AnalyzeStack`, and `Remediate` for every resource, so each RPC
decodes properties only when a policy is about to run, and `AnalyzeStack` decodes resources on up to GOMAXPROCS
goroutines.

Exported names follow the Node.js SDK (`PolicyPackArgs`, `PolicyResource`) so that documentation maps across
languages. The cost is repetition such as `policy.PolicyPackArgs`.

The Go module is tagged `sdk/go/vX.Y.Z` with the same version as the repository. A different version on the release
commit changes what `pulumictl get version` reports for the Node.js and Python packages: with `v1.22.0` and
`sdk/go/v0.1.0` on one commit it reported `0.1.0`.

## Rejected alternatives

**Wrap `github.com/pulumi/pulumi/sdk/v3/go/pulumi/policyx`.** In v3.262.0 its server type is unexported, and it
differs from the other SDKs in ways a wrapper cannot fix:

- `NewPolicyPack` ignores its enforcement level argument.
- Remediations run at every level except `disabled`.
- The server never sends severity, not-applicable results, or initial configuration.
- A validation error on an unknown value fails the whole request.
- `GetAnalyzerInfo` dereferences a pack that only `ConfigureStack` creates.
- Its configuration fields are written without synchronization.

Its `go.mod` also requires Go 1.26.6, while CI uses Go 1.25.

**Expose `resource.PropertyMap`.** It is a mutable Go map. Sharing it across policies would break invariant 4, and
copying it for every policy call costs O(properties × policies) per resource.

## Costs and known limits

- Pack binaries link the Pulumi SDK's `resource/plugin` and `rpcutil` packages, which bring a large transitive
  dependency tree.
- Properties are decoded in two steps, protobuf to `resource.PropertyMap` to `property.Map`. A direct decoder would
  save 20 to 30 percent of decode time but would duplicate the secret, asset, and unknown value encoding.
- `ValidateResourceOfType` and `ValidateStackResourcesOfType` decode once per policy call, as the Node.js SDK does,
  so that policies never share mutable values.
- Pulumi CLI v3.262.0 keeps the program's inputs when a remediation forces the replacement of an existing resource.
  The Node.js SDK shows the same result, so the integration test checks remediation when resources are created.

## Failure modes

- The engine adds an Analyzer field that the SDK does not map. `TestGetAnalyzerInfo_FullyPopulatedPack_SetsEveryProtoField`
  fails when `AnalyzerInfo`, `PolicyInfo`, or their nested messages gain an unmapped field.
- `policyx` reaches parity upstream. Pack authors would then have two Go SDKs to choose from, and this module's API
  would need a migration path.
