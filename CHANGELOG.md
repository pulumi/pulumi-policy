## HEAD (Unreleased)

- Python: A list in resource inputs now compares equal with `==` to a plain list with the same items, also when nested in lists and dicts, and comparing a list with an unknown item raises `UnknownValueError`. Slicing such a list no longer exposes the internal marker for an unknown value; reading an unknown item through a slice raises `UnknownValueError` with the item's path in the original list.

## 1.22.0 (2026-12-09)

- Python: Support protobuf v6.x
- Python: Return exceptions correctly
- Add an optional `id` to policies that identifies the same check across a publisher's policy packs

## 1.21.0 (2026-05-20)

- Node.js: Fix `TypeError: 'get' on proxy: property 'prototype' is a read-only and non-configurable data property…` thrown when a policy calls `Array.prototype.filter` (or `.map`, `.slice`, `.concat`, or any other method that uses `ArraySpeciesCreate`) on a resource field reached through `unknownCheckingProxy`. The proxy's `get` trap now honors V8's invariant for non-configurable + non-writable own data properties, scoped narrowly enough to leave unknown-value detection during preview fully intact.
  (https://github.com/pulumi/pulumi-policy/pull/442).

- Node.js: Re-export `unknownCheckingProxy` and `UnknownValueError` from the package entry point so policy-pack test helpers can mirror real runtime semantics.
  (https://github.com/pulumi/pulumi-policy/pull/442).

## 1.20.0 (2025-10-23)

- Propagate the severity in violation diagnostics
  (https://github.com/pulumi/pulumi-policy/pull/427).

## 1.19.0 (2025-10-20)

- Add stack tags to validation args
  (https://github.com/pulumi/pulumi-policy/pull/420).

## 1.18.1 (2025-09-22)

- Python: Bump required dependencies for the PyPi package
  (https://github.com/pulumi/pulumi-policy/pull/417).

## 1.18.0 (2025-09-18)

- Node.js: Fix internal serialization logic to handle `undefined` and `null` the same as `@pulumi/pulumi`
  (https://github.com/pulumi/pulumi-policy/pull/400).

- Node.js: Add support for new metadata fields for policy packs and policies
  (https://github.com/pulumi/pulumi-policy/pull/397).

- Node.js: Support `args.notApplicable(reason)`
  (https://github.com/pulumi/pulumi-policy/pull/409).

- Python: Add support for new metadata fields for policy packs and policies
  (https://github.com/pulumi/pulumi-policy/pull/410).

- Python: Support `args.not_applicable(reason)`
  (https://github.com/pulumi/pulumi-policy/pull/411).

## 1.17.0 (2025-07-29)

- Relax grpcio dependency constraint
  (https://github.com/pulumi/pulumi-policy/pull/384)

## 1.16.0 (2025-06-27)

- Relax protobuf dependency constraint
  (https://github.com/pulumi/pulumi-policy/pull/381)

## 1.15.0 (2025-05-09)

- Fix issues with new asyncio versions and setuptools
  (https://github.com/pulumi/pulumi-policy/pull/376)

## 1.14.0 (2025-03-19)

- Add parent to PolicyResourceOptions
  (https://github.com/pulumi/pulumi-policy/pull/368).

## 1.13.0 (2024-10-08)

- Python: Update `grpcio` dependency to match the `pulumi` package
  (https://github.com/pulumi/pulumi-policy/pull/361).

## 1.12.0 (2024-07-23)

- Python: Indicate that the PyPi package doesn't have an associated Pulumi plugin
  (https://github.com/pulumi/pulumi-policy/pull/358).

## 1.11.0 (2024-04-17)

- Fix panic when a stack policy with a "remediate" level reports a violation
  (https://github.com/pulumi/pulumi-policy/pull/339).

- Node.js: Upgrade to `@grpc/grpc-js` 1.10.1 and remove calls to deprecated `server.start`
  (https://github.com/pulumi/pulumi-policy/pull/343).

## 1.10.0 (2024-02-20)

- Python: Update `grpcio` dependency to match the `pulumi` package
  (https://github.com/pulumi/pulumi-policy/pull/335).

## 1.9.0 (2024-01-07)

- Explicitly convert gRPC port number to string to prevent node output colorization (https://github.com/pulumi/pulumi-policy/pull/319).

## 1.8.0 (2023-10-10)

- Add support for policy remediations (https://github.com/pulumi/pulumi-policy/pull/314).

## 1.7.0 (2023-07-24)

- Bump `protobufjs` to the latest 7.x major version. Addresses [CVE-2023-36665](https://security.snyk.io/vuln/SNYK-JS-PROTOBUFJS-5756498)
  (https://github.com/pulumi/pulumi-policy/pull/313).

## 1.6.0 (2023-06-28)

- Bump `protobufjs` to the latest 6.x minor version. Addresses [CVE-2022-25878](https://security.snyk.io/vuln/SNYK-JS-PROTOBUFJS-2441248)
  (https://github.com/pulumi/pulumi-policy/pull/308).

## 1.5.0 (2022-10-06)

- Python: Workaround regression introduced by use of ContextVars in the Pulumi Python SDK
  (https://github.com/pulumi/pulumi-policy/pull/288).

## 1.4.0 (2022-01-06)

- Update @grpc/grpc-js dependency to 1.2.7
  (https://github.com/pulumi/pulumi-policy/pull/270).

## 1.3.0 (2021-04-22)

- Upgrade project to use Pulumi v3
  (https://github.com/pulumi/pulumi-policy/pull/266).

## 1.2.0 (2020-05-27)

- Increase the MaxCallRecvMsgSize for all RPC calls
  (https://github.com/pulumi/pulumi-policy/pull/239).

- Add Python support for policy configuration
  (https://github.com/pulumi/pulumi-policy/pull/246).

## 1.1.0 (2020-04-17)

- Replace `grpc` with `@grpc/grpc-js` and upgrade dependencies to 2.0
  (https://github.com/pulumi/pulumi-policy/pull/235).

## 1.0.0 (2020-04-09)

- Remove deprecated `validateTypedResource` helper. Use `validateResourceOfType` instead.
  (https://github.com/pulumi/pulumi-policy/pull/227).

## 0.5.0 (2020-04-01)

- Expose options, parent, dependencies, and provider config (https://github.com/pulumi/pulumi-policy/pull/184).

- Fix issue that prevented async policies from failing as expected when using `validateResourceOfType` or
  `validateStackResourcesOfType` (https://github.com/pulumi/pulumi-policy/pull/202).

- Added a top-level optional `enforcementLevel` on `PolicyPackArgs` and made `enforcementLevel` on `Policy` optional.
  This allows setting the enforcement level at the Policy Pack level which will apply to all policies. Individual
  policies can set their own `enforcementLevel` to override the value specified for the Policy Pack. If no enforcement
  level is specified for either the Policy Pack or Policy, `"advisory"` is used.
  (https://github.com/pulumi/pulumi-policy/issues/192).

- Add support for configuring policies. Policies can now declare their config schema by setting the `config` property,
  and access config values via `args.getConfig<T>()` (https://github.com/pulumi/pulumi-policy/pull/207).

  Example:

  ```typescript
  {
      name: "certificate-expiration",
      description: "Checks whether a certificate has expired.",
      configSchema: {
          properties: {
              expiration: {
                  type: "integer",
                  default: 14,
              },
          },
      },
      validateResource: (args, reportViolation) => {
          const { expiration } = args.getConfig<{ expiration: number }>();

          // ...
      }),
  }
  ```

- Add support for writing policies in Python :tada:
  (https://github.com/pulumi/pulumi-policy/pull/212).

  Example:

  ```python
  def s3_no_public_read(args: ResourceValidationArgs, report_violation: ReportViolation):
      if args.resource_type == "aws:s3/bucket:Bucket" and "acl" in args.props:
          acl = args.props["acl"]
          if acl == "public-read" or acl == "public-read-write":
              report_violation("You cannot set public-read or public-read-write on an S3 bucket.")

  PolicyPack(
      name="aws-policy-pack",
      enforcement_level=EnforcementLevel.MANDATORY,
      policies=[
          ResourceValidationPolicy(
              name="s3-no-public-read",
              description="Prohibits setting the publicRead or publicReadWrite permission on AWS S3 buckets.",
              validate=s3_no_public_read,
          ),
      ],
  )
  ```

## 0.4.0 (2020-01-30)

- Add support for using `Config`, `getProject()`, `getStack()`, and `isDryRun()` from Policy Packs
  via upgraded dependency on `@pulumi/pulumi` v1.8.0 (requires v1.8.0 or later of the Pulumi SDK) (https://github.com/pulumi/pulumi-policy/pull/169).

- Provide easier type checking for `validateStack`, along with `isType` and `asType` helper functions
  (https://github.com/pulumi/pulumi-policy/pull/173).

  Example:

  ```typescript
  {
      validateStack: validateStackResourcesOfType(aws.s3.Bucket, (buckets, args, reportViolation) => {
          for (const bucket of buckets) {
              // ...
          }
      }),
  }
  ```

- `validateTypedResource` is now deprecated in favor of `validateResourceOfType`. `validateTypedResource`
  will be removed in an upcoming version. (https://github.com/pulumi/pulumi-policy/pull/173).

- Attempting to access an unknown property value during previews from a stack validation callback now results
  in an advisory violation like what happens when doing the same from a resource validation callback
  (https://github.com/pulumi/pulumi-policy/pull/180).

## 0.3.0 (2019-11-26)

- Add `"disabled"` to `EnforcementLevel` to disable policies
  (https://github.com/pulumi/pulumi-policy/pull/156).
- Add resource `urn` and `name` properties along with support for reporting the URN associated with
  a stack validation policy violation (https://github.com/pulumi/pulumi-policy/pull/151).

## 0.2.0 (2019-11-13)

- API changes to enable new types of policies (i.e. validating all resource in a stack) and passing
  additional information to validation functions (https://github.com/pulumi/pulumi-policy/pull/131).

  - `Policy.rules` is now `ResourceValidationPolicy.validateResource`.
  - `typedRule` is now `validateTypedResource`.
  - Policy violations are now reported through a `reportViolation` callback, rather than using asserts.
  - A new `StackValidationPolicy` policy type is available for defining policies that check all resources
    in a stack.
  - Validation functions can now be async and return `Promise<void>`.

  Example:

  ```typescript
  new PolicyPack("aws-policy-pack", {
      policies: [{
          name: "s3-no-public-read",
          description: "Prohibits setting the publicRead or publicReadWrite permission on AWS S3 buckets.",
          enforcementLevel: "mandatory",
          validateResource: validateTypedResource(aws.s3.Bucket, (bucket, args, reportViolation) => {
              if (bucket.acl === "public-read" || bucket.acl === "public-read-write") {
                  reportViolation(
                      "You cannot set public-read or public-read-write on an S3 bucket. " +
                      "Read more about ACLs here: https://docs.aws.amazon.com/AmazonS3/latest/dev/acl-overview.html");
              }
          }),
      }],
  });
  ```

- Allow policies to deal with Pulumi secret values
  (https://github.com/pulumi/pulumi-policy/pull/115).

## 0.1.1

- Make policy violation error messages two lines (https://github.com/pulumi/pulumi-policy/pull/95).
- Fix polarity issue in policy violation reports (https://github.com/pulumi/pulumi-policy/pull/95).

## 0.1.0

- Add initial Policy server.
