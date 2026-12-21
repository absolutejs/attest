# @absolutejs/attest

Keyless software-supply-chain attestation for private CI pipelines.

`@absolutejs/attest` binds an immutable container digest or release file to an
exact GitHub Actions repository, workflow, ref, and commit. It creates SLSA v1
provenance predicates, builds fail-closed Cosign command plans, stores image
provenance and SPDX SBOM attestations beside the image in its OCI registry, and
creates portable Sigstore bundles for ordinary release files.

The package does not implement cryptography, operate a certificate authority,
or replace Sigstore. The official Cosign client performs signing and
verification against Fulcio, Rekor, and the Sigstore trust root. This package
owns the reusable policy that tells Cosign exactly which workflow identity and
artifact digest are acceptable.

## Why this is not part of `@absolutejs/deploy`

Attestation happens before deployment and remains useful without a deployer.
Build systems produce evidence, registries retain it, admission controls verify
it, and offline release reviewers inspect it. `@absolutejs/deploy` may require
valid evidence before activation, but it should not own the trust model.

## GitHub Actions identity

```ts
import {
  createImagePublicationCommands,
  githubWorkflowIdentityFromEnvironment,
} from "@absolutejs/attest";

const identity = githubWorkflowIdentityFromEnvironment(process.env);
const commands = createImagePublicationCommands({
  identity,
  imageReference:
    "ghcr.io/acme/api@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  provenancePath: "evidence/provenance.json",
  sbomPath: "evidence/sbom.spdx.json",
});
```

Every verification command requires:

- the exact Fulcio OIDC issuer;
- the exact GitHub repository;
- the exact workflow file;
- the exact branch or tag ref;
- the exact source commit;
- a digest-pinned OCI image reference.

Tags such as `latest`, abbreviated commits, unqualified workflow names, and
non-GitHub invocation URLs are rejected.

## CLI

The package exports `absolute-attest` for CI jobs:

```sh
absolute-attest provenance evidence/provenance.json
absolute-attest publish-image \
  "$IMAGE_NAME@$IMAGE_DIGEST" \
  evidence/provenance.json \
  evidence/sbom.spdx.json \
  evidence/attestations.json
absolute-attest sign-blobs \
  release/release.json \
  release/images.env \
  release/sha256sums.txt
absolute-attest verify-blobs \
  release/release.json \
  release/images.env \
  release/sha256sums.txt
absolute-attest verify-image \
  "$IMAGE_NAME@$IMAGE_DIGEST"
```

The CLI reads GitHub's standard `GITHUB_REPOSITORY`, `GITHUB_WORKFLOW_REF`,
`GITHUB_REF`, `GITHUB_SHA`, `GITHUB_SERVER_URL`, and `GITHUB_RUN_ID`
variables. None are credentials. Cosign obtains the job's short-lived OIDC
identity directly from GitHub Actions.

Trusted servers can verify a portable bundle without managing temporary files:

```ts
import { verifyPortableBlobBundle } from "@absolutejs/attest";

const verified = await verifyPortableBlobBundle({
  artifact: certificationJson,
  bundle,
  identity: allowedIdentity,
  runner,
});
```

The helper bounds the artifact and bundle, writes mode-0600 temporary files,
requires the pinned Cosign version, verifies the exact GitHub workflow identity
and blob, returns the bundle SHA-256, and removes the directory in `finally`.
The caller remains responsible for allowlisting the repository, workflow, and
ref before treating a valid signature as authorized.

## Security properties

- No long-lived signing key.
- No custom cryptography.
- Immediate verification after every signing or attestation operation.
- Exact certificate identity and GitHub workflow claims.
- SHA-256 digest-pinned images only.
- SLSA v1 provenance bound to the source commit and workflow invocation.
- SPDX JSON SBOM attestations stored with the OCI image.
- Portable Sigstore bundles for non-container release files.
- Sequential execution that stops at the first violated boundary.

MIT licensed.

## Migrating to 0.3

Use `https://token.actions.githubusercontent.com` as issuer. Pass the original
GitHub event ref and a workflow ref ending in the same branch or tag. Workflows
running from a different ref must use a matching release workflow. Supply the
new `artifactSha256` field in stored portable results. Keep re-sign attempts
between zero and ten. Run `absolute doctor --attest` or `absolute-doctor --attest`
to check literal settings. Dynamic settings and actual signatures still need
runtime verification.

### Signed release history

Install `@absolutejs/compliance@^0.13.0` to use the optional
`@absolutejs/attest/compliance` entry point. Run the builder, verifier and
reviewer in separate trust domains. Keep the Ed25519 verification signing key
on the trusted verifier. Pin public keys out of band and retain them across
rotations. Take target, policy, activation time and clock from trusted host
records. Never derive them from a submitted receipt.

```ts
import {
  signLocalBuild,
  issueReleaseReceipt,
  traceAttestedRelease,
} from "@absolutejs/attest/compliance";

// On the builder, sign the final artifact against the release target.
const signature = signLocalBuild(target, bytes, builderPrivateKey);

// On the verifier, before activation, validate the bytes and builder signature.
const policy = { kind: "local", builderPublicKey } as const;
const receipt = await issueReleaseReceipt({
  target,
  policy,
  verifierKey,
  evidence: { kind: "local", artifact: bytes, signature },
});
await persist(JSON.stringify(receipt));

// At review, supply Compliance's release input and review source.
const trace = await traceAttestedRelease({
  release,
  target,
  policy,
  verifierPublicKey,
  receipts: [JSON.parse(await load())],
  source,
});
```

Use a unique release `id`, `organization`, `system`, `environment`, GitHub
`repository` (owner/name), full lowercase Git `commit` and `tree`, and lowercase
hex `binarySha256`, `configurationSha256` and `toolchainSha256`. Define stable
config and toolchain encodings at the host. Check required diagnostics and
source-to-output correspondence before signing. A passed command alone cannot
establish either. Store the target, policy, actual evidence and signed receipt
together. Use `reviewReleaseReceipt` for independent receipt verification.

- Files use policy `{ kind: "file", identity }` and evidence
  `{ kind: "file", artifact, bundle }`. Images use
  `{ kind: "image", identity, imageReference }` and evidence `{ kind: "image" }`.
  Install trusted Cosign v3.1.2 on the verifier's PATH. Pin the image by digest.
  The host supplies deployment context. GitHub certificates authenticate the
  workflow and source revision. See [the synthetic integration](tests/fixture.ts).
- For older Ed25519 builds use policy `{ kind: "historical", builderPublicKey,
operator, reason, receiptSha256 }`. Pin the SHA-256 of UTF-8
  `JSON.stringify(receipt.signed)` with original field order. Independently
  establish the missing context and retain the operator decision. Evidence
  `{ kind: "historical", artifact, receipt }` requires `signatureOfCompactJson`
  and signed repository HTTPS URL ending in .git, commit, tree and artifactSha256.
  Embedded keys confer no trust. Leave unverifiable releases missing.
- Verification time comes from the verifier after the check. Only verification
  at or before activation qualifies for the build check. Later results remain in
  `record.retrospective`. Change authorization is evaluated separately. Invalid,
  future or duplicate receipts reject the review.

Maintainers can run `gh workflow run evidence.yml --ref main` to sign a synthetic
file and a scratch image in a runner-local registry. This permanently records
the public workflow identity and test digests in Sigstore.

## Health checks

`@absolutejs/attest/health` gives a check for `@absolutejs/health` (an
optional peer):

```ts
import { createAttestHealthChecks } from "@absolutejs/attest/health";

createAttestHealthChecks();
```

`attest_cosign` fails when cosign keeps failing to run: not installed,
killed by a timeout, or unable to reach the transparency log or certificate
authority. Every cosign command attest runs is recorded, through your runner
or its own. A verification cosign completes and refuses is a decision and
never counts.
