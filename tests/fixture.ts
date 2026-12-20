import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { githubWorkflowIdentityFromEnvironment } from "../src";
import {
  issueReleaseReceipt,
  reviewReleaseReceipt,
  type ReleasePolicy,
  type ArtifactEvidence,
} from "../src/compliance";
const {
  GITHUB_REF,
  GITHUB_REPOSITORY,
  GITHUB_SHA,
  GITHUB_WORKFLOW_REF,
  IMAGE,
  SAMPLE,
  TREE,
} = process.env;
assert(IMAGE && SAMPLE && TREE);
const identity = githubWorkflowIdentityFromEnvironment({
  GITHUB_REF,
  GITHUB_REPOSITORY,
  GITHUB_SHA,
  GITHUB_WORKFLOW_REF,
});
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const sha = (value: string | Uint8Array) =>
  createHash("sha256").update(value).digest("hex");
const check = async (
  policy: ReleasePolicy,
  evidence: ArtifactEvidence,
  binarySha256: string,
) => {
  const target = {
    binarySha256,
    commit: identity.sha,
    configurationSha256: sha("fixture"),
    environment: "test",
    id: "synthetic",
    organization: "absolutejs",
    repository: identity.repository,
    system: "attest",
    toolchainSha256: sha(Bun.version),
    tree: TREE,
  } as const;
  const receipt = await issueReleaseReceipt({
    evidence,
    policy,
    target,
    verifierKey: privateKey,
  });
  const result = reviewReleaseReceipt({
    policy,
    receipt: JSON.parse(JSON.stringify(receipt)),
    target,
    verifierPublicKey: publicKey
      .export({ format: "pem", type: "spki" })
      .toString(),
  });
  assert.equal(result.kind, policy.kind);
  console.log(result.kind, result.id);
};
const artifact = await Bun.file(SAMPLE).bytes();
const bundle = await Bun.file(`${SAMPLE  }.sigstore.json`).json();
await check(
  { identity, kind: "file" },
  { artifact, bundle, kind: "file" },
  sha(artifact),
);
const other = Buffer.from("different");
await assert.rejects(
  check(
    { identity, kind: "file" },
    { artifact: other, bundle, kind: "file" },
    sha(other),
  ),
);
await check(
  { identity, imageReference: IMAGE, kind: "image" },
  { kind: "image" },
  IMAGE.split("@sha256:").pop() ?? "",
);
