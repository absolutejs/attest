import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { expect, test } from "bun:test";
import {
  defineGithubWorkflowIdentity,
  githubWorkflowIdentityFromEnvironment,
} from "../src";
import {
  signLocalBuild,
  issueReleaseReceipt,
  reviewReleaseReceipt,
  traceAttestedRelease,
  type VerificationReceipt,
} from "../src/compliance";
const sha = (bytes: string | Uint8Array) =>
  createHash("sha256").update(bytes).digest("hex");
const keys = () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");

  return {
    pem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    privateKey,
  };
};
const builder = keys();
const host = keys();
const artifact = Buffer.from("synthetic");
const length = 40;
const target = {
  binarySha256: sha(artifact),
  commit: "a".repeat(length),
  configurationSha256: sha("config"),
  environment: "test",
  id: "synthetic",
  organization: "org",
  repository: "org/web",
  system: "web",
  toolchainSha256: sha("tools"),
  tree: "b".repeat(length),
} as const;
const policy = {
  builderPublicKey: builder.pem,
  kind: "local" as const,
} as const;
const evidence = {
  artifact,
  kind: "local" as const,
  signature: signLocalBuild(target, artifact, builder.privateKey),
} as const;
const issue = {
  evidence,
  policy,
  target,
  verifierKey: host.privateKey,
} as const;
const activation = 20;
const before = 10;
const after = 30;
const review = {
  asOf: after,
  policy,
  target,
  verifierPublicKey: host.pem,
} as const;
const trace = (receipts: VerificationReceipt[]) =>
  traceAttestedRelease({
    ...review,
    receipts,
    release: {
      ...target,
      activatedAt: activation,
      changes: [],
      policy: null,
      rangeComplete: true,
      rangeTip: target.commit,
    },
    source: async () => {
      throw new Error("unexpected lookup");
    },
  });
test("requires an Actions issuer and identical refs", () => {
  const env = {
    GITHUB_REF: "refs/heads/main",
    GITHUB_REPOSITORY: target.repository,
    GITHUB_SHA: target.commit,
    GITHUB_WORKFLOW_REF: "org/web/.github/workflows/test.yml@refs/heads/main",
  } as const;
  const identity = githubWorkflowIdentityFromEnvironment(env);
  expect(() =>
    defineGithubWorkflowIdentity({
      ...identity,
      issuer: "https://example.org",
    }),
  ).toThrow();
  expect(() =>
    githubWorkflowIdentityFromEnvironment({
      ...env,
      GITHUB_REF: "refs/heads/dev",
    }),
  ).toThrow();
});
test("signed receipts survive transport and cannot move across releases or keys", async () => {
  const receipt: VerificationReceipt = JSON.parse(
    JSON.stringify(await issueReleaseReceipt({ ...issue, now: () => before })),
  );
  const options = { ...review, receipt } as const;
  expect(reviewReleaseReceipt(options).verifiedAt).toBe(before);
  for (const [key, value] of Object.entries(target)) {
    const changed = {
      ...target,
      [key]: key === "repository" ? "org/other" : "c".repeat(value.length),
    } as const;
    expect(() =>
      reviewReleaseReceipt({ ...options, target: changed }),
    ).toThrow();
  }
  for (const patch of [
    { verifiedAt: activation },
    { evidenceSha256: sha("other") },
    { signature: evidence.signature },
  ]) {
    expect(() =>
      reviewReleaseReceipt({ ...options, receipt: { ...receipt, ...patch } }),
    ).toThrow();
  }
  expect(() =>
    reviewReleaseReceipt({ ...options, verifierPublicKey: keys().pem }),
  ).toThrow();
  expect(() => reviewReleaseReceipt({ ...options, asOf: 1 })).toThrow();
  await expect(
    issueReleaseReceipt({ ...issue, verifierKey: builder.privateKey }),
  ).rejects.toThrow();
  await expect(
    issueReleaseReceipt({
      ...issue,
      evidence: { ...evidence, artifact: Buffer.from("other") },
    }),
  ).rejects.toThrow();
  await expect(
    issueReleaseReceipt({
      ...issue,
      target: { ...target, environment: "prod" },
    }),
  ).rejects.toThrow();
});
test("later review never fills a missing activation check", async () => {
  const early = await issueReleaseReceipt({ ...issue, now: () => before });
  const late = await issueReleaseReceipt({ ...issue, now: () => after });
  const missing = await trace([late]);
  expect(missing.record.release.artifact).toBe("missing-receipt");
  expect(missing.record.preActivation).toBeNull();
  expect(missing.record.retrospective).toHaveLength(1);
  expect((await trace([late, early])).record.release.artifact).toBe("matched");
  await expect(trace([early, early])).rejects.toThrow();
});
test("historical receipts require a separate key, exact receipt and reviewed context", async () => {
  const signed = {
    artifactSha256: sha(artifact),
    commit: target.commit,
    repository: "https://github.com/org/web.git",
    tree: target.tree,
  } as const;
  const data = JSON.stringify(signed);
  const receipt = {
    publicKey: keys().pem,
    signatureOfCompactJson: sign(
      null,
      Buffer.from(data),
      builder.privateKey,
    ).toString("base64"),
    signed,
  } as const;
  const historical = {
    ...issue,
    evidence: { artifact, kind: "historical" as const, receipt },
    policy: {
      ...policy,
      kind: "historical" as const,
      operator: "reviewer",
      reason: "Reviewed test build",
      receiptSha256: sha(data),
    },
  } as const;
  const result = await issueReleaseReceipt(historical);
  expect(
    reviewReleaseReceipt({
      ...review,
      asOf: Date.now(),
      policy: historical.policy,
      receipt: result,
    }).kind,
  ).toBe("historical");
  await Promise.all(
    [
      { operator: "" },
      { reason: " " },
      { receiptSha256: sha("wrong") },
      { builderPublicKey: receipt.publicKey },
    ].map(async (patch) => {
      await expect(
        issueReleaseReceipt({
          ...historical,
          policy: { ...historical.policy, ...patch },
        }),
      ).rejects.toThrow();
    }),
  );
});
