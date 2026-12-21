import {
  createHash,
  createPublicKey,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  traceRelease,
  type ReleaseInput,
  type ReviewSource,
} from "@absolutejs/compliance/soc2";
import {
  AttestationPolicyError,
  assertCosignVersion,
  createImageVerificationCommands,
  defineGithubWorkflowIdentity,
  executeCommandPlan,
  verifyPortableBlobBundle,
  COSIGN_VERSION,
  type GithubWorkflowIdentity,
  type CommandRunner,
} from "./index";
import { recordCosignOutcome } from "./cosignHealth";

export type ReleaseTarget = Pick<
  ReleaseInput,
  "organization" | "system" | "environment" | "repository" | "commit" | "id"
> & {
  binarySha256: string;
  tree: string;
  configurationSha256: string;
  toolchainSha256: string;
};
export type ReleasePolicy =
  | { kind: "file"; identity: GithubWorkflowIdentity }
  | {
      kind: "image";
      identity: GithubWorkflowIdentity;
      imageReference: string;
    }
  | { kind: "local"; builderPublicKey: string }
  | {
      kind: "historical";
      builderPublicKey: string;
      operator: string;
      reason: string;
      receiptSha256: string;
    };

export type HistoricalReceipt = {
  signed: {
    repository: string;
    commit: string;
    tree: string;
    artifactSha256: string;
  };
  signatureOfCompactJson: string;
};
export type ArtifactEvidence =
  | { kind: "file"; artifact: Uint8Array; bundle: unknown }
  | { kind: "image" }
  | { kind: "local"; artifact: Uint8Array; signature: string }
  | { kind: "historical"; artifact: Uint8Array; receipt: HistoricalReceipt };
export type VerificationReceipt = {
  schema: "absolutejs.verification.v1";
  binding: string;
  evidenceSha256: string;
  verifiedAt: number;
  signature: string;
};
const reject = () => {
  throw new AttestationPolicyError(
    "Release evidence does not match the trusted policy",
  );
};
const sha = (value: string | Uint8Array) =>
  createHash("sha256").update(value).digest("hex");
const digest = (value: unknown) =>
  typeof value === "string" && /^[a-f0-9]{64}$/u.test(value);
const revision = (value: unknown) =>
  typeof value === "string" && /^[a-f0-9]{40}$/u.test(value);
const identifier = (value: unknown) =>
  typeof value === "string" &&
  /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/u.test(value);
const time = (value: number) => Number.isSafeInteger(value) && value > 0;
const targetHash = (target: ReleaseTarget) => {
  const {
    organization,
    system,
    environment,
    repository,
    commit,
    id,
    tree,
    binarySha256,
    configurationSha256,
    toolchainSha256,
  } = target;
  if (
    ![organization, system, environment, id].every(identifier) ||
    typeof repository !== "string" ||
    !/^[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/u.test(repository) ||
    !revision(commit) ||
    !revision(tree) ||
    ![binarySha256, configurationSha256, toolchainSha256].every(digest)
  )
    reject();

  return sha(
    JSON.stringify([
      organization,
      system,
      environment,
      repository,
      commit,
      id,
      tree,
      binarySha256,
      configurationSha256,
      toolchainSha256,
    ]),
  );
};
const fingerprint = (key: KeyObject) => {
  if (key.asymmetricKeyType !== "ed25519" || key.type !== "public") reject();

  return sha(key.export({ format: "der", type: "spki" }));
};
const publicPin = (pem: string) => {
  if (typeof pem !== "string" || !pem.startsWith("-----BEGIN PUBLIC KEY-----"))
    reject();
  const key = createPublicKey(pem);
  fingerprint(key);

  return key;
};
const verifySignature = (
  key: KeyObject,
  content: string,
  signature: string,
) => {
  if (
    typeof signature !== "string" ||
    !/^[A-Za-z0-9+/]{86}==$/u.test(signature)
  )
    reject();
  const bytes = Buffer.from(signature, "base64");
  if (
    bytes.toString("base64") !== signature ||
    !verify(null, Buffer.from(content), key, bytes)
  )
    reject();
};
const signatureFor = (key: KeyObject, payload: string) => {
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") reject();

  return sign(null, Buffer.from(payload), key).toString("base64");
};
const policyBinding = (
  target: ReleaseTarget,
  policy: ReleasePolicy,
  host: KeyObject,
) => {
  const scope = targetHash(target);
  const verifier = fingerprint(host);
  if (policy.kind === "file" || policy.kind === "image") {
    const identity = defineGithubWorkflowIdentity(policy.identity);
    if (
      identity.repository !== target.repository ||
      identity.sha !== target.commit
    )
      reject();
    if (policy.kind === "image") {
      createImageVerificationCommands(policy);
      if (!policy.imageReference.endsWith(`@sha256:${target.binarySha256}`))
        reject();
    }

    return sha(
      JSON.stringify([
        scope,
        verifier,
        policy.kind,
        COSIGN_VERSION,
        identity,
        policy.kind === "image" ? policy.imageReference : null,
      ]),
    );
  }
  if (policy.kind !== "local" && policy.kind !== "historical") reject();
  const builder = fingerprint(publicPin(policy.builderPublicKey));
  if (builder === verifier) reject();
  if (policy.kind === "historical") {
    if (
      !identifier(policy.operator) ||
      typeof policy.reason !== "string" ||
      !policy.reason.trim() ||
      !digest(policy.receiptSha256)
    )
      reject();

    return sha(
      JSON.stringify([
        scope,
        verifier,
        policy.kind,
        builder,
        policy.operator,
        policy.reason,
        policy.receiptSha256,
      ]),
    );
  }

  return sha(JSON.stringify([scope, verifier, policy.kind, builder]));
};
const localPayload = (target: ReleaseTarget) =>
  `absolutejs.local.v1:${targetHash(target)}`;
export const signLocalBuild = (
  target: ReleaseTarget,
  artifact: Uint8Array,
  builderKey: KeyObject,
) => {
  if (
    !(artifact instanceof Uint8Array) ||
    sha(artifact) !== target.binarySha256
  )
    reject();

  return signatureFor(builderKey, localPayload(target));
};
const execute = promisify(execFile);
const MAX_OUTPUT = 8388608;
const TIMEOUT = 120000;
const cosign: CommandRunner = async (command) => {
  const [program, ...args] = command;
  if (program !== "cosign") return reject();
  try {
    // Success is recorded by runCosign, which every caller goes through.
    return await execute("cosign", args, {
      maxBuffer: MAX_OUTPUT,
      timeout: TIMEOUT,
    });
  } catch (error) {
    // Still a rejection (fail closed), but health tells an outage from a refusal.
    recordCosignOutcome(error);

    return reject();
  }
};
const verifyEvidence = async (
  target: ReleaseTarget,
  policy: ReleasePolicy,
  evidence: ArtifactEvidence,
) => {
  if (policy.kind === "file" && evidence.kind === "file") {
    const verified = await verifyPortableBlobBundle({
      artifact: evidence.artifact,
      bundle: evidence.bundle,
      identity: policy.identity,
      runner: cosign,
    });
    if (verified.artifactSha256 !== target.binarySha256) reject();

    return verified.bundleSha256;
  }
  if (policy.kind === "image" && evidence.kind === "image") {
    await assertCosignVersion(cosign);
    const outputs = await executeCommandPlan(
      createImageVerificationCommands(policy),
      cosign,
    );

    return sha(JSON.stringify(outputs.map((result) => result.stdout)));
  }
  if (policy.kind === "local" && evidence.kind === "local") {
    if (
      !(evidence.artifact instanceof Uint8Array) ||
      sha(evidence.artifact) !== target.binarySha256
    )
      reject();
    verifySignature(
      publicPin(policy.builderPublicKey),
      localPayload(target),
      evidence.signature,
    );

    return sha(evidence.signature);
  }
  if (policy.kind === "historical" && evidence.kind === "historical") {
    const { signed, signatureOfCompactJson } = structuredClone(
      evidence.receipt,
    );
    const content = JSON.stringify(signed);
    if (
      !(evidence.artifact instanceof Uint8Array) ||
      sha(evidence.artifact) !== target.binarySha256 ||
      signed.commit !== target.commit ||
      signed.tree !== target.tree ||
      signed.artifactSha256 !== target.binarySha256 ||
      signed.repository !== `https://github.com/${target.repository}.git` ||
      sha(content) !== policy.receiptSha256
    )
      reject();
    verifySignature(
      publicPin(policy.builderPublicKey),
      content,
      signatureOfCompactJson,
    );

    return policy.receiptSha256;
  }

  return reject();
};
const schema = "absolutejs.verification.v1";
const receiptPayload = (value: Omit<VerificationReceipt, "signature">) =>
  JSON.stringify([
    value.schema,
    value.binding,
    value.evidenceSha256,
    value.verifiedAt,
  ]);
export const issueReleaseReceipt = async (input: {
  target: ReleaseTarget;
  policy: ReleasePolicy;
  evidence: ArtifactEvidence;
  verifierKey: KeyObject;
  now?: () => number;
}) => {
  const { verifierKey, evidence, now = Date.now } = input;
  const target = structuredClone(input.target);
  const policy = structuredClone(input.policy);
  const binding = policyBinding(target, policy, createPublicKey(verifierKey));
  const evidenceSha256 = await verifyEvidence(target, policy, evidence);
  const verifiedAt = now();
  if (!time(verifiedAt)) reject();
  const unsigned: Omit<VerificationReceipt, "signature"> = {
    binding,
    evidenceSha256,
    schema,
    verifiedAt,
  };

  return {
    ...unsigned,
    signature: signatureFor(verifierKey, receiptPayload(unsigned)),
  };
};
export const reviewReleaseReceipt = (input: {
  target: ReleaseTarget;
  policy: ReleasePolicy;
  receipt: VerificationReceipt;
  verifierPublicKey: string;
  asOf?: number;
}) => {
  const {
    target,
    policy,
    receipt,
    verifierPublicKey,
    asOf = Date.now(),
  } = structuredClone(input);
  const key = publicPin(verifierPublicKey);
  const binding = policyBinding(target, policy, key);
  if (
    receipt.schema !== schema ||
    binding !== receipt.binding ||
    !digest(receipt.evidenceSha256) ||
    !time(receipt.verifiedAt) ||
    !time(asOf) ||
    receipt.verifiedAt > asOf
  )
    reject();
  const payload = receiptPayload(receipt);
  verifySignature(key, payload, receipt.signature);

  return {
    evidenceSha256: receipt.evidenceSha256,
    id: sha(payload),
    kind: policy.kind,
    verifiedAt: receipt.verifiedAt,
  };
};
export const traceAttestedRelease = async (input: {
  release: Omit<ReleaseInput, "build">;
  target: ReleaseTarget;
  policy: ReleasePolicy;
  verifierPublicKey: string;
  receipts: readonly VerificationReceipt[];
  source: ReviewSource;
  asOf?: number;
}) => {
  const { source, asOf = Date.now() } = input;
  const { release, target, policy, verifierPublicKey, receipts } =
    structuredClone({
      policy: input.policy,
      receipts: input.receipts,
      release: input.release,
      target: input.target,
      verifierPublicKey: input.verifierPublicKey,
    });
  if (
    release.id !== target.id ||
    release.repository !== target.repository ||
    release.commit !== target.commit ||
    release.binarySha256 !== target.binarySha256 ||
    release.organization !== target.organization ||
    release.system !== target.system ||
    release.environment !== target.environment
  )
    reject();
  policyBinding(target, policy, publicPin(verifierPublicKey));
  const verified = receipts
    .map((receipt) =>
      reviewReleaseReceipt({
        asOf,
        policy,
        receipt,
        target,
        verifierPublicKey,
      }),
    )
    .sort(
      (left, right) =>
        left.verifiedAt - right.verifiedAt || left.id.localeCompare(right.id),
    );
  if (new Set(verified.map((item) => item.id)).size !== verified.length)
    reject();
  const prior = verified.find((item) => item.verifiedAt <= release.activatedAt);
  const retrospective = verified.filter(
    (item) => item.verifiedAt > release.activatedAt,
  );
  const build: ReleaseInput["build"] = prior
    ? {
        binarySha256: target.binarySha256,
        commit: target.commit,
        environment: target.environment,
        id: prior.id,
        organization: target.organization,
        repository: target.repository,
        source:
          policy.kind === "file" || policy.kind === "image"
            ? "ci"
            : "signed-local",
        system: target.system,
        verification: "verified",
        verifiedAt: prior.verifiedAt,
      }
    : null;
  const trace = await traceRelease({ ...release, build }, source, asOf);
  const record: {
    preActivation: NonNullable<typeof prior> | null;
    retrospective: typeof retrospective;
    release: typeof trace.record;
    schema: string;
  } = {
    preActivation: prior ?? null,
    release: trace.record,
    retrospective,
    schema: "absolutejs.attested-release.v1",
  };
  const json = `${JSON.stringify(record)}\n`;

  return { json, record, sha256: sha(json) };
};
