import { createHash } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { runCosign } from "./cosignHealth";

const GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com";
const GITHUB_HOST = "https://github.com";
const IMAGE_NAME_PATTERN =
  /^[a-z0-9.-]+(?::[0-9]+)?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+$/u;
const OCI_PREFIX = "oci://";
const SHA256_PATTERN = /^sha256:[a-f0-9]{64}$/u;
const SOURCE_REVISION_PATTERN = /^[a-f0-9]{40}$/u;
const WORKFLOW_PATH_PATTERN = /^\.github\/workflows\/[^/@]+\.ya?ml$/u;
const GITHUB_REF_PATTERN = /^refs\/(?:heads|tags)\/[^@\s]+$/u;
const REPOSITORY_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const SLSA_PROVENANCE_TYPE = "slsaprovenance1";
const SPDX_TYPE = "spdxjson";
const MAX_PORTABLE_BLOB_BYTES = 16_777_216;
const MAX_SIGSTORE_BUNDLE_BYTES = 1_048_576;

export const COSIGN_VERSION = "v3.1.2";

export type CommandResult = {
  stderr: string;
  stdout: string;
};

export type CommandRunner = (
  command: readonly string[],
) => Promise<CommandResult>;

export type GithubWorkflowIdentity = {
  issuer: string;
  ref: string;
  repository: string;
  sha: string;
  workflowPath: string;
};

export type GithubWorkflowEnvironment = {
  GITHUB_REF?: string;
  GITHUB_REPOSITORY?: string;
  GITHUB_RUN_ID?: string;
  GITHUB_SERVER_URL?: string;
  GITHUB_SHA?: string;
  GITHUB_WORKFLOW_REF?: string;
};

export type SlsaProvenancePredicate = {
  buildDefinition: {
    buildType: string;
    externalParameters: {
      ref: string;
      repository: string;
      workflowPath: string;
    };
    internalParameters: Record<string, never>;
    resolvedDependencies: Array<{
      digest: { gitCommit: string };
      uri: string;
    }>;
  };
  runDetails: {
    builder: { id: string };
    metadata: { invocationId: string };
  };
};

export type ImageAttestationReferences = {
  provenance: string;
  sbom: string;
  signature: string;
};

export type PortableBlobVerification = {
  artifactSha256: string;
  bundleSha256: string;
  identity: GithubWorkflowIdentity;
};

export class AttestationPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AttestationPolicyError";
  }
}

const required = (value: string | undefined, name: string) => {
  const candidate = value?.trim();
  if (!candidate) throw new AttestationPolicyError(`${name} is required`);

  return candidate;
};

const assertMatch = (value: string, pattern: RegExp, description: string) => {
  if (!pattern.test(value))
    throw new AttestationPolicyError(`${description} is invalid`);

  return value;
};

const assertImageReference = (reference: string) => {
  const separator = reference.lastIndexOf("@");
  if (separator <= 0)
    throw new AttestationPolicyError(
      "Image reference must be pinned by digest",
    );
  const name = reference.slice(0, separator);
  const digest = reference.slice(separator + 1);
  if (!IMAGE_NAME_PATTERN.test(name) || !SHA256_PATTERN.test(digest))
    throw new AttestationPolicyError(
      "Image reference must use a canonical registry name and SHA-256 digest",
    );

  return reference;
};

const assertArtifactPath = (artifactPath: string) => {
  const candidate = required(artifactPath, "artifact path");
  if (
    candidate.startsWith("-") ||
    candidate.includes("\0") ||
    candidate.endsWith("/")
  )
    throw new AttestationPolicyError("Artifact path is unsafe");

  return candidate;
};

const verificationArguments = (identity: GithubWorkflowIdentity) => [
  "--certificate-identity",
  githubCertificateIdentity(identity),
  "--certificate-oidc-issuer",
  identity.issuer,
  "--certificate-github-workflow-repository",
  identity.repository,
  "--certificate-github-workflow-ref",
  identity.ref,
  "--certificate-github-workflow-sha",
  identity.sha,
];

export const assertCosignVersion = async (runner: CommandRunner) => {
  const result = await runCosign(runner, ["cosign", "version", "--json"]);
  const parsed: unknown = JSON.parse(result.stdout);
  const version =
    parsed && typeof parsed === "object" && "gitVersion" in parsed
      ? parsed.gitVersion
      : undefined;
  if (version !== COSIGN_VERSION)
    throw new AttestationPolicyError(
      `Cosign ${COSIGN_VERSION} is required; received ${version ?? "unknown"}`,
    );

  return version;
};
export const createBlobSigningCommands = (input: {
  artifactPath: string;
  identity: GithubWorkflowIdentity;
}) => {
  const identity = defineGithubWorkflowIdentity(input.identity);
  const artifactPath = assertArtifactPath(input.artifactPath);
  const bundlePath = sigstoreBundlePath(artifactPath);

  return [
    ["cosign", "sign-blob", "--yes", "--bundle", bundlePath, artifactPath],
    [
      "cosign",
      "verify-blob",
      "--bundle",
      bundlePath,
      ...verificationArguments(identity),
      artifactPath,
    ],
  ];
};
export const createBlobVerificationCommand = (input: {
  artifactPath: string;
  identity: GithubWorkflowIdentity;
}) => [
  "cosign",
  "verify-blob",
  "--bundle",
  sigstoreBundlePath(assertArtifactPath(input.artifactPath)),
  ...verificationArguments(defineGithubWorkflowIdentity(input.identity)),
  assertArtifactPath(input.artifactPath),
];
export const createImagePublicationCommands = (input: {
  identity: GithubWorkflowIdentity;
  imageReference: string;
  provenancePath: string;
  sbomPath: string;
}) => {
  const identity = defineGithubWorkflowIdentity(input.identity);
  const reference = assertImageReference(input.imageReference);
  const provenancePath = assertArtifactPath(input.provenancePath);
  const sbomPath = assertArtifactPath(input.sbomPath);
  const [verifyProvenance, verifySbom, verifySignature] =
    createImageVerificationCommands({
      identity,
      imageReference: reference,
    });

  return [
    [
      "cosign",
      "attest",
      "--yes",
      "--predicate",
      provenancePath,
      "--type",
      SLSA_PROVENANCE_TYPE,
      reference,
    ],
    verifyProvenance,
    [
      "cosign",
      "attest",
      "--yes",
      "--predicate",
      sbomPath,
      "--type",
      SPDX_TYPE,
      reference,
    ],
    verifySbom,
    ["cosign", "sign", "--yes", reference],
    verifySignature,
  ];
};
export const createImageVerificationCommands = (input: {
  identity: GithubWorkflowIdentity;
  imageReference: string;
}) => {
  const identity = defineGithubWorkflowIdentity(input.identity);
  const reference = assertImageReference(input.imageReference);
  const verify = verificationArguments(identity);

  return [
    [
      "cosign",
      "verify-attestation",
      ...verify,
      "--type",
      SLSA_PROVENANCE_TYPE,
      reference,
    ],
    ["cosign", "verify-attestation", ...verify, "--type", SPDX_TYPE, reference],
    ["cosign", "verify", ...verify, reference],
  ] as const;
};
export const createSlsaProvenancePredicate = (input: {
  identity: GithubWorkflowIdentity;
  invocationUrl: string;
}) => {
  const identity = defineGithubWorkflowIdentity(input.identity);
  const invocationUrl = new URL(input.invocationUrl);
  const invocationPrefix = `/${identity.repository}/actions/runs/`;
  const invocationRunId = invocationUrl.pathname.slice(invocationPrefix.length);
  if (
    invocationUrl.protocol !== "https:" ||
    invocationUrl.hostname !== "github.com" ||
    !invocationUrl.pathname.startsWith(invocationPrefix) ||
    !/^[1-9][0-9]*$/u.test(invocationRunId) ||
    invocationUrl.search ||
    invocationUrl.hash
  )
    throw new AttestationPolicyError(
      "Invocation URL must be an HTTPS GitHub URL",
    );

  return {
    buildDefinition: {
      buildType:
        "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
      externalParameters: {
        ref: identity.ref,
        repository: `${GITHUB_HOST}/${identity.repository}`,
        workflowPath: identity.workflowPath,
      },
      internalParameters: {},
      resolvedDependencies: [
        {
          digest: { gitCommit: identity.sha },
          uri: `git+${GITHUB_HOST}/${identity.repository}@${identity.ref}`,
        },
      ],
    },
    runDetails: {
      builder: { id: "https://github.com/actions/runner/github-hosted" },
      metadata: { invocationId: invocationUrl.href },
    },
  } satisfies SlsaProvenancePredicate;
};
const githubIssuer = (value: string) => {
  if (value !== GITHUB_ACTIONS_ISSUER)
    throw new AttestationPolicyError("Expected GitHub Actions issuer");

  return value;
};
export const defineGithubWorkflowIdentity = (
  input: GithubWorkflowIdentity,
): GithubWorkflowIdentity => ({
  issuer: githubIssuer(input.issuer),
  ref: assertMatch(
    required(input.ref, "ref"),
    GITHUB_REF_PATTERN,
    "GitHub ref",
  ),
  repository: assertMatch(
    required(input.repository, "repository"),
    REPOSITORY_PATTERN,
    "GitHub repository",
  ),
  sha: assertMatch(
    required(input.sha, "sha"),
    SOURCE_REVISION_PATTERN,
    "GitHub source revision",
  ),
  workflowPath: assertMatch(
    required(input.workflowPath, "workflowPath"),
    WORKFLOW_PATH_PATTERN,
    "GitHub workflow path",
  ),
});
export const executeCommandPlan = async (
  commands: ReadonlyArray<ReadonlyArray<string>>,
  runner: CommandRunner,
) =>
  commands.reduce(
    async (resultsPromise, command) => [
      ...(await resultsPromise),
      await runCosign(runner, command),
    ],
    Promise.resolve<CommandResult[]>([]),
  );
export const githubCertificateIdentity = (input: GithubWorkflowIdentity) => {
  const identity = defineGithubWorkflowIdentity(input);

  return `${GITHUB_HOST}/${identity.repository}/${identity.workflowPath}@${identity.ref}`;
};
export const githubWorkflowIdentityFromEnvironment = (
  environment: GithubWorkflowEnvironment,
) => {
  const repository = required(
    environment.GITHUB_REPOSITORY,
    "GITHUB_REPOSITORY",
  );
  const workflowReference = required(
    environment.GITHUB_WORKFLOW_REF,
    "GITHUB_WORKFLOW_REF",
  );
  const prefix = `${repository}/`;
  const separator = workflowReference.lastIndexOf("@");
  if (
    !workflowReference.startsWith(prefix) ||
    separator <= prefix.length ||
    workflowReference.slice(separator + 1) !== environment.GITHUB_REF
  )
    throw new AttestationPolicyError("GITHUB_WORKFLOW_REF is invalid");

  return defineGithubWorkflowIdentity({
    issuer: GITHUB_ACTIONS_ISSUER,
    ref: required(environment.GITHUB_REF, "GITHUB_REF"),
    repository,
    sha: required(environment.GITHUB_SHA, "GITHUB_SHA"),
    workflowPath: workflowReference.slice(prefix.length, separator),
  });
};
export const imageAttestationReferences = (
  imageReference: string,
): ImageAttestationReferences => {
  const reference = assertImageReference(imageReference);

  return {
    provenance: `${OCI_PREFIX}${reference}#${SLSA_PROVENANCE_TYPE}`,
    sbom: `${OCI_PREFIX}${reference}#${SPDX_TYPE}`,
    signature: `${OCI_PREFIX}${reference}#signature`,
  };
};
export const sigstoreBundlePath = (artifactPath: string) =>
  `${assertArtifactPath(artifactPath)}.sigstore.json`;
/* Signing the same payload for the same digest with the same key yields the
   same entry, and the transparency log refuses a second copy (HTTP 409, "an
   equivalent entry already exists"). A release that reuses an unchanged
   image re-attests it, so two such releases in a row failed although the
   attestation was already published (PAAS, 2026-10-17). A sign or attest that
   fails only that way is already done; the verification that follows every
   one in a command plan still has to find it, for this digest and identity. */
const EXISTING_LOG_ENTRY =
  /an equivalent entry already exists in the transparency log/u;

const isSigningCommand = (command: readonly string[]) =>
  command[0] === "cosign" &&
  (command[1] === "attest" ||
    command[1] === "sign" ||
    command[1] === "sign-blob" ||
    command[1] === "attest-blob");

export const toleratingExistingLogEntries =
  (
    runner: CommandRunner,
    options: {
      onTolerated?: (command: readonly string[], message: string) => void;
    } = {},
  ) =>
  async (command: readonly string[]) => {
    try {
      return await runCosign(runner, command);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!isSigningCommand(command) || !EXISTING_LOG_ENTRY.test(message))
        throw error;
      options.onTolerated?.(command, message);

      return { stderr: message, stdout: "" };
    }
  };

/* A registry read right after a write can return the manifest from before
   it: cosign keeps every attestation of a digest in one tag, so verifying
   the SBOM just after attaching it found only the provenance, and four
   images failed one PAAS release at once (2026-10-28). Only answers that
   mean "not visible yet" are retried, briefly; a wrong identity, issuer or
   signature still fails at once. */
const NOT_YET_VISIBLE =
  /none of the attestations matched the predicate type|no matching attestations|no signatures found|no matching signatures/u;
const FIRST_VISIBILITY_DELAY_MS = 2_000;
const VISIBILITY_RETRIES = 4;
// 2, 4, 8 and 16 seconds: half a minute in all, then the answer stands.
const VISIBILITY_DELAYS_MS = [...Array(VISIBILITY_RETRIES).keys()].map(
  (retry) => FIRST_VISIBILITY_DELAY_MS * 2 ** retry,
);

const isVerificationCommand = (command: readonly string[]) =>
  command[0] === "cosign" &&
  (command[1] === "verify" || command[1] === "verify-attestation");

type RetryOptions = {
  delaysMs?: readonly number[];
  sleep?: (ms: number) => Promise<unknown>;
};

const retryingWhen =
  (
    runner: CommandRunner,
    passes: (command: readonly string[], message: string) => boolean,
    options: RetryOptions & {
      onRetry?: (command: readonly string[], message: string) => void;
    },
  ) =>
  async (command: readonly string[]) => {
    const delays = options.delaysMs ?? VISIBILITY_DELAYS_MS;
    const sleep = options.sleep ?? Bun.sleep;
    const attempt = async (index: number): Promise<CommandResult> => {
      try {
        return await runCosign(runner, command);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const delay = delays[index];
        if (delay === undefined || !passes(command, message)) throw error;
        options.onRetry?.(command, message);
        await sleep(delay);

        return attempt(index + 1);
      }
    };

    return attempt(0);
  };

export const retryingVerification = (
  runner: CommandRunner,
  options: {
    delaysMs?: readonly number[];
    sleep?: (ms: number) => Promise<unknown>;
  } = {},
) =>
  retryingWhen(
    runner,
    (command, message) =>
      isVerificationCommand(command) && NOT_YET_VISIBLE.test(message),
    options,
  );

/* The same lag on a write: a registry can refuse a manifest because it does
   not yet see the blob cosign uploaded a moment before (MANIFEST_BLOB_UNKNOWN).
   It failed two PAAS release builds in a row, on different images
   (2026-12-31). Nothing was attached, so the command runs again and signs with
   fresh keys. A refused login or a wrong reference still fails at once. */
const BLOB_NOT_YET_VISIBLE = /MANIFEST_BLOB_UNKNOWN/u;

export const retryingUploads = (
  runner: CommandRunner,
  options: RetryOptions & {
    onRetry?: (command: readonly string[], message: string) => void;
  } = {},
) =>
  retryingWhen(
    runner,
    (command, message) =>
      isSigningCommand(command) && BLOB_NOT_YET_VISIBLE.test(message),
    options,
  );

/* Waiting does not help when the attestation never reached the registry: on
   2026-10-29 a PAAS release attested an image's SBOM, the transparency log
   holds no entry for it, nothing was attached, and the verification after it
   found only the provenance for over a minute. When a verification still
   cannot see what the signing command just before it made, that command runs
   again, with fresh ephemeral keys, and the verification follows it again. A
   duplicate attestation is harmless; verification accepts any matching one. */
const RESIGN_ATTEMPTS = 2;
const MAX_RESIGNS = 10;

export const executeSigningPlan = async (
  commands: ReadonlyArray<ReadonlyArray<string>>,
  runner: CommandRunner,
  options: {
    onResign?: (command: readonly string[], message: string) => void;
    resignAttempts?: number;
  } = {},
) => {
  const resignAttempts = options.resignAttempts ?? RESIGN_ATTEMPTS;
  if (
    !Number.isSafeInteger(resignAttempts) ||
    resignAttempts < 0 ||
    resignAttempts > MAX_RESIGNS
  )
    throw new AttestationPolicyError("Invalid signing retry limit");
  const verify = async (
    verification: readonly string[],
    signing: readonly string[] | undefined,
    remaining: number,
  ): Promise<CommandResult> => {
    try {
      return await runCosign(runner, verification);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (
        !signing ||
        !isSigningCommand(signing) ||
        !NOT_YET_VISIBLE.test(message) ||
        remaining === 0
      )
        throw error;
      options.onResign?.(signing, message);
      await runCosign(runner, signing);

      return verify(verification, signing, remaining - 1);
    }
  };

  return commands.reduce(
    async (resultsPromise, command, index) => [
      ...(await resultsPromise),
      isVerificationCommand(command)
        ? await verify(command, commands[index - 1], resignAttempts)
        : await runCosign(runner, command),
    ],
    Promise.resolve<CommandResult[]>([]),
  );
};

export const verifyPortableBlobBundle = async (input: {
  artifact: string | Uint8Array;
  bundle: unknown;
  identity: GithubWorkflowIdentity;
  runner: CommandRunner;
}) => {
  const identity = defineGithubWorkflowIdentity(input.identity);
  const supplied =
    typeof input.artifact === "string"
      ? new TextEncoder().encode(input.artifact)
      : input.artifact;
  if (
    !(supplied instanceof Uint8Array) ||
    supplied.byteLength === 0 ||
    supplied.byteLength > MAX_PORTABLE_BLOB_BYTES
  )
    throw new AttestationPolicyError("Portable blob size is invalid");
  if (
    typeof input.bundle !== "object" ||
    input.bundle === null ||
    Array.isArray(input.bundle)
  )
    throw new AttestationPolicyError("Sigstore bundle is invalid");
  let bundleJson: string;
  try {
    bundleJson = JSON.stringify(input.bundle);
  } catch {
    throw new AttestationPolicyError("Sigstore bundle is invalid");
  }
  const bundleBytes = new TextEncoder().encode(bundleJson);
  if (!bundleJson || bundleBytes.byteLength > MAX_SIGSTORE_BUNDLE_BYTES)
    throw new AttestationPolicyError("Sigstore bundle size is invalid");
  const artifact = Uint8Array.from(supplied);
  const root = await mkdtemp(path.join(tmpdir(), "absolute-attest-blob-"));
  const artifactPath = path.join(root, "artifact");
  try {
    await writeFile(artifactPath, artifact, { mode: 0o600 });
    await writeFile(sigstoreBundlePath(artifactPath), bundleBytes, {
      mode: 0o600,
    });
    await assertCosignVersion(input.runner);
    await executeCommandPlan(
      [createBlobVerificationCommand({ artifactPath, identity })],
      input.runner,
    );

    return {
      artifactSha256: createHash("sha256").update(artifact).digest("hex"),
      bundleSha256: createHash("sha256").update(bundleBytes).digest("hex"),
      identity,
    };
  } finally {
    await rm(root, { force: true, recursive: true });
  }
};
export const writeSlsaProvenancePredicate = async (
  outputPath: string,
  input: Parameters<typeof createSlsaProvenancePredicate>[0],
) => {
  const predicate = createSlsaProvenancePredicate(input);
  await mkdir(path.dirname(outputPath), { recursive: true });
  await writeFile(outputPath, `${JSON.stringify(predicate, null, 2)}\n`);

  return predicate;
};
