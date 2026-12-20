import {
  absent,
  scanCalls,
  unknown as dynamic,
  type ImportedCall,
} from "@absolutejs/doctor/source";
import type { DiagnosticsProvider, Finding } from "@absolutejs/doctor";
import { dirname } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = "@absolutejs/attest";
const rootCalls = new Set([
  "createBlobSigningCommands",
  "createBlobVerificationCommand",
  "createImagePublicationCommands",
  "createImageVerificationCommands",
  "createSlsaProvenancePredicate",
  "defineGithubWorkflowIdentity",
  "githubCertificateIdentity",
  "githubWorkflowIdentityFromEnvironment",
  "verifyPortableBlobBundle",
]);
const integration = new Set([
  "signLocalBuild",
  "issueReleaseReceipt",
  "reviewReleaseReceipt",
  "traceAttestedRelease",
]);
const sameInstallation = (file: string) => {
  try {
    return (
      Bun.resolveSync(`${pkg}/manifest.json`, dirname(file)) ===
      fileURLToPath(new URL("./manifest.json", import.meta.url))
    );
  } catch {
    return false;
  }
};
const inspect = (call: ImportedCall) => {
  const issues = new Set<string>();
  let partial = false;
  const check = (key: string, pattern: RegExp) => {
    const value = call.literal(key);
    if (value === dynamic) partial = true;
    else if (typeof value !== "string" || !pattern.test(value))
      issues.add(`Check ${key}.`);
  };
  const required = (key: string) => {
    const value = call.literal(key);
    if (value === absent || value === null || value === "")
      issues.add(`Supply ${key}.`);
    else if (value === dynamic) partial = true;
  };
  const git = /^[a-f0-9]{40}$/u;
  const digest = /^[a-f0-9]{64}$/u;
  const repo = /^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/u;
  const ref = /^refs\/(heads|tags)\/[^@\s]+$/u;
  const identity = (prefix: string) => {
    check(
      `${prefix}issuer`,
      /^https:\/\/token\.actions\.githubusercontent\.com$/u,
    );
    check(`${prefix}sha`, git);
    check(`${prefix}repository`, repo);
    check(`${prefix}workflowPath`, /^\.github\/workflows\/[^/@]+\.ya?ml$/u);
    check(`${prefix}ref`, ref);
  };
  const image =
    /^[a-z0-9.-]+(?::[0-9]+)?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)+@sha256:[a-f0-9]{64}$/u;
  if (call.invalidOptions) issues.add("Supply an options object.");
  if (call.name === "githubWorkflowIdentityFromEnvironment") {
    check("GITHUB_REPOSITORY", repo);
    check("GITHUB_SHA", git);
    check("GITHUB_REF", ref);
    required("GITHUB_WORKFLOW_REF");
    const workflow = call.literal("GITHUB_WORKFLOW_REF");
    const branch = call.literal("GITHUB_REF");
    if (
      typeof workflow === "string" &&
      typeof branch === "string" &&
      !workflow.endsWith(`@${branch}`)
    )
      issues.add("Workflow and event refs must match.");
  } else if (integration.has(call.name)) {
    const prefix = call.name === "signLocalBuild" ? "" : "target.";
    for (const key of [
      "configurationSha256",
      "toolchainSha256",
      "binarySha256",
    ])
      check(`${prefix}${key}`, digest);
    for (const key of ["commit", "tree"]) check(`${prefix}${key}`, git);
    for (const key of ["organization", "environment", "system", "id"])
      check(`${prefix}${key}`, /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u);
    check(`${prefix}repository`, repo);
    if (prefix) {
      check("policy.kind", /^(file|image|local|historical)$/u);
      const kind = call.literal("policy.kind");
      if (kind === "image" || kind === "file") {
        identity("policy.identity.");
        if (kind === "image") check("policy.imageReference", image);
      } else if (kind === "local" || kind === "historical") {
        required("policy.builderPublicKey");
        if (kind === "historical") {
          required("policy.operator");
          required("policy.reason");
          check("policy.receiptSha256", digest);
        }
      }
      if (call.name === "issueReleaseReceipt") {
        required("verifierKey");
        required("evidence");
      } else {
        required("verifierPublicKey");
        required(call.name === "reviewReleaseReceipt" ? "receipt" : "receipts");
      }
    }
    partial = true;
  } else {
    identity(
      ["defineGithubWorkflowIdentity", "githubCertificateIdentity"].includes(
        call.name,
      )
        ? ""
        : "identity.",
    );
    if (call.name.includes("Image")) check("imageReference", image);
    if (call.name.startsWith("createBlob"))
      check("artifactPath", /^[^-\0][^\0]*$/u);
    if (call.name === "verifyPortableBlobBundle") {
      required("artifact");
      required("bundle");
      required("runner");
      partial = true;
    }
  }
  if (issues.size)
    return { detail: [...issues].join(" "), status: "fail" as const };
  if (partial)
    return {
      detail:
        "Dynamic Attest settings and signatures require runtime verification.",
      status: "skip" as const,
    };

  return {
    detail:
      "Static Attest policy checked. Verify actual artifacts before activation.",
    status: "ok" as const,
  };
};
const LIMIT = 96;
const LABEL_START = -56;
const provider: DiagnosticsProvider = {
  contract: 1,
  check(ctx) {
    const findings: Finding[] = [];
    const scan = scanCalls(
      ctx.root,
      (code) => code.includes(pkg),
      (call, { file, label, id }) => {
        if (
          !(call.from === pkg
            ? rootCalls.has(call.name)
            : call.from === `${pkg}/compliance` && integration.has(call.name))
        )
          return;
        if (findings.length >= LIMIT) return;
        if (sameInstallation(call.importFile ?? file))
          findings.push({
            id,
            label: `${label.slice(LABEL_START)} ${call.name}`,
            ...inspect(call),
          });
        else
          findings.push({
            detail: "Check this installation from its own root.",
            id,
            label: "Attest version",
            status: "skip",
          });
      },
      ctx.signal,
      { followImports: true },
    );
    if (
      scan.truncated ||
      scan.skipped ||
      scan.configIssues ||
      scan.presetWarning ||
      findings.length >= LIMIT
    )
      findings.push({
        detail: "Check source size, syntax and aliases.",
        id: "partial",
        label: "Attest discovery",
        status: "warn",
      });
    if (!findings.length && ctx.scope !== "quick")
      findings.push({
        detail: "No supported calls found.",
        id: "wiring",
        label: "Attest wiring",
        status: "skip",
      });

    return findings;
  },
};
export { provider as default };
