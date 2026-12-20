import { defineManifest } from "@absolutejs/manifest";
import { Type } from "typebox";

export const manifest = defineManifest<Record<string, never>>()({
  contract: 2,
  identity: {
    accent: "#8b5cf6",
    category: "security",
    description:
      "Keyless Sigstore policy, SLSA provenance, OCI image attestations, signed blob bundles, exact GitHub Actions identity verification, and optional signed release receipts for Compliance.",
    docsUrl: "https://github.com/absolutejs/attest",
    name: "@absolutejs/attest",
    tagline: "Prove exactly what built every release.",
  },
  integration: {
    description:
      "Hosts provide their repository, workflow, ref, source revision, image references, and release paths. Use @absolutejs/attest/compliance for pinned local builds and retrospective review. Run Doctor with --attest for static checks.",
    mode: "code-first",
  },
  settings: Type.Object({}),
  wiring: [],
});
