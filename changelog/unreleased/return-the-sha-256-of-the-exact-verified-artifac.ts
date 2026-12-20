import type * as Api from "../../src/index";
import type { Change } from "@absolutejs/changelog";

export const change: Change<typeof Api> = {
  kind: "breaking",
  migration: {
    instruction:
      "Include artifactSha256 in stored verification results and fixtures.",
    manual: true,
  },
  summary:
    "Return the SHA-256 of the exact verified artifact with its bundle digest.",
  symbols: ["verifyPortableBlobBundle", "PortableBlobVerification"],
};
