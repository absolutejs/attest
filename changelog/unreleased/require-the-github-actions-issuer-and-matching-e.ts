import type * as Api from "../../src/index";
import type { Change } from "@absolutejs/changelog";

export const change: Change<typeof Api> = {
  kind: "breaking",
  migration: {
    instruction:
      "Pin the issuer and pass the original matching GitHub refs. See README for Doctor and signed Compliance receipts.",
    manual: true,
  },
  summary:
    "Require the GitHub Actions issuer and matching event and workflow refs.",
  symbols: ["defineGithubWorkflowIdentity"],
};
