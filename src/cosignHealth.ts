import {
  recordAttestFailure,
  recordAttestProblem,
  recordAttestSuccess,
} from "./healthLog";
import type { CommandResult } from "./index";

/* Sigstore tooling that can't run (not installed, killed by a timeout, the
 * transparency log or certificate authority unreachable) is an outage. A
 * verification that cosign completes and refuses is a decision, and so is
 * attest's own policy rejection. */
const COSIGN_UNREACHABLE =
  /dial tcp|connection refused|connection reset|no such host|i\/o timeout|tls handshake|eai_again|etimedout|econnrefused|enotfound|status code 5\d\d|service unavailable|bad gateway|gateway time-?out/iu;

const field = (error: unknown, name: string) => {
  const value: unknown =
    error !== null && typeof error === "object" && name in error
      ? Reflect.get(error, name)
      : undefined;

  return value;
};

export const recordCosignOutcome = (error: unknown) => {
  if (error === null) {
    recordAttestSuccess("cosign", "cosign");

    return;
  }
  if (error instanceof Error && error.name === "AttestationPolicyError") return;
  if (
    field(error, "killed") === true ||
    typeof field(error, "signal") === "string"
  ) {
    recordAttestProblem("cosign", "cosign", "timeout");

    return;
  }
  const message = error instanceof Error ? error.message : String(error);
  if (field(error, "code") === "ENOENT" || COSIGN_UNREACHABLE.test(message)) {
    recordAttestFailure("cosign", "cosign", error);

    return;
  }
  recordAttestSuccess("cosign", "cosign");
};

/** Run one Sigstore command through the caller's runner, recording it. */
export const runCosign = async (
  runner: (command: readonly string[]) => Promise<CommandResult>,
  command: readonly string[],
) => {
  try {
    const result = await runner(command);
    recordAttestSuccess("cosign", "cosign");

    return result;
  } catch (error) {
    recordCosignOutcome(error);
    throw error;
  }
};
