import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  assertCosignVersion,
  COSIGN_VERSION,
  type CommandRunner,
} from "../src";
import { clearAttestHealthLog, createAttestHealthChecks } from "../src/health";
import { attestHealthEvents, recordAttestFailure } from "../src/healthLog";

beforeEach(() => clearAttestHealthLog());
afterEach(() => clearAttestHealthLog());

const run = async () => {
  const [check] = createAttestHealthChecks({ graceMs: 0 });
  if (!check) throw new Error("no check");

  return check.check();
};
const failing = (error: unknown) => async () => {
  throw error;
};
const ATTEMPTS = 3;
const LAST = -1;
const attempt = (runner: CommandRunner) =>
  Promise.all(
    Array.from({ length: ATTEMPTS }, () =>
      assertCosignVersion(runner).catch(() => undefined),
    ),
  );

describe("attest health", () => {
  test("names its check", () => {
    expect(createAttestHealthChecks().map((check) => check.name)).toEqual([
      "attest_cosign",
    ]);
  });

  test("cosign that runs passes", async () => {
    await assertCosignVersion(async () => ({
      stderr: "",
      stdout: JSON.stringify({ gitVersion: COSIGN_VERSION }),
    }));
    expect((await run()).status).toBe("pass");
  });

  test("cosign missing or unable to reach Sigstore fails", async () => {
    await attempt(
      failing(
        Object.assign(new Error("spawn cosign ENOENT"), { code: "ENOENT" }),
      ),
    );
    expect((await run()).status).toBe("fail");
    clearAttestHealthLog();
    await attempt(
      failing(
        new Error(
          "cosign failed: Post https://rekor.sigstore.dev/api/v1/log/entries: dial tcp: connection refused",
        ),
      ),
    );
    expect((await run()).status).toBe("fail");
  });

  test("a killed cosign is a timeout", async () => {
    await attempt(
      failing(
        Object.assign(new Error("Command failed"), {
          killed: true,
          signal: "SIGTERM",
        }),
      ),
    );
    expect(await run()).toMatchObject({
      message: expect.stringContaining("doesn't answer in time"),
      status: "fail",
    });
  });

  test("a verification cosign refuses is a decision", async () => {
    await attempt(failing(new Error("cosign failed: no matching signatures")));
    expect((await run()).status).toBe("pass");
  });

  test("an unparseable response is classified invalid", () => {
    recordAttestFailure(
      "cosign",
      "cosign",
      new Error("invalid JSON response from server"),
    );
    expect(attestHealthEvents("cosign").at(LAST)?.kind).toBe("invalid");
  });
});
