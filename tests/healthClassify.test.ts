import { afterEach, expect, test } from "bun:test";
import {
  clearEgressHealthLog,
  egressHealthEvents,
  recordEgressFailure,
} from "../src/healthLog";

afterEach(() => clearEgressHealthLog());

test("an unparseable response is classified invalid", () => {
  recordEgressFailure(
    "audit",
    "api",
    new Error("invalid JSON response from server"),
  );
  expect(egressHealthEvents("audit").at(-1)?.kind).toBe("invalid");
});
