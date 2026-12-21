import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import {
  createEgressFetch,
  createEgressPolicy,
  type EgressTransport,
} from "../src";
import {
  clearEgressHealthLog,
  createEgressHealthChecks,
  type EgressHealthCheckName,
  type EgressHealthOptions,
} from "../src/health";

beforeEach(() => clearEgressHealthLog());
afterEach(() => clearEgressHealthLog());

const run = async (
  name: EgressHealthCheckName,
  options: EgressHealthOptions = {},
) => {
  const check = createEgressHealthChecks({ graceMs: 0, ...options }).find(
    (entry) => entry.name === name,
  );
  if (!check) throw new Error(`no check ${name}`);
  return check.check();
};

const setup = (
  transport: EgressTransport,
  extra: Partial<Parameters<typeof createEgressFetch>[0]> = {},
  resolver = async () => ["93.184.216.34"],
) =>
  createEgressFetch({
    policy: createEgressPolicy({
      allowedHosts: ["api.example.com"],
      resolver,
    }),
    transport,
    ...extra,
  });

const times = async (count: number, call: () => Promise<unknown>) => {
  for (let index = 0; index < count; index += 1)
    await call().catch(() => undefined);
};

describe("egress health", () => {
  test("names its checks; denials only when asked", () => {
    expect(createEgressHealthChecks().map((check) => check.name)).toEqual([
      "egress_destinations",
      "egress_dns",
      "egress_credentials",
      "egress_audit",
    ]);
    expect(
      createEgressHealthChecks({ denials: true }).map((check) => check.name),
    ).toContain("egress_denials");
  });

  test("a destination answering 5xx fails; one answering fine passes", async () => {
    const ok = setup(async () => new Response("ok"));
    await ok("https://api.example.com/a");
    expect(await run("egress_destinations")).toMatchObject({ status: "pass" });
    clearEgressHealthLog();
    const down = setup(async () => new Response("no", { status: 503 }));
    await times(3, () => down("https://api.example.com/a"));
    expect(await run("egress_destinations")).toMatchObject({
      message: expect.stringContaining("it can't be reached"),
      observed: { failing: ["api.example.com"] },
      status: "fail",
    });
  });

  test("a destination that never answers is a timeout", async () => {
    const hung = setup(() => new Promise<Response>(() => {}), { timeoutMs: 5 });
    await times(3, () => hung("https://api.example.com/a"));
    expect(await run("egress_destinations")).toMatchObject({
      message: expect.stringContaining("doesn't answer in time"),
      status: "fail",
    });
  });

  test("DNS, credentials and the audit sink are judged on their own", async () => {
    const unresolved = setup(
      async () => new Response("ok"),
      {},
      async () => {
        throw Object.assign(new Error("getaddrinfo ENOTFOUND"), {
          code: "ENOTFOUND",
        });
      },
    );
    await times(3, () => unresolved("https://api.example.com/a"));
    expect((await run("egress_dns")).status).toBe("fail");

    const noCredentials = setup(async () => new Response("ok"), {
      credentials: () => {
        throw new Error("vault unreachable: ECONNREFUSED");
      },
    });
    await times(3, () => noCredentials("https://api.example.com/a"));
    expect((await run("egress_credentials")).status).toBe("fail");

    const unaudited = setup(async () => new Response("ok"), {
      audit: () => {
        throw new Error("audit store down: ECONNREFUSED");
      },
    });
    await times(3, () => unaudited("https://api.example.com/a"));
    expect((await run("egress_audit")).status).toBe("fail");
  });

  test("denials count only when asked, and only in a row", async () => {
    const fetcher = setup(async () => new Response("ok"));
    await times(3, () => fetcher("https://elsewhere.example.org/"));
    expect(await run("egress_denials", { denials: true })).toMatchObject({
      observed: { failing: ["elsewhere.example.org"] },
      status: "fail",
    });
    await fetcher("https://api.example.com/a");
    await fetcher("https://elsewhere.example.org/").catch(() => undefined);
    // The allowed host is judged on its own: its call succeeded.
    expect((await run("egress_destinations")).status).toBe("pass");
  });
});
