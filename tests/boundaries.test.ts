import { expect, test } from "bun:test";
import { EventEmitter } from "node:events";
import { request as https } from "node:https";
import {
  createEgressFetch,
  createEgressPolicy,
  createPinnedHttpsTransport,
  EgressDeniedError,
  type EgressTransport,
} from "../src";
import {
  createRedirectPolicy,
  networkAddressBlockReason,
} from "../src/transport";

const site = "https://api.example.org",
  cdn = "https://cdn.example.org";
const allowedHosts = ["api.example.org", "cdn.example.org"];
const resolver = async () => ["8.8.8.8", "1.1.1.1"];
const policy = createEgressPolicy({ allowedHosts, resolver });
const fetcher = (transport: EgressTransport) =>
  createEgressFetch({ policy, transport });
test("settings fail closed and host rules are immutable", async () => {
  const hosts = [...allowedHosts];
  const strict = createEgressPolicy({ allowedHosts: hosts, resolver });
  hosts.push("other.example.org");
  await expect(strict.authorize("https://other.example.org")).rejects.toThrow();
  await expect(
    createEgressPolicy({ allowedHosts: [], resolver }).authorize(site),
  ).rejects.toThrow();
  for (const h of [
    "*",
    "*.com",
    "*.",
    "bad:1234",
    "http://example.org",
    "name/path",
  ])
    expect(() => createEgressPolicy({ allowedHosts: [h], resolver })).toThrow();
  for (const n of [0, -1, NaN, Infinity, 1.5]) {
    expect(() =>
      createEgressPolicy({ allowedHosts, resolver, allowedPorts: [n] }),
    ).toThrow();
    expect(() => createPinnedHttpsTransport({ maxResponseBytes: n })).toThrow();
    expect(() =>
      createEgressFetch({
        policy,
        transport: createPinnedHttpsTransport(),
        timeoutMs: n,
      }),
    ).toThrow();
  }
  for (const value of [cdn + "/", cdn + "/foo", "http://cdn.example.org", "*"])
    expect(() => createRedirectPolicy([value])).toThrow();
  expect(networkAddressBlockReason("2::1")).toBeDefined();
  expect(networkAddressBlockReason("2606:4700:4700::1111")).toBeUndefined();
});
test("origin changes default to denied and writes are never replayed", async () => {
  let calls = 0;
  const send = fetcher(async () => {
    calls++;
    return Response.redirect(cdn, 307);
  });
  await expect(send(site)).rejects.toThrow("Redirect");
  await expect(send(site, { method: "POST", body: "test" })).rejects.toThrow(
    "Redirect",
  );
  await expect(
    fetcher(async () => Response.redirect(site + "/next", 308))(site, {
      method: "POST",
    }),
  ).rejects.toThrow("Redirect");
  expect(calls).toBe(2);
});
test("explicit read redirects drop all supplied headers, never reinject on a return hop", async () => {
  let grants = 0;
  const requests: Request[] = [];
  const send = createEgressFetch({
    policy,
    allowedRedirectOrigins: [cdn, site],
    credentials: (d) => {
      grants++;
      d.url.hostname = "changed.example.org";
      d.resolution.addresses.length = 0;
      return { authorization: "fake" };
    },
    transport: async (r, d) => {
      expect(d.resolution.addresses).toHaveLength(2);
      requests.push(r);
      return requests.length === 1
        ? Response.redirect(cdn, 302)
        : requests.length === 2
          ? Response.redirect(site, 303)
          : new Response(null, { status: 204 });
    },
  });
  const result = await send(site, {
    headers: {
      "x-custom": "private",
      host: "elsewhere",
      "content-length": "22",
    },
  });
  expect(result.body).toBeNull();
  expect(grants).toBe(1);
  expect(requests.map((r) => r.headers.get("x-custom"))).toEqual([
    "private",
    null,
    null,
  ]);
  expect(requests.map((r) => r.headers.get("authorization"))).toEqual([
    "fake",
    null,
    null,
  ]);
  expect(requests[0]?.headers.has("host")).toBeFalse();
});
test("same origin post can become a clean read, HEAD and 304 stay bodyless", async () => {
  let hops = 0;
  const res = await fetcher(async (r) => {
    if (!hops++) return Response.redirect(site + "/next", 303);
    expect(r.method).toBe("GET");
    expect(r.body).toBeNull();
    expect(r.headers.has("content-type")).toBeFalse();
    return new Response(null, { status: 304 });
  })(site, { method: "POST", body: "private" });
  expect(res.status).toBe(304);
  const head = await fetcher(
    async () =>
      new Response(null, { headers: { "content-length": "99999999" } }),
  )(site, { method: "HEAD" });
  expect(head.body).toBeNull();
});
test("deadlines cover late resolvers, caller cancellation and stalled response streams", async () => {
  let calls = 0;
  const send = createEgressFetch({
    policy: createEgressPolicy({
      allowedHosts,
      resolver: async () => {
        await Bun.sleep(45);
        return resolver();
      },
    }),
    transport: async () => {
      calls++;
      return new Response();
    },
    timeoutMs: 12,
  });
  await expect(send(site)).rejects.toThrow("deadline");
  await Bun.sleep(60);
  expect(calls).toBe(0);
  let cancelled = false;
  const stalled = createEgressFetch({
    policy,
    timeoutMs: 20,
    transport: async () =>
      new Response(
        new ReadableStream({
          cancel() {
            cancelled = true;
          },
        }),
      ),
  });
  await expect(stalled(site)).rejects.toThrow("deadline");
  expect(cancelled).toBeTrue();
  await expect(
    stalled(site, { signal: AbortSignal.abort(new Error("private")) }),
  ).rejects.toThrow("aborted");
});
test("limits stop streaming early and before dispatch", async () => {
  let cancelled = false,
    calls = 0;
  const send = createEgressFetch({
    policy,
    maxResponseBytes: 3,
    maxRequestBytes: 3,
    transport: async () => {
      calls++;
      return new Response(
        new ReadableStream({
          start(c) {
            c.enqueue(new Uint8Array(4));
          },
          cancel() {
            cancelled = true;
          },
        }),
      );
    },
  });
  await expect(send(site, { method: "POST", body: "long" })).rejects.toThrow(
    "Request exceeds",
  );
  expect(calls).toBe(0);
  await expect(send(site)).rejects.toThrow("Response exceeds");
  expect(cancelled).toBeTrue();
});
test("audit and thrown errors omit raw paths, credentials and upstream messages", async () => {
  const events: unknown[] = [];
  const send = createEgressFetch({
    policy,
    audit: (e) => {
      events.push(e);
    },
    transport: async () => {
      throw new EgressDeniedError("private");
    },
  });
  await expect(send(site + "/private?key=private")).rejects.toThrow(
    "unconfirmed",
  );
  expect(JSON.stringify(events)).not.toContain("private");
  expect(events).toHaveLength(2);
});
for (const method of ["GET", "HEAD", "POST"])
  test(method + " retries only read connection refusals", async () => {
    for (const code of [
      "ECONNREFUSED",
      "ECONNRESET",
      "ERR_RESPONSE_BODY_TOO_LARGE",
      "ERR_TLS_CERT_ALTNAME_INVALID",
    ]) {
      let calls = 0;
      const fake = (() => {
        calls++;
        const out = new EventEmitter() as EventEmitter & { end: () => void };
        out.end = () =>
          queueMicrotask(() =>
            out.emit("error", Object.assign(Error("private"), { code })),
          );
        return out;
      }) as unknown as typeof https;
      await expect(
        fetcher(createPinnedHttpsTransport({ request: fake }))(site, {
          method,
        }),
      ).rejects.toBeInstanceOf(EgressDeniedError);
      expect(calls).toBe(method !== "POST" && code === "ECONNREFUSED" ? 2 : 1);
    }
  });
