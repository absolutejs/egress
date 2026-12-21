import { isIP } from "node:net";
import {
  recordEgressFailure,
  recordEgressProblem,
  recordEgressSuccess,
} from "./healthLog";
import {
  createRedirectPolicy,
  isPublicNetworkAddress,
  pinnedPublicRequest,
} from "./transport";
export type EgressResolution = {
  addresses: string[];
  hostname: string;
  resolvedAt: number;
};
export type EgressDecision = {
  resolution: EgressResolution;
  rule: string;
  url: URL;
};
export type EgressAuditEvent = {
  bytes?: number;
  method: string;
  reason?: string;
  status?: number;
  type: "allowed" | "blocked" | "completed";
  url: string;
};
export type EgressTransport = (
  request: Request,
  decision: EgressDecision,
  limits?: { maxResponseBytes: number },
) => Promise<Response>;
export type EgressResolver = (hostname: string) => Promise<string[]>;
export type EgressCredentialProvider = (
  decision: EgressDecision,
) =>
  | Promise<Record<string, string> | undefined>
  | Record<string, string>
  | undefined;

export const resolvePublicDns: EgressResolver = async (hostname) =>
  (await lookup(hostname, { all: true, verbatim: true })).map(
    ({ address }) => address,
  );

export class EgressDeniedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EgressDeniedError";
  }
}

export const isPrivateNetworkAddress = (address: string) =>
  !isPublicNetworkAddress(address);

// Messages emitted by configured callbacks are untrusted, including errors
// constructed with the public error class.
class Denial extends EgressDeniedError {}
const hostRule = (rule: string) => {
  if (typeof rule !== "string") throw new Denial("Invalid host rule");
  const wildcard = rule.startsWith("*.");
  const host = (wildcard ? rule.slice(2) : rule).toLowerCase();
  if (
    !host ||
    host.length > 253 ||
    host.endsWith(".") ||
    (!isIP(host) &&
      !host
        .split(".")
        .every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s))) ||
    (wildcard && (!host.includes(".") || isIP(host))) ||
    !URL.canParse("https://" + host) ||
    new URL("https://" + host).hostname !== host
  )
    throw new Denial("Invalid host rule");
  return rule.toLowerCase();
};
const matchesHost = (hostname: string, rule: string) =>
  rule.startsWith("*.") ? hostname.endsWith(rule.slice(1)) : hostname === rule;
export const createEgressPolicy = ({
  allowedHosts,
  allowedMethods = ["GET", "HEAD", "POST"],
  allowedPorts = [443],
  now = Date.now,
  resolver,
}: {
  allowedHosts: string[];
  allowedMethods?: string[];
  allowedPorts?: number[];
  now?: () => number;
  resolver: EgressResolver;
}) => {
  if (
    !Array.isArray(allowedHosts) ||
    !Array.isArray(allowedMethods) ||
    !Array.isArray(allowedPorts) ||
    typeof resolver !== "function" ||
    typeof now !== "function"
  )
    throw new Denial("Invalid policy settings");
  const rules = Array.from(allowedHosts, hostRule);
  const ports = new Set(
    Array.from(allowedPorts, (p) => positive(p, "port", 1, 65535)),
  );
  const methods = new Set(
    Array.from(allowedMethods, (m) => {
      if (
        typeof m !== "string" ||
        !/^[A-Z]+$/.test(m) ||
        ["CONNECT", "TRACE", "TRACK"].includes(m)
      )
        throw new Denial("Invalid method");
      return m;
    }),
  );
  return {
    authorize: async (
      input: string | URL,
      method = "GET",
    ): Promise<EgressDecision> => {
      if (!URL.canParse(input)) throw new Denial("Invalid URL");
      const url = new URL(input);
      if (url.protocol !== "https:")
        throw new Denial("Only HTTPS egress is allowed");
      if (url.username || url.password)
        throw new Denial("URL credentials are forbidden");
      if (!methods.has(method.toUpperCase()))
        throw new Denial("HTTP method is not allowed");
      if (!ports.has(Number(url.port || 443)))
        throw new Denial("Destination port is not allowed");
      const hostname = url.hostname;
      const rule = rules.find((r) => matchesHost(hostname, r));
      if (!rule) {
        recordEgressProblem("policy", hostname, "rejected");
        throw new Denial("Destination host is not allowlisted");
      }
      const literal = hostname.replace(/^\[|\]$/gu, "");
      let addresses: string[];
      try {
        const resolved = isIP(literal) ? [literal] : await resolver(hostname);
        if (
          !Array.isArray(resolved) ||
          !resolved.length ||
          resolved.length > 128
        )
          throw Error();
        addresses = Array.from(new Set(resolved));
        if (!isIP(literal)) recordEgressSuccess("dns", hostname);
      } catch (error) {
        recordEgressFailure("dns", hostname, error ?? "did not resolve");
        throw new Denial("Destination did not resolve");
      }
      if (
        addresses.some(
          (a) =>
            typeof a !== "string" || !isIP(a) || isPrivateNetworkAddress(a),
        )
      ) {
        recordEgressProblem("policy", hostname, "rejected");
        throw new Denial(
          "Private, local, or reserved network destination blocked",
        );
      }
      recordEgressSuccess("policy", hostname);
      url.hash = "";
      return {
        resolution: { addresses, hostname, resolvedAt: now() },
        rule,
        url,
      };
    },
  };
};
const positive = (
  n: number,
  label: string,
  min = 1,
  max = Number.MAX_SAFE_INTEGER,
) => {
  if (!Number.isSafeInteger(n) || n < min || n > max)
    throw new Denial("Invalid " + label);
  return n;
};
const limit = 10 * 1024 * 1024;
function cleanHeaders(input: HeadersInit | undefined, credential = false) {
  const h = new Headers(input);
  for (const key of [
    "host",
    "proxy-authorization",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "trailer",
    "te",
    "keep-alive",
    "proxy-connection",
    "expect",
    "forwarded",
    "x-forwarded-host",
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
  ]) {
    if (credential && h.has(key)) throw new Denial("Invalid credential header");
    h.delete(key);
  }
  if (!credential)
    for (const key of ["authorization", "cookie", "cookie2", "x-api-key"])
      h.delete(key);
  return h;
}
function discard(body: ReadableStream<Uint8Array> | null) {
  if (body && !body.locked) void body.cancel().catch(() => {});
}
async function bounded(
  body: ReadableStream<Uint8Array> | null,
  max: number,
  signal: AbortSignal,
  label: string,
) {
  if (!body) return null;
  const reader = body.getReader();
  const chunks: Buffer[] = [];
  let size = 0;
  const cancel = () => {
    void reader.cancel().catch(() => {});
  };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    while (true) {
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      signal.throwIfAborted();
      if (done) break;
      size += value.byteLength;
      if (size > max) {
        cancel();
        throw new Denial(label + " exceeds byte limit");
      }
      if (value.byteLength) chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks, size);
  } finally {
    signal.removeEventListener("abort", cancel);
    reader.releaseLock();
  }
}

export const createEgressFetch = ({
  audit,
  credentials,
  maxRedirects = 3,
  maxResponseBytes = limit,
  maxRequestBytes = limit,
  timeoutMs = 30000,
  allowedRedirectOrigins = [],
  policy,
  transport,
}: {
  audit?: (event: EgressAuditEvent) => void | Promise<void>;
  credentials?: EgressCredentialProvider;
  maxRedirects?: number;
  maxResponseBytes?: number;
  maxRequestBytes?: number;
  timeoutMs?: number;
  allowedRedirectOrigins?: string[];
  policy: ReturnType<typeof createEgressPolicy>;
  transport: EgressTransport;
}) => {
  positive(maxRedirects, "redirect limit", 0, 20);
  positive(maxResponseBytes, "response byte limit");
  positive(maxRequestBytes, "request byte limit");
  positive(timeoutMs, "timeout", 1, 2147483647);
  if (
    !Array.isArray(allowedRedirectOrigins) ||
    typeof policy?.authorize !== "function" ||
    typeof transport !== "function" ||
    transport === globalThis.fetch ||
    (audit !== undefined && typeof audit !== "function") ||
    (credentials !== undefined && typeof credentials !== "function")
  )
    throw new Denial("Invalid egress configuration");
  const redirectPolicy = createRedirectPolicy(allowedRedirectOrigins);
  return async (input: string | URL, init: RequestInit = {}) => {
    const controller = new AbortController();
    const signal = controller.signal;
    const caller = init.signal;

    const initialBody = init.body;
    const abort = () => controller.abort(new Denial("Request aborted"));
    if (caller?.aborted) abort();
    else caller?.addEventListener("abort", abort, { once: true });
    let deadline = false;
    const timer = setTimeout(() => {
      deadline = true;
      controller.abort(new Denial("Egress deadline exceeded"));
    }, timeoutMs);
    let origin = "",
      method = "",
      dispatched = false;
    /* What the request is waiting on, for health: a deadline that fires
     * while a destination or the credential provider is answering is theirs. */
    let waitingOn: "credentials" | "destinations" | null = null;
    let host = "";
    const emit = async (event: EgressAuditEvent) => {
      if (!audit) return;
      try {
        await audit(event);
        recordEgressSuccess("audit", "sink");
      } catch (error) {
        recordEgressFailure("audit", "sink", error);
        throw new Denial(
          dispatched
            ? "Egress delivery unconfirmed after audit failure"
            : "Egress audit failed",
        );
      }
    };
    const run = async () => {
      signal.throwIfAborted();
      let current = new URL(input);
      let crossed = false;
      method = (init.method ?? "GET").toUpperCase();
      let headers = cleanHeaders(init.headers);
      let body: Buffer | null = null;
      for (let hop = 0; ; hop++) {
        signal.throwIfAborted();
        origin = current.origin;
        host = current.hostname;
        const decision = await policy.authorize(current, method);
        if (
          decision.url.origin !== origin ||
          decision.url.protocol !== "https:" ||
          decision.url.username ||
          decision.url.password
        )
          throw new Denial("Invalid authorized origin");
        signal.throwIfAborted();
        if (hop === 0 && initialBody != null) {
          const source = new Request(current, {
            method,
            body: initialBody,
            headers,
            signal,
          });
          headers = source.headers;
          body = await bounded(source.body, maxRequestBytes, signal, "Request");
        }
        const scoped = new Headers(headers);
        if (credentials && !crossed) {
          signal.throwIfAborted();
          waitingOn = "credentials";
          let supplied: Awaited<ReturnType<EgressCredentialProvider>>;
          try {
            supplied = await credentials({
              ...decision,
              url: new URL(decision.url),
              resolution: {
                ...decision.resolution,
                addresses: [...decision.resolution.addresses],
              },
            });
          } catch (error) {
            if (!signal.aborted)
              recordEgressFailure("credentials", host, error);
            throw error;
          }
          waitingOn = null;
          recordEgressSuccess("credentials", host);
          cleanHeaders(supplied, true).forEach((v, k) => scoped.set(k, v));
        }
        signal.throwIfAborted();
        const req = new Request(decision.url, {
          method,
          headers: scoped,
          body,
          signal,
          redirect: "manual",
          credentials: "omit",
        });
        await emit({ method, type: "allowed", url: origin });
        signal.throwIfAborted();
        dispatched = true;
        waitingOn = "destinations";
        let response: Response;
        try {
          response = await transport(req, decision, { maxResponseBytes });
        } catch (error) {
          if (!signal.aborted) recordEgressFailure("destinations", host, error);
          throw error;
        }
        waitingOn = null;
        if (response.status >= 500)
          recordEgressProblem("destinations", host, "down");
        else if (response.status === 429)
          recordEgressProblem("destinations", host, "busy");
        else recordEgressSuccess("destinations", host);
        if (
          signal.aborted ||
          response.redirected ||
          response.type === "opaqueredirect"
        ) {
          discard(response.body);
          signal.throwIfAborted();
          throw new Denial("Transport must return manual responses");
        }
        const status = response.status;
        if ([301, 302, 303, 307, 308].includes(status)) {
          discard(response.body);
          const location = response.headers.get("location");
          if (!location) throw new Denial("Redirect response omitted Location");
          if (hop >= maxRedirects) throw new Denial("Redirect limit exceeded");
          const next = new URL(location, decision.url);
          const plan = redirectPolicy(decision.url, next, method, status);
          if (!plan) throw new Denial("Redirect origin or write replay denied");
          method = plan.method;
          body = null;
          if (plan.crossed) {
            crossed = true;
            headers = new Headers();
          } else if (plan.dropBodyHeaders) {
            for (const h of [
              "content-type",
              "content-encoding",
              "content-language",
              "content-location",
            ])
              headers.delete(h);
          }
          current = next;
          continue;
        }
        const empty = method === "HEAD" || [204, 205, 304].includes(status);
        if (empty) discard(response.body);
        if (
          !empty &&
          Number(response.headers.get("content-length")) > maxResponseBytes
        ) {
          discard(response.body);
          throw new Denial("Response exceeds byte limit");
        }
        const bytes = empty
          ? null
          : await bounded(response.body, maxResponseBytes, signal, "Response");
        signal.throwIfAborted();
        const result = new Response(bytes, {
          status,
          headers: response.headers,
          statusText: response.statusText,
        });
        await emit({
          bytes: bytes?.byteLength ?? 0,
          method,
          status,
          type: "completed",
          url: origin,
        });
        return result;
      }
    };
    try {
      const stopped = new Promise<never>((_, reject) => {
        if (signal.aborted) reject(signal.reason);
        else
          signal.addEventListener("abort", () => reject(signal.reason), {
            once: true,
          });
      });
      return await Promise.race([run(), stopped]);
    } catch (e) {
      if (deadline && waitingOn)
        recordEgressProblem(waitingOn, host, "timeout");
      const error = signal.aborted
        ? signal.reason
        : e instanceof Denial
          ? e
          : new Denial(
              dispatched
                ? "Egress delivery unconfirmed"
                : "Egress request denied",
            );
      if (!signal.aborted && audit) {
        // A blocked notification must never delay termination past the deadline.
        await Promise.race([
          emit({
            type: "blocked",
            method: /^[A-Z]{1,20}$/.test(method) ? method : "UNKNOWN",
            url: origin,
            reason: error.message,
          }).catch(() => {}),
          new Promise<void>((resolve) => {
            if (signal.aborted) resolve();
            else
              signal.addEventListener("abort", () => resolve(), { once: true });
          }),
        ]);
      }
      throw error;
    } finally {
      clearTimeout(timer);
      caller?.removeEventListener("abort", abort);
    }
  };
};
export const createPinnedHttpsTransport = (
  options: {
    maxResponseBytes?: number;
    maxResponseHeaderBytes?: number;
    request?: typeof httpsRequest;
  } = {},
): EgressTransport => {
  const maxResponseBytes = positive(
    options.maxResponseBytes ?? limit,
    "response byte limit",
  );
  const maxResponseHeaderBytes = positive(
    options.maxResponseHeaderBytes ?? 65536,
    "header limit",
    1,
    1048576,
  );
  const requestImpl = options.request ?? httpsRequest;
  if (typeof requestImpl !== "function")
    throw new Denial("Invalid request implementation");
  return async (request, decision, limits) => {
    const url = new URL(request.url);
    const addresses = [...decision.resolution.addresses];
    if (
      url.protocol !== "https:" ||
      url.href !== decision.url.href ||
      !addresses.length ||
      addresses.some((a) => !isIP(a) || !isPublicNetworkAddress(a))
    )
      throw new Denial("Invalid pinned request");
    for (const address of addresses) {
      request.signal.throwIfAborted();
      try {
        return await pinnedPublicRequest(request, {
          hostname: decision.resolution.hostname,
          address,
          maxResponseBytes: Math.min(
            maxResponseBytes,
            limits?.maxResponseBytes ?? maxResponseBytes,
          ),
          maxResponseHeaderBytes,
          request: requestImpl,
        });
      } catch (error) {
        const code = (error as NodeJS.ErrnoException)?.code;
        if (code === "ERR_RESPONSE_BODY_TOO_LARGE")
          throw new Denial("Response exceeds byte limit");
        if (
          !["GET", "HEAD"].includes(request.method) ||
          !code ||
          ![
            "ECONNREFUSED",
            "EHOSTUNREACH",
            "ENETUNREACH",
            "EADDRNOTAVAIL",
          ].includes(code)
        )
          break;
      }
    }
    throw new Denial("Egress delivery unconfirmed");
  };
};
import { lookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
