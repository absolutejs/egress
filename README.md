# @absolutejs/egress

Deny-by-default outbound networking for AI agents. The package authorizes an
exact HTTPS destination, resolves every address, rejects private/local/reserved
networks, re-runs policy after every redirect, injects credentials only after
authorization, bounds response size, and emits audit events.

## DNS-rebinding-safe transport

The transport is required rather than defaulting to global `fetch`. A production
transport must connect to one of `decision.resolution.addresses` while retaining
the original hostname for TLS SNI and certificate verification. That closes the
DNS-rebinding gap between policy resolution and the actual socket connection.
`createPinnedHttpsTransport()` supplies that production transport. It runs
inside Bun, pins the authorized address at connection time, preserves the
original hostname for TLS, allows limited connection failover for reads, and bounds
bytes while reading the socket. It does not launch Node or a child process.

## Quick start

```ts
const policy = createEgressPolicy({
  allowedHosts: ["api.stripe.com", "*.githubusercontent.com"],
  resolver: resolvePublicDns,
});

const agentFetch = createEgressFetch({
  policy,
  transport: createPinnedHttpsTransport(),
  credentials: ({ url }) =>
    url.hostname === "api.stripe.com"
      ? { authorization: `Bearer ${stripeToken}` }
      : undefined,
  audit: writeSecurityEvent,
});
```

## Credential isolation

Caller-supplied `Authorization`, `Cookie`, `Host`, and `Proxy-Authorization`
headers are always stripped. Credentials come only from the scoped provider and
are recomputed within the initial origin. A cross-origin hop disables credentials for the rest of the chain.

`@absolutejs/egress/transport` exposes conservative public-address classification and bounded DNS-pinned HTTP/HTTPS requests for packages such as RAG. This low-level API is not a policy engine: the caller owns hostname authorization, all-answer DNS validation, redirects, request limits and decompression. `createPinnedHttpsTransport` retains the existing allowlisted HTTPS egress contract.

## Migration to 0.4

- Capture allowlists at construction. Use normalized hostnames (or a leading `*.` for subdomains), uppercase methods and integer ports. An empty list denies everything. Recreate the policy after configuration changes.
- Same-origin reads can follow redirects. For a CDN, add its host to the policy and set `allowedRedirectOrigins: ["https://cdn.example.org"]` on `createEgressFetch`. Origins are exact, with no path or trailing slash. A change of port also changes origin. Cross-origin hops require GET or HEAD and discard all caller headers and credentials, including on a return hop. Every hop gets a fresh authorization. Only allow trusted redirect sources because the Location URL itself can contain data.
- Writes are never automatically retried. Only GET and HEAD can try another pin after a connection refusal or an unreachable network or address. Redirects that would resend a write fail. A same-origin 303 or POST 301/302 can become a bodyless GET. Treat failures after dispatch, including timeouts or failed completion auditing, as uncertain. Reconcile against the provider before retrying.
- The default overall deadline is 30,000 ms (`timeoutMs`), including authorization, audit and reading. Set `maxRequestBytes` and `maxResponseBytes` (each defaults to 10 MiB), `maxRedirects` (0–20, default 3) and transport `maxResponseHeaderBytes` (64 KiB by default, up to 1 MiB). The tighter configured response limit applies to the built-in transport. Custom transports must honor request cancellation, pin addresses and return manual responses. A deadline cannot undo external work.
- Audit URLs contain the origin only. Keep secrets out of caller-controlled URLs and headers. Supply credentials through the trusted callback. Check the destination origin and operation before returning any header. External errors are sanitized.
- Run `absolute-doctor --egress --production` with Doctor 0.47 or later. Verify DNS, transport and redirect behavior with local fixtures before rollout.
