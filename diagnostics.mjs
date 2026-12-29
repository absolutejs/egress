// Static checks only. Never evaluate caller expressions or report option values.
const targets = [
  { name: "createEgressHealthChecks", from: "@absolutejs/egress/health" },
  { name: "createRedirectPolicy", from: "@absolutejs/egress/transport" },
  { name: "pinnedPublicRequest", from: "@absolutejs/egress/transport" },
  {
    name: "createEgressFetch",
    from: "@absolutejs/egress",
    fields: {
      audit: "function",
      credentials: "function",
      maxRedirects: "number",
      maxResponseBytes: "number",
      maxRequestBytes: "number",
      timeoutMs: "number",
      transport: "function",
    },
  },
  {
    name: "createEgressPolicy",
    methods: ["authorize"],
    from: "@absolutejs/egress",
    fields: { now: "function", resolver: "function" },
  },
  {
    name: "createPinnedHttpsTransport",
    from: "@absolutejs/egress",
    fields: { maxResponseBytes: "number", maxResponseHeaderBytes: "number" },
  },
];
function inspectEgress(review, { absent, unknown }) {
  const { call, errors, pending } = review;
  const { name, method } = call;
  const { get, prod, warnings } = review;
  const pinned = (key, factory) => {
    const ref = call.factory(key);
    return (
      ref?.from === "@absolutejs/egress" && ref.name === factory && !ref.asValue
    );
  };
  const bounded = (key, value, max, required = false) => {
    if (value === unknown) pending.add(key);
    else if (
      (value !== absent || required) &&
      (!Number.isSafeInteger(value) || value < 1 || value > max)
    )
      errors.add("Check the positive integer limit for " + key);
  };
  const methodAllowed = (x) =>
    typeof x === "string" &&
    /^[A-Z]+$/.test(x) &&
    !["CONNECT", "TRACE", "TRACK"].includes(x);
  const hostAllowed = (x) => {
    if (typeof x !== "string") return false;
    const host = x.replace(/^\*\./, "").toLowerCase();
    if (
      !host ||
      host.length > 253 ||
      host.endsWith(".") ||
      (x.startsWith("*.") && (!host.includes(".") || /^[\d.]+$/.test(host)))
    )
      return false;
    try {
      return (
        host
          .split(".")
          .every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(s)) &&
        new URL("https://" + host).hostname === host
      );
    } catch {
      return false;
    }
  };
  function origin(x) {
    try {
      const url = new URL(x);
      return url.protocol === "https:" && url.origin === x;
    } catch {
      return false;
    }
  }
  function list(key, test, required = false) {
    if (!required && get(key) === absent) return;
    const entries = call.members(key, "list");
    if (!entries) {
      if (get(key) === unknown && !call.objectLiteral(key)) pending.add(key);
      else errors.add("Supply an array for " + key);
      return;
    }
    for (const item of entries) {
      const v = item.literal("$self");
      if (v === unknown) pending.add(key);
      else if (!test(v)) errors.add("Invalid entry in " + key);
    }
  }
  function compare(key, value, defaultValues, matches) {
    if (value === unknown) {
      pending.add(key);
      return;
    }
    const entries = call.receiverMembers(key);
    if (!entries) {
      if (call.receiverLiteral(key) !== absent || !defaultValues)
        pending.add(key);
      else if (!defaultValues.includes(value))
        errors.add("Destination outside default " + key);
      return;
    }
    const values = entries.map((item) => item.literal("$self"));
    if (values.some((x) => x !== unknown && matches(x, value))) return;
    if (values.includes(unknown)) pending.add(key);
    else errors.add("Destination outside configured " + key);
  }
  if (name === "createEgressPolicy") {
    if (method) {
      const input = call.argumentLiteral(0),
        verb = call.argumentLiteral(1);
      if (input === unknown) pending.add("destination");
      else
        try {
          const u = new URL(input);
          if (u.protocol !== "https:" || u.username || u.password)
            throw Error();
          compare(
            "allowedHosts",
            u.hostname,
            null,
            (rule, host) =>
              typeof rule === "string" &&
              (rule.startsWith("*.")
                ? host.endsWith(rule.slice(1).toLowerCase())
                : host === rule.toLowerCase()),
          );
          compare(
            "allowedPorts",
            Number(u.port || 443),
            [443],
            (a, b) => a === b,
          );
        } catch {
          errors.add("Authorize a credential-free HTTPS URL");
        }
      if (verb !== absent && verb !== unknown && typeof verb !== "string")
        errors.add("Use a string HTTP method");
      else
        compare(
          "allowedMethods",
          verb === absent
            ? "GET"
            : verb === unknown
              ? unknown
              : verb.toUpperCase(),
          ["GET", "HEAD", "POST"],
          (a, b) => a === b,
        );
      return;
    }
    list("allowedHosts", hostAllowed, true);
    list("allowedMethods", methodAllowed);
    list("allowedPorts", (v) => Number.isInteger(v) && v > 0 && v <= 65535);
    review.callback("resolver");
  } else if (name === "createEgressFetch") {
    review.range("maxRedirects", 20, 0);
    review.range("timeoutMs", 2147483647);
    list("allowedRedirectOrigins", origin);
    if (!pinned("policy", "createEgressPolicy"))
      review.methods("policy", "authorize");
    if (call.globalFetch("transport"))
      errors.add("Replace global fetch with a pinned transport");
    else if (!pinned("transport", "createPinnedHttpsTransport")) {
      review.callback("transport");
      if (prod && get("transport") !== absent)
        warnings.add("Verify custom transport pinning and manual redirects");
    }
  } else if (name === "createPinnedHttpsTransport") {
    bounded("maxResponseHeaderBytes", get("maxResponseHeaderBytes"), 1048576);
    review.limit("maxResponseBytes");
    review.callback("request", true);
    if (prod && get("request") !== absent)
      warnings.add("Review custom request TLS and address pinning");
  } else if (name === "createRedirectPolicy") {
    list("$self", origin);
    return;
  } else if (name === "pinnedPublicRequest") {
    if (call.argumentLiteral(0) !== unknown)
      errors.add("Pass a Request object");
    for (const k of ["hostname", "address"]) {
      const v = call.argumentLiteral(1, k);
      if (v === unknown) pending.add(k);
      else if (typeof v !== "string" || !v.trim()) errors.add("Supply " + k);
    }
    bounded(
      "maxResponseHeaderBytes",
      call.argumentLiteral(1, "maxResponseHeaderBytes"),
      1048576,
    );
    bounded(
      "maxResponseBytes",
      call.argumentLiteral(1, "maxResponseBytes"),
      Number.MAX_SAFE_INTEGER,
      true,
    );
    review.secondCallback("request");
    if (prod)
      warnings.add(
        "Verify prior authorization, every DNS answer and redirect handling",
      );
    return;
  } else {
    review.limit("windowMs");
    review.limit("failAfter");
    review.limit("graceMs", 0);
    review.callback("now", true);
    review.optionalText("group");
    const denials = get("denials");
    if (denials === unknown) pending.add("denials");
    else if (denials !== absent && typeof denials !== "boolean")
      errors.add("Use boolean denials");
    list("exclude", (x) =>
      [
        "egress_destinations",
        "egress_dns",
        "egress_credentials",
        "egress_audit",
        "egress_denials",
      ].includes(x),
    );
    return;
  }
  const target = targets.find(
    (entry) => entry.name === call.name && entry.from === call.from,
  );
  for (const [key, kind] of Object.entries(target.fields)) {
    if (key === "transport" && pinned(key, "createPinnedHttpsTransport"))
      continue;
    const field = call.argumentField?.(0, key);
    if (!field || field.literal === absent) {
      continue;
    }
    const { literal: value, callback } = field;
    if (value === unknown && callback === unknown) {
      pending.add(key);
      continue;
    }
    const valid = Array.isArray(kind)
      ? kind.includes(value)
      : kind === "function"
        ? callback === true
        : typeof value === kind;
    if (!valid) {
      errors.add(
        "Set " +
          key +
          " to " +
          (Array.isArray(kind) ? "one of " + kind.join(", ") : "a " + kind),
      );
      continue;
    }
    if (
      ["maxResponseBytes", "maxRequestBytes", "timeoutMs"].includes(key) &&
      !(Number.isSafeInteger(value) && value > 0)
    )
      errors.add("Use a positive integer for " + key);
    if (
      ["maxRedirects"].includes(key) &&
      !(Number.isSafeInteger(value) && value >= 0)
    )
      errors.add("Use a nonnegative integer for " + key);
  }
}
export default {
  contract: 1,
  check(context) {
    if (!context.reviewSource)
      return [
        {
          id: "source",
          label: "egress diagnostics",
          status: "skip",
          detail: "Use Doctor 0.147.0 or later for package source checks.",
        },
      ];
    return context.reviewSource(targets, inspectEgress);
  },
};
