// Static checks only. Never evaluate caller expressions or report option values.
const targets = [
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
  const target = targets.find(
    (entry) => entry.name === call.name && entry.from === call.from,
  );
  for (const [key, kind] of Object.entries(target.fields)) {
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
