/**
 * `@absolutejs/egress/health` — health checks of outbound requests through
 * `createEgressFetch`, for `@absolutejs/health`.
 *
 *   const checker = createHealthChecker({ checks: createEgressHealthChecks() });
 *
 * Nothing to wire: the policy and the egress fetch record each DNS
 * resolution, credential lookup, destination answer and audit write, keyed
 * by hostname (never a path, query, header or body). A destination's 5xx
 * and 429 count against it; other answers are its business. Denials by the
 * allowlist are recorded but judged only with `denials: true`, since an
 * app that fetches user-supplied URLs is denied by design.
 */
import type {
  CheckResult,
  HealthCheckDefinition,
  HealthDescription,
  HealthStatus,
} from "@absolutejs/health";
import {
  egressCounts,
  egressHealthEvents,
  type EgressFailureKind,
  type EgressHealthEvent,
  type EgressHealthSeries,
} from "./healthLog";

export { clearEgressHealthLog, type EgressHealthEvent } from "./healthLog";

export type EgressHealthCheckName =
  | "egress_destinations"
  | "egress_dns"
  | "egress_credentials"
  | "egress_audit"
  | "egress_denials";

export type EgressHealthOptions = {
  /** Also judge allowlist denials: a host the app keeps calling but the
   *  policy refuses (an allowlist out of step with the app). Leave off when
   *  the app fetches user-supplied URLs. */
  denials?: boolean;
  /** Suggested status page heading, for checks you make public. */
  group?: string;
  /** The window failures are counted over. Default 15 min. */
  windowMs?: number;
  /** Failures in a row, with no success between, that fail a check. Default 3. */
  failAfter?: number;
  /** After the checks are created, how long a failing check passes (with
   *  `observed.wouldBe`). Default 2 min. */
  graceMs?: number;
  /** Leave out checks for parts the app doesn't use. */
  exclude?: readonly EgressHealthCheckName[];
  /** Per check: change its title, impact, audience, group or summary. */
  describe?: Partial<Record<EgressHealthCheckName, Partial<HealthDescription>>>;
  /** Clock, for tests. */
  now?: () => number;
};

const SOURCE = "@absolutejs/egress";
const MINUTE = 60_000;
const DEFAULT_WINDOW_MS = 15 * MINUTE;
const DEFAULT_GRACE_MS = 2 * MINUTE;
const DEFAULT_FAIL_AFTER = 3;
/* Half of them failing is broken, even when others get through. */
const BROKEN_SHARE = 0.5;
const ATTEMPTS_TO_JUDGE = 5;

/* Refused credentials or missing tables stop everything until fixed. */
const LASTING: readonly EgressHealthEvent["kind"][] = ["credentials", "schema"];
const REASONS: Partial<Record<EgressFailureKind, string>> = {
  invalid: ": it returns values it can't use",
  busy: ": it is rate limiting or out of capacity",
  conflict: ": writes keep colliding",
  credentials: ": it refuses the app's credentials",
  down: ": it can't be reached",
  full: ": it is out of space",
  permission: ": it refuses the app's role",
  readonly: ": it only accepts reads",
  rejected: ": it refuses the request",
  schema: ": its tables are missing or out of date",
  timeout: ": it doesn't answer in time",
};

const verdict = (
  status: HealthStatus,
  message: string,
  observed?: Record<string, unknown>,
): CheckResult => ({ message, status, ...(observed && { observed }) });

const failuresInRow = (events: readonly EgressHealthEvent[]) =>
  events.slice(events.findLastIndex((event) => event.ok) + 1);

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;
const times = (count: number) => plural(count, "time", "times");

const reason = (events: readonly EgressHealthEvent[]) => {
  const [first] = events;
  return first &&
    first.kind !== "success" &&
    events.every((event) => event.kind === first.kind)
    ? (REASONS[first.kind] ?? "")
    : "";
};

export const createEgressHealthChecks = (
  options: EgressHealthOptions = {},
): HealthCheckDefinition[] => {
  const now = options.now ?? Date.now;
  const createdAt = now();
  const windowMs = options.windowMs ?? DEFAULT_WINDOW_MS;
  const failAfter = options.failAfter ?? DEFAULT_FAIL_AFTER;
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const excluded = new Set(options.exclude ?? []);
  const inWindow = `in the last ${Math.round(windowMs / MINUTE)} min`;

  const graced = (result: CheckResult): CheckResult =>
    result.status !== "pass" && now() - createdAt < graceMs
      ? verdict("pass", `Starting: ${result.message}`, {
          ...result.observed,
          wouldBe: result.status,
        })
      : result;

  const checks: HealthCheckDefinition[] = [];
  const add = (
    name: EgressHealthCheckName,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    check: () => CheckResult | Promise<CheckResult>,
  ) => {
    if (excluded.has(name)) return;
    const audience =
      options.describe?.[name]?.audience ?? description.audience ?? "team";
    checks.push({
      check: async () => graced(await check()),
      describe: {
        impact: "degraded",
        ...(options.group && audience === "public" && { group: options.group }),
        ...description,
        ...options.describe?.[name],
        audience,
        source: SOURCE,
      },
      kind: "readiness",
      name,
    });
  };

  /* Each part is judged by itself, so one that always fails can't hide behind
   * the others. */
  const judge = (
    series: EgressHealthSeries,
    words: { failed: string; working: string },
    settings: { quiet?: EgressFailureKind; share?: number } = {},
  ) => {
    const since = now() - windowMs;
    const tolerated = settings.share ?? 0;
    const events = egressHealthEvents(series).filter(
      (event) => event.at >= since,
    );
    const byPart = Map.groupBy(events, (event) => event.key);
    const parts = [...byPart].map(([key, own]) => {
      const counts = egressCounts(series, key, since);
      return {
        counts,
        failures: own.filter((event) => !event.ok),
        key,
        row: failuresInRow(own),
        share: counts.failed / Math.max(1, counts.failed + counts.ok),
      };
    });
    const worst = parts.toSorted((a, b) => b.row.length - a.row.length);
    const observed = {
      failing: parts
        .filter((part) => part.failures.length > 0)
        .map((part) => part.key),
      failures: parts.reduce((sum, part) => sum + part.counts.failed, 0),
      failuresInRow: worst[0]?.row.length ?? 0,
      successes: parts.reduce((sum, part) => sum + part.counts.ok, 0),
      windowMs,
    };
    const stays = worst.find(({ row }) => {
      const last = row.at(-1);
      return last !== undefined && LASTING.includes(last.kind);
    });
    if (stays)
      return verdict(
        "fail",
        `${words.failed}${reason(stays.row.slice(-1))}`,
        observed,
      );
    const [longest] = worst;
    if (longest && longest.row.length >= failAfter)
      return verdict(
        "fail",
        `${words.failed} ${times(longest.row.length)} in a row${reason(longest.row)}`,
        observed,
      );
    const message = (part: (typeof parts)[number]) =>
      `${words.failed} ${times(part.counts.failed)} ${inWindow}${reason(part.failures)}`;
    const broken = parts.find(
      ({ counts, share }) =>
        counts.failed + counts.ok >= ATTEMPTS_TO_JUDGE && share >= BROKEN_SHARE,
    );
    if (broken) return verdict("fail", message(broken), observed);
    // A quiet kind only counts in a row or as a broken share: anyone can
    // send one forged request.
    const some = parts.find(
      ({ failures, share }) =>
        failures.some((event) => event.kind !== settings.quiet) &&
        share >= tolerated,
    );
    if (some) return verdict("warn", message(some), observed);
    return verdict("pass", words.working, observed);
  };

  const part = (
    name: EgressHealthCheckName,
    series: EgressHealthSeries,
    description: Omit<HealthDescription, "impact"> &
      Partial<Pick<HealthDescription, "impact">>,
    words: { failed: string; working: string },
    settings?: { quiet?: EgressFailureKind },
  ) =>
    add(name, { impact: "partial_outage", ...description }, () =>
      judge(series, words, settings),
    );

  part(
    "egress_destinations",
    "destinations",
    {
      summary:
        "Outbound destinations keep failing to answer, timing out, answering 5xx or rate limiting, so the features that call them fail.",
      title: "Outbound destinations",
    },
    {
      failed: "An outbound destination failed",
      working: "Outbound destinations answer",
    },
  );

  part(
    "egress_dns",
    "dns",
    {
      summary:
        "Allowlisted destinations keep failing to resolve, so requests to them are refused before they leave.",
      title: "Outbound DNS",
    },
    {
      failed: "Resolving an outbound destination failed",
      working: "Outbound destinations resolve",
    },
  );

  part(
    "egress_credentials",
    "credentials",
    {
      summary:
        "The credential provider keeps failing for a destination, so requests to it are refused.",
      title: "Outbound credentials",
    },
    {
      failed: "Looking up outbound credentials failed",
      working: "Outbound credentials resolve",
    },
  );

  part(
    "egress_audit",
    "audit",
    {
      summary:
        "The egress audit sink keeps failing. Egress refuses to send what it can't audit, so every outbound request fails.",
      title: "Egress audit",
    },
    {
      failed: "Writing the egress audit failed",
      working: "The egress audit records requests",
    },
  );

  if (options.denials)
    part(
      "egress_denials",
      "policy",
      {
        impact: "degraded",
        summary:
          "The egress policy keeps refusing a destination the app calls (not allowlisted, or a private address), so the feature using it fails until the allowlist changes.",
        title: "Egress denials",
      },
      {
        failed: "The egress policy refused a destination",
        working: "Outbound destinations are allowed",
      },
      { quiet: "rejected" },
    );

  return checks;
};
