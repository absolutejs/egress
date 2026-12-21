import { defineManifest, type PackageManifest } from "@absolutejs/manifest";
import { Type } from "typebox";

export const manifest: PackageManifest<
  Record<string, never>,
  never
> = defineManifest<Record<string, never>>()({
  contract: 2,
  identity: {
    accent: "#ef4444",
    category: "security",
    description:
      "Deny-by-default outbound networking for AI agents with host, method, port, DNS/IP, same-origin redirects, explicit HTTPS read exceptions, credential, deadline, streaming byte-limit, pinned-transport, and audit enforcement.",
    docsUrl: "https://github.com/absolutejs/egress",
    name: "@absolutejs/egress",
    tagline: "Give agents network access without giving them the network.",
  },
  settings: Type.Object({}),
  wiring: [],
});
