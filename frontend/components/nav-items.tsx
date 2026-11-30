import * as React from "react";

import type { MessageKey } from "@/lib/i18n";

import {
  IconAlert, IconBuilding, IconClipboard, IconCreditCard, IconDoc, IconFile,
  IconFingerprint, IconGauge, IconShield, IconTarget, IconGlobe, IconGrid, IconKey, IconLayers, IconList,
  IconPlug, IconPulse, IconReceipt, IconShieldCheck, IconSpark, IconSparkles, IconUser, IconUsers,
} from "@/components/ui/Icons";

type Icon = (p: { className?: string; size?: number }) => React.JSX.Element;

/**
 * `countKey` names WHICH live count to show as a pill, never the number itself. Keeping the
 * number out of this file is what stops a stale figure being shipped in the bundle.
 */
export type NavItem = {
  href: string;
  key: MessageKey;
  icon: Icon;
  countKey?: "controls" | "tests" | "evidence" | "policies" | "risks" | "vendors";
};
export type NavGroup = { key: MessageKey; items: NavItem[] };

/**
 * FOUR GROUPS, IN THE ORDER AN OPERATOR ACTUALLY WORKS
 *
 * The previous structure was five groups named for internal organisation ("PROGRAM",
 * "ASSURANCE & OPS", "ADMINISTRATION") with `/ka3kou3` and `/security-testing` sitting in
 * DIFFERENT groups. That split is the navigation equivalent of a bug: the scanner and the
 * workbench that reads its output are one workflow, and putting them apart means the user has
 * to learn a filing system to move between two halves of the same task.
 *
 * The four groups below follow the job:
 *   1. Overview          -- what is the state of things
 *   2. Security Assessment & Attack Surface -- what is exposed, and what did we find
 *   3. GRC & Compliance  -- what controls and evidence back the claims
 *   4. Operations, Trust & Billing -- who we show it to, and what it costs
 *
 * EVERY page route appears exactly once. A page reachable only by typing a URL is a page most
 * users never find, so `nav-items.test` asserts full coverage against the filesystem.
 */
export const NAV: NavGroup[] = [
  {
    key: "nav.group.overview",
    items: [
      { href: "/dashboard", key: "nav.overview", icon: IconGauge },
      { href: "/readiness", key: "nav.readiness", icon: IconTarget },
      { href: "/reports", key: "nav.reports", icon: IconReceipt },
    ],
  },
  {
    key: "nav.group.securityassessment",
    items: [
      { href: "/security-testing", key: "nav.securityTesting", icon: IconShield },
      { href: "/ka3kou3", key: "nav.ka3kou3", icon: IconTarget },
      { href: "/engagements", key: "nav.assessments", icon: IconClipboard },
      { href: "/monitors", key: "nav.monitors", icon: IconPulse, countKey: "tests" },
    ],
  },
  {
    key: "nav.group.grc",
    items: [
      { href: "/frameworks", key: "nav.frameworks", icon: IconLayers },
      { href: "/frameworks/custom", key: "nav.customFrameworks", icon: IconGrid },
      { href: "/controls", key: "nav.controls", icon: IconShieldCheck, countKey: "controls" },
      { href: "/evidence", key: "nav.evidence", icon: IconFile, countKey: "evidence" },
      { href: "/policies", key: "nav.policies", icon: IconDoc, countKey: "policies" },
      { href: "/risks", key: "nav.risks", icon: IconAlert, countKey: "risks" },
      { href: "/vendors", key: "nav.vendors", icon: IconBuilding, countKey: "vendors" },
      { href: "/personnel", key: "nav.personnel", icon: IconUsers },
      { href: "/commitments", key: "nav.commitments", icon: IconList },
      { href: "/registers", key: "nav.registers", icon: IconClipboard },
      { href: "/templates", key: "nav.templates", icon: IconGrid },
      { href: "/questionnaires", key: "nav.questionnaires", icon: IconList },
      { href: "/ai-governance", key: "nav.aiGovernance", icon: IconSpark },
    ],
  },
  {
    key: "nav.group.operations",
    items: [
      { href: "/clients", key: "nav.clients", icon: IconBuilding },
      { href: "/integrations", key: "nav.integrations", icon: IconPlug },
      { href: "/regional", key: "nav.regional", icon: IconGlobe },
      { href: "/morocco", key: "nav.morocco", icon: IconGlobe },
      { href: "/trust", key: "nav.trustCenter", icon: IconGlobe },
      { href: "/auditor-room", key: "nav.auditorRoom", icon: IconClipboard },
      { href: "/billing", key: "nav.billing", icon: IconCreditCard },
      { href: "/security-center", key: "nav.securityCenter", icon: IconFingerprint },
      { href: "/ai", key: "nav.assistant", icon: IconSparkles },
      { href: "/settings", key: "nav.settings", icon: IconKey },
      { href: "/settings/sso", key: "nav.sso", icon: IconFingerprint },
      { href: "/account", key: "shell.account", icon: IconUser },
    ],
  },
];

export const NAV_GROUPS = NAV;

/** Every href the sidebar links to. Used by the coverage test and by the breadcrumb map. */
export const NAV_HREFS: string[] = NAV.flatMap((g) => g.items.map((i) => i.href));
