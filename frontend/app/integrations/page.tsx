"use client";

/**
 * Integrations console: the 13 wired data sources, as a commercial product surface.
 *
 * WHAT THIS PAGE IS FOR, AND THE LIE IT MUST NOT TELL
The previous version of this screen hardcoded four providers in a TypeScript
array and offered a single credential box. The backend advertises thirteen
providers and 369 checks, so the UI understated its own product by two thirds and
an operator could never connect Cloudflare, Okta, Kubernetes, Entra, MDM, the
database family, CI/CD, Azure or GCP from the interface at all.

So the catalogue is fetched from `GET /api/integrations` and NOTHING about
coverage is written down here. The count beside a provider is whatever the check
loader will actually execute, the connection state is that client's real state,
and `collector_available` decides whether a Connect button is offered at all. A
provider with no connector renders as catalogue-only with a plain explanation
instead of a button that returns 400.

WHY THE COPY IS LOCAL, NOT THE API'S
The API returns English `value` and `permissions` prose. Rendering that inside a
French interface is precisely the partial-translation defect this release
removes, so the human copy is keyed per provider in `lib/messages/integrations.ts`.
The identifiers, counts and state still come from the API — only the words are
local.

THREE HONEST LAYERS
  catalogue  the 13 sources, their category, their real check count
  setup      the exact read-only grant, the config template, the connect form
  run        a posture cycle, so a buyer can see the connection produce evidence
 */

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { AppShell } from "@/components/AppShell";
import { DomainVerify } from "@/components/DomainVerify";
import { Badge } from "@/components/ui/Badge";
import { Metric } from "@/components/ui/Metric";
import { Empty } from "@/components/ui/Empty";
import { api, getSelectedClient, ApiError, assetApi, type VerifiedAsset, type AssetChallenge } from "@/lib/api";
import { BrandMark } from "@/components/brand/BrandMark";
import { useI18n } from "@/lib/locale";
import type { MessageKey } from "@/lib/i18n";
import {
  IconAlert, IconCheck, IconCloud, IconCode, IconCopy, IconDatabase,
  IconGlobe, IconKey, IconLayers, IconLock, IconPlay, IconPlug,
  IconRefresh, IconSearch, IconServer, IconShieldCheck,
} from "@/components/ui/Icons";

/* ────────────────────────────────────────────────────── types */

type Provider = {
  id: string;
  name: string;
  category: string;
  check_count: number;
  value: string;
  permissions: string;
  config_template: Record<string, unknown>;
  config_env: string;
  collector_available: boolean;
  connected: boolean;
  last_used_at: string | null;
  last_attempted_at: string | null;
  last_success_at: string | null;
  last_error_at: string | null;
  last_error: string;
  config: Record<string, unknown> | null;
  status: string;
};

type Catalogue = {
  providers: Provider[];
  total_check_count: number;
  categories: string[];
  writable: string[];
  client_id: string | null;
};

type SystemIntegration = { id: string; label: string; status: "configured" | "partial" | "missing"; detail: string };

type Connection = {
  provider: string;
  config: Record<string, unknown>;
  created_at: string;
  last_used_at: string | null;
  last_attempted_at: string | null;
  last_success_at: string | null;
  last_error_at: string | null;
  last_error: string;
};

type RunResult = {
  fingerprint: string;
  score: number;
  counts: Record<string, number>;
  sources: string[];
  started_at: string;
  finished_at: string;
};

/* ────────────────────────────────────────────────────── constants */

/**
 * A provider id → icon. Data, not copy: the icon is the same in both languages.
 * Unknown ids fall back to the generic plug, so a provider added on the backend
 * still renders instead of crashing the grid.
 */
/**
 * Provider marks come from `BrandMark`, which renders the REAL vendor vector generated from
 * `simple-icons` (see components/brand/RealBrandMarks.ts — generated, never hand-typed).
 *
 * This replaced `ProviderIcon`, which DREW its own approximations: an AWS "cube plus swoosh",
 * a GCP hexagon, an Azure prism. Those read as the brand without being the brand, which on a
 * B2B integrations grid is a credibility problem rather than a cosmetic one.
 */
function providerMark(provider: string, size: number) {
  return <BrandMark provider={provider} size={size} />;
}

/**
 * Sources that need no credential at all. Derived from the catalogue's own
 * permission text rather than a second hardcoded list: if the backend ever gives
 * Cloudflare a token requirement, this page stops promising otherwise.
 */
function needsNoCredential(p: Provider): boolean {
  return /no credential required/i.test(p.permissions);
}

/** Category → message key. Explicit, so a new category is a compile-time gap. */
const CAT_KEY: Record<string, MessageKey> = {
  cloud: "int.cat.cloud",
  identity: "int.cat.identity",
  code: "int.cat.code",
  kubernetes: "int.cat.kubernetes",
  mdm: "int.cat.mdm",
  database: "int.cat.database",
  network: "int.cat.network",
  cicd: "int.cat.cicd",
};

function providerKey(id: string, field: "name" | "value" | "permissions"): MessageKey {
  return `int.p.${id}.${field}` as MessageKey;
}

/* ────────────────────────────────────────────────────── page */

export default function IntegrationsPage() {
  const router = useRouter();
  const { t, d, n } = useI18n();

  const [clientId, setClientId] = useState("");
  const [catalogue, setCatalogue] = useState<Catalogue | null>(null);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [verifiedAssets, setVerifiedAssets] = useState<VerifiedAsset[]>([]);
  const [perimeterHostname, setPerimeterHostname] = useState("");
  const [perimeterMethod, setPerimeterMethod] = useState<"dns_txt" | "http_file">("dns_txt");
  const [perimeterChallenge, setPerimeterChallenge] = useState<AssetChallenge | null>(null);
  const [perimeterBusy, setPerimeterBusy] = useState("");
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [category, setCategory] = useState<string>("all");
  const [connectionFilter, setConnectionFilter] = useState<"all" | "connected" | "attention" | "available">("all");
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string>("aws");

  const [secret, setSecret] = useState("");
  const [configText, setConfigText] = useState("{}");
  const [saving, setSaving] = useState(false);
  const [removing, setRemoving] = useState("");
  const [running, setRunning] = useState(false);
  const [formError, setFormError] = useState("");
  const [notice, setNotice] = useState("");
  const [runResult, setRunResult] = useState<RunResult | null>(null);
  const [copied, setCopied] = useState(false);
  const [systemIntegrations, setSystemIntegrations] = useState<SystemIntegration[]>([]);
  const [systemError, setSystemError] = useState("");
  const [testingEmail, setTestingEmail] = useState(false);
  const loadSequence = useRef(0);

  /* The shell owns the client selector; mirror its choice and react to changes. */
  useEffect(() => {
    function sync() { setClientId(getSelectedClient()); }
    sync();
    window.addEventListener("compliance:client-changed", sync);
    window.addEventListener("storage", sync);
    const timer = setTimeout(sync, 400);
    return () => {
      window.removeEventListener("compliance:client-changed", sync);
      window.removeEventListener("storage", sync);
      clearTimeout(timer);
    };
  }, []);

  const load = useCallback(async () => {
    const requestId = ++loadSequence.current;
    setLoading(true);
    setLoadError("");
    try {
      const qs = clientId ? `?client_id=${encodeURIComponent(clientId)}` : "";
      // Publish the catalogue and its connection list as one snapshot. Rendering
      // the catalogue first caused the KPI to briefly say "0 connected" while
      // the workspace connection list still showed two sources.
      const [cat, connectionRows, assetRows] = await Promise.all([
        api<Catalogue>(`/api/integrations${qs}`),
        clientId ? api<Connection[]>(`/api/clients/${clientId}/integrations`) : Promise.resolve([] as Connection[]),
        clientId ? assetApi.list(clientId) : Promise.resolve([] as VerifiedAsset[]),
      ]);
      if (requestId !== loadSequence.current) return;
      setCatalogue(cat);
      setConnections(connectionRows);
      setVerifiedAssets(assetRows);
      if (!clientId) setPerimeterChallenge(null);
    } catch (e) {
      if (requestId !== loadSequence.current) return;
      if (e instanceof ApiError && e.status === 401) { router.push("/login"); return; }
      setLoadError(t("int.error.load"));
    } finally {
      if (requestId === loadSequence.current) setLoading(false);
    }
  }, [clientId, router, t]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    let active = true;
    api<{ integrations: SystemIntegration[] }>("/api/system/integrations")
      .then((result) => { if (active) setSystemIntegrations(result.integrations ?? []); })
      .catch(() => { if (active) setSystemError(t("int.system.unavailable")); });
    return () => { active = false; };
  }, [t]);

  async function sendTestmail() {
    setTestingEmail(true);
    setSystemError("");
    try {
      const result = await api<{ recipient: string }>("/api/system/integrations/testmail/test", { method: "POST" });
      setNotice(`${t("int.system.testSent")}: ${result.recipient}`);
    } catch (error) {
      setSystemError(error instanceof Error ? error.message : t("int.system.unavailable"));
    } finally {
      setTestingEmail(false);
    }
  }

  async function sendTestEmail() {
    setTestingEmail(true);
    setSystemError("");
    try {
      await api("/api/system/integrations/smtp/test", { method: "POST" });
      setNotice(t("int.system.testSent"));
    } catch (error) {
      setSystemError(error instanceof Error ? error.message : t("int.system.unavailable"));
    } finally {
      setTestingEmail(false);
    }
  }

  const providersRaw = catalogue?.providers;
  const providers = useMemo(() => providersRaw ?? [], [providersRaw]);

  /* ── derived counts. All from the response, none invented. ── */
  const connectedCount = useMemo(
    () => providers.filter((p) => p.connected).length,
    [providers],
  );
  const attentionCount = useMemo(
    () => providers.filter((p) => p.connected && p.status === "error").length,
    [providers],
  );
  const availableCount = useMemo(
    () => providers.filter((p) => !p.connected && p.collector_available).length,
    [providers],
  );
  const credentialless = useMemo(
    () => providers.filter(needsNoCredential).length,
    [providers],
  );
  const categories = catalogue?.categories ?? [];

  /* ── the filtered grid ── */
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return providers.filter((p) => {
      if (category !== "all" && p.category !== category) return false;
      if (connectionFilter === "connected" && (!p.connected || p.status === "error")) return false;
      if (connectionFilter === "attention" && !(p.connected && p.status === "error")) return false;
      if (connectionFilter === "available" && (p.connected || !p.collector_available)) return false;
      if (!q) return true;
      const localName = t(providerKey(p.id, "name")).toLowerCase();
      return (
        p.id.toLowerCase().includes(q) ||
        p.name.toLowerCase().includes(q) ||
        localName.includes(q) ||
        p.category.toLowerCase().includes(q)
      );
    });
  }, [providers, category, connectionFilter, query, t]);

  const current = providers.find((p) => p.id === selected) ?? shown[0] ?? null;

  /* Selecting a provider seeds the form with its own template. */
  useEffect(() => {
    if (!current) return;
    setConfigText(JSON.stringify(current.config_template ?? {}, null, 2));
    setSecret("");
    setFormError("");
    setCopied(false);
  }, [current?.id]);  // eslint-disable-line react-hooks/exhaustive-deps

  /* ────────────────────────────────────────────────── actions */

  async function connect(e: React.FormEvent) {
    e.preventDefault();
    if (!current || !clientId) return;
    setFormError("");
    setNotice("");

    let config: Record<string, unknown> = {};
    try {
      const parsed = JSON.parse(configText || "{}");
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) config = parsed;
    } catch {
      setFormError(t("int.form.configInvalid"));
      return;
    }

    // A credential-less source has nothing to submit; connecting it is a no-op and
    // saying so is more honest than a disabled button with no explanation.
    if (!needsNoCredential(current) && !secret.trim()) {
      setFormError(t("int.form.secretRequired"));
      return;
    }

    setSaving(true);
    try {
      await api(`/api/clients/${clientId}/integrations`, {
        method: "POST",
        body: JSON.stringify({ provider: current.id, secret: secret.trim() || "-", config }),
      });
      setSecret("");
      setNotice(t("int.success.connected", { provider: t(providerKey(current.id, "name")) }));
      await load();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : t("int.error.connect"));
    } finally {
      setSaving(false);
    }
  }

  async function disconnect(provider: string) {
    if (!clientId) return;
    setRemoving(provider);
    setFormError("");
    setNotice("");
    try {
      await api(`/api/clients/${clientId}/integrations/${provider}`, { method: "DELETE" });
      setNotice(t("int.success.removed", { provider: t(providerKey(provider, "name")) }));
      await load();
    } catch (e) {
      setFormError(e instanceof Error ? e.message : t("int.error.remove"));
    } finally {
      setRemoving("");
    }
  }

  async function addPerimeterDomain(e: React.FormEvent) {
    e.preventDefault();
    if (!clientId || !perimeterHostname.trim()) return;
    setFormError("");
    setNotice("");
    setPerimeterBusy("add");
    setPerimeterChallenge(null);
    try {
      const challenge = await assetApi.add(clientId, perimeterHostname.trim(), perimeterMethod);
      setPerimeterChallenge(challenge);
      setPerimeterHostname("");
      await load();
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t("int.error.perimeter"));
    } finally {
      setPerimeterBusy("");
    }
  }

  async function verifyPerimeterDomain(assetId: string) {
    if (!clientId) return;
    setFormError("");
    setPerimeterBusy(assetId);
    try {
      const result = await assetApi.verify(clientId, assetId);
      if (result.verified) {
        setPerimeterChallenge(null);
        setNotice(t("int.perimeter.verifiedNotice", { hostname: result.hostname }));
      } else {
        setFormError(result.reason || t("int.error.perimeter"));
      }
      await load();
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t("int.error.perimeter"));
    } finally {
      setPerimeterBusy("");
    }
  }

  async function connectPerimeterDomain(asset: VerifiedAsset) {
    if (!clientId) return;
    setFormError("");
    setNotice("");
    setPerimeterBusy(asset.id);
    try {
      const result = await assetApi.connectPerimeter(clientId, asset.id);
      setNotice(t("int.perimeter.connectedNotice", { domain: result.domain }));
      await load();
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t("int.error.perimeter"));
    } finally {
      setPerimeterBusy("");
    }
  }

  async function runCycle() {
    if (!clientId) return;
    setRunning(true);
    setFormError("");
    setNotice("");
    setRunResult(null);
    try {
      const res = await api<RunResult>(`/api/clients/${clientId}/monitor/run`, { method: "POST" });
      setRunResult(res);
      await load();
    } catch (e) {
      // A 400 here is the backend's own explanation of why nothing could run;
      // surfacing it verbatim is far more useful than a generic error string.
      setFormError(e instanceof Error ? e.message : t("int.error.run"));
    } finally {
      setRunning(false);
    }
  }

  async function copyTemplate() {
    if (!current) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(current.config_template ?? {}, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  }

  /* ────────────────────────────────────────────────── render */
  const currentConnected = connections.find((c) => c.provider === current?.id);
  const perimeterConnectedDomain = String(connections.find((c) => c.provider === "perimeter")?.config?.domain ?? "");
  const currentVerifiedAssets = verifiedAssets;
  const quickConnectAssets = verifiedAssets.filter((asset) =>
    asset.verified && asset.current && asset.hostname.toLowerCase() !== perimeterConnectedDomain.toLowerCase());
  const canConnect = !!current && !!clientId && (catalogue?.writable ?? []).includes(current.id) && current.collector_available;

  return (
    <AppShell>
      {/* ── header ───────────────────────────────────────────── */}
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <div className="eyebrow">{t("int.eyebrow")}</div>
          <h1 className="h1 mt-1">{t("int.title")}</h1>
          <p className="mt-1.5 max-w-3xl text-[13px] leading-relaxed text-dim">{t("int.lead")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-ghost" onClick={() => load()} disabled={loading}>
            <IconRefresh size={14} /> {t("common.refresh")}
          </button>
          <button className="btn-primary" onClick={runCycle} disabled={running || !clientId}>
            <IconPlay size={14} /> {running ? t("int.run.running") : t("int.run.cta")}
          </button>
        </div>
      </div>

      <section className="card mt-4" aria-labelledby="system-integrations-title">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 id="system-integrations-title" className="h2">{t("int.system.title")}</h2>
            <p className="mt-1 text-[12px] text-dim">{t("int.system.lead")}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-ghost" onClick={sendTestEmail} disabled={testingEmail || !systemIntegrations.some((x) => x.id === "smtp" && x.status === "configured")}>
              {testingEmail ? t("int.system.testing") : t("int.system.testEmail")}
            </button>
            <button className="btn-ghost" onClick={sendTestmail} disabled={testingEmail || !systemIntegrations.some((x) => x.id === "testmail" && x.status === "configured")}>
              {t("int.system.testmailTest")}
            </button>
          </div>
        </div>
        {systemError && <p role="alert" className="mt-3 text-[12px] text-bad">{systemError}</p>}
        <div className="mt-3 grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
          {systemIntegrations.map((item) => (
            <div key={item.id} className="rounded-lg border border-line p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] font-semibold">{item.label}</span>
                <span className={`text-[10px] font-semibold ${item.status === "configured" ? "text-ok" : item.status === "partial" ? "text-warn" : "text-mute"}`}>
                  {item.status === "configured" ? t("int.system.configured") : item.status === "partial" ? t("int.system.partial") : t("int.system.missing")}
                </span>
              </div>
              <p className="mt-1 text-[11px] leading-relaxed text-dim">{item.detail}</p>
            </div>
          ))}
          {!systemIntegrations.length && !systemError && <p className="text-[12px] text-mute">{t("int.system.loading")}</p>}
        </div>
      </section>

      {/* ── feedback ─────────────────────────────────────────── */}
      {notice && (
        <div className="mt-4 flex items-start gap-2 rounded-[10px] border border-[var(--ok-border)] bg-[var(--ok-soft)] px-3.5 py-2.5 text-[12.5px] text-ok">
          <IconCheck size={14} className="mt-0.5 shrink-0" />
          <span>{notice}</span>
        </div>
      )}
      {(formError || loadError) && (
        <div className="mt-4 flex items-start gap-2 rounded-[10px] border border-[var(--bad-border)] bg-[var(--bad-soft)] px-3.5 py-2.5 text-[12.5px] text-bad">
          <IconAlert size={14} className="mt-0.5 shrink-0" />
          <span className="break-words">{formError || loadError}</span>
        </div>
      )}
      {runResult && (
        <div className="card mt-4 border-[var(--ok-border)]">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="h2">{t("int.run.resultTitle")}</h2>
            <Link href="/monitors" className="text-[11.5px] text-mute underline underline-offset-4 hover:text-[var(--text)]">
              {t("int.run.viewMonitors")}
            </Link>
          </div>
          <p className="mt-1 text-[12.5px] tabular-nums text-dim">
            {t("int.run.resultDetail", {
              pass: n(runResult.counts.PASS ?? 0),
              fail: n(runResult.counts.FAIL ?? 0),
              other: n((runResult.counts.NOT_APPLICABLE ?? 0) + (runResult.counts.SKIPPED ?? 0)),
              score: n(runResult.score, { maximumFractionDigits: 1 }),
            })}
          </p>
          <p className="mt-1.5 font-mono text-[10.5px] text-mute">
            {t("int.run.fingerprint")}: {runResult.fingerprint.slice(0, 24)}…
          </p>
        </div>
      )}

      {/* DOMAIN PROOF, ON THE LANDING VIEW.
          The card used to live inside the Internet Perimeter provider's detail panel, so a new
          client had to: open Integrations -> find the card -> click it -> scroll its config form
          -> submit it, before the record they must publish appeared. Verification is the first
          thing a workspace does, so here it is at the top of the page, expanded, with the TXT
          record and its Copy buttons already visible. Hidden behind nothing. */}
      {clientId && (
        <section className="card mt-4" aria-labelledby="perimeter-verify-title">
          <h2 id="perimeter-verify-title" className="sr-only">{t("dv.title")}</h2>
          <DomainVerify
            clientId={clientId}
            assets={verifiedAssets}
            connectedDomain={perimeterConnectedDomain}
            onChanged={async () => { await load(); }}
          />
        </section>
      )}

      {/* ── KPI strip ────────────────────────────────────────── */}
      <div className="mt-4 grid gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        <Metric
          label={t("int.kpi.providers")}
          value={catalogue ? n(providers.length) : "—"}
          hint={t("int.kpi.providersHint", { categories: n(categories.length) })}
          icon={<IconPlug size={14} />}
        />
        <Metric
          label={t("int.kpi.checks")}
          value={catalogue ? n(catalogue.total_check_count) : "—"}
          hint={t("int.kpi.checksHint")}
          icon={<IconShieldCheck size={14} />}
          tone="accent"
        />
        <Metric
          label={t("int.kpi.connected")}
          value={n(connectedCount)}
          hint={
            connectedCount === providers.length && providers.length > 0
              ? t("int.kpi.connectedAll")
              : t("int.kpi.connectedHint", { count: n(providers.length - connectedCount) })
          }
          tone={connectedCount > 0 ? "ok" : "neutral"}
          icon={<IconCheck size={14} />}
        />
        <Metric
          label={t("int.kpi.credentialless")}
          value={n(credentialless)}
          hint={t("int.kpi.credentiallessHint")}
          tone="info"
          icon={<IconKey size={14} />}
        />
      </div>

      {clientId && quickConnectAssets.length > 0 && (
        <section className="card mt-4 border-[var(--ok-border)]" aria-labelledby="perimeter-quick-connect-title">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0">
              <h2 id="perimeter-quick-connect-title" className="h2">{t("int.perimeter.quickConnectTitle")}</h2>
              <p className="mt-1 text-[12px] leading-relaxed text-dim">{t("int.perimeter.quickConnectBody")}</p>
            </div>
            <Badge value="verified" dot label={t("int.perimeter.verified")} />
          </div>
          <ul className="mt-3 grid gap-2 sm:grid-cols-2">
            {quickConnectAssets.map((asset) => (
              <li key={asset.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line bg-[var(--surface-2)] px-3 py-2.5">
                <div className="min-w-0">
                  <div className="truncate font-mono text-[12px] font-semibold">{asset.hostname}</div>
                  <div className="mt-0.5 text-[10.5px] text-mute">{t("int.perimeter.verifiedUntil", { date: d(asset.verified_until) })}</div>
                </div>
                <button className="btn-primary shrink-0" type="button" disabled={!!perimeterBusy} onClick={() => void connectPerimeterDomain(asset)}>
                  {perimeterBusy === asset.id ? t("int.perimeter.connecting") : t("int.perimeter.connectButton")}
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* ── connection-health filters ─────────────────────────── */}
      <nav className="mt-5 flex flex-wrap items-center gap-1.5" aria-label={t("int.connectionFilter.label")}>
        {(["all", "connected", "attention", "available"] as const).map((key) => {
          const count = key === "all" ? providers.length : key === "connected" ? connectedCount - attentionCount : key === "attention" ? attentionCount : availableCount;
          return (
            <button
              key={key}
              type="button"
              onClick={() => setConnectionFilter(key)}
              aria-pressed={connectionFilter === key}
              className={connectionFilter === key ? "btn-primary h-8 px-3 text-[12px]" : "btn-ghost h-8 px-3 text-[12px]"}
            >
              {t(`int.connectionFilter.${key}` as MessageKey, { count: n(count) })}
            </button>
          );
        })}
      </nav>

      {/* ── category and search filters ───────────────────────── */}
      <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {(["all", ...categories] as string[]).map((c) => (
            <button
              key={c}
              onClick={() => setCategory(c)}
              aria-pressed={category === c}
              className={category === c ? "btn-primary h-8 px-3 text-[12px]" : "btn-ghost h-8 px-3 text-[12px]"}
            >
              {c === "all" ? t("int.filter.all") : t(CAT_KEY[c] ?? "int.filter.all")}
            </button>
          ))}
        </div>
        <label className="relative ms-auto block w-full max-w-[280px]">
          <span className="sr-only">{t("int.search.label")}</span>
          <span className="pointer-events-none absolute inset-y-0 start-2.5 flex items-center text-mute">
            <IconSearch size={13} />
          </span>
          <input
            className="input ps-8 text-[12.5px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("int.search.placeholder")}
            aria-label={t("int.search.aria")}
            type="search"
          />
        </label>
      </div>

      {!clientId && (
        <p className="mt-3 rounded-[9px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2 text-[11.5px] text-warn">
          {t("int.noClient")}
        </p>
      )}

      {/* ── grid + detail ────────────────────────────────────── */}
      <div className="mt-4 grid gap-4 lg:grid-cols-[1fr_420px]">
        {/* source grid */}
        <div className="card">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="h2">{t("int.list.title")}</h2>
            <span className="text-[11.5px] tabular-nums text-mute">
              {t("int.list.subtitle", {
                shown: n(shown.length),
                total: n(providers.length),
                checks: n(catalogue?.total_check_count ?? 0),
              })}
            </span>
          </div>

          {loading && !catalogue ? (
            <div className="mt-3 grid gap-2 sm:grid-cols-2">
              {[0, 1, 2, 3, 4, 5].map((i) => (
                <div key={i} className="h-[76px] rounded-[10px] shimmer opacity-[.5]" />
              ))}
            </div>
          ) : shown.length === 0 ? (
            <Empty
              compact
              icon={<IconPlug size={18} />}
              title={t("int.empty.title")}
              body={t("int.empty.body")}
              action={
                <button className="btn-ghost" onClick={() => { setCategory("all"); setConnectionFilter("all"); setQuery(""); }}>
                  {t("int.empty.clear")}
                </button>
              }
            />
          ) : (
            <ul className="mt-3 grid gap-2.5 sm:grid-cols-2 xl:grid-cols-3">
              {shown.map((p) => {
                const isCurrent = current?.id === p.id;
                const isConnected = p.connected;
                const healthError = p.status === "error";
                const syncing = p.status === "pending";
                const healthy = p.status === "ok";
                const statusLabel = !p.collector_available
                  ? t("int.status.catalogueOnly")
                  : healthError
                    ? t("int.status.error")
                    : syncing
                      ? t("int.status.syncing")
                      : healthy
                        ? t("int.status.healthy")
                        : isConnected
                          ? t("int.status.connected")
                          : t("int.status.awaitingSource");
                return (
                  <li key={p.id}>
                    <button
                      onClick={() => setSelected(p.id)}
                      aria-pressed={isCurrent}
                      aria-label={t("int.card.select", { provider: t(providerKey(p.id, "name")) })}
                      className={`k-card flex w-full items-start gap-3 px-3.5 py-3 text-start ${
                        isCurrent
                          ? "border-[color-mix(in_srgb,var(--accent)_45%,transparent)] bg-[color-mix(in_srgb,var(--accent)_8%,transparent)]"
                          : ""
                      }`}
                    >
                      {/* 40px mark in a tinted container: a provider is identified
                          by shape before the label is read. */}
                      <span className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[10px] border border-line bg-[var(--surface-2)]">
                        <BrandMark provider={p.id} size={26} />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center justify-between gap-2">
                          <span className="flex min-w-0 items-center gap-1.5">
                            <span
                              aria-hidden="true"
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                healthError ? "bg-bad" : syncing ? "bg-warn" : healthy || isConnected ? "bg-ok" : "bg-[var(--line)]"
                              }`}
                            />
                            <span className="truncate text-[12.5px] font-medium text-[var(--text)]">
                              {t(providerKey(p.id, "name"))}
                            </span>
                          </span>
                          <span
                            className={`pill shrink-0 border text-[9.5px] ${
                              healthError
                                ? "border-[var(--bad-border)] bg-[var(--bad-soft)] text-bad"
                                : syncing
                                  ? "border-[var(--warn-border)] bg-[var(--warn-soft)] text-warn"
                                  : healthy || isConnected
                                    ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-ok"
                                    : "border-line bg-tint-4 text-mute"
                            }`}
                          >
                            {statusLabel}
                          </span>
                        </span>
                        <span className="tnum mt-1.5 flex flex-wrap items-center gap-x-2 text-[10.5px] text-mute">
                          <span className="text-[var(--accent-soft-text)]">
                            {t(CAT_KEY[p.category] ?? "int.filter.all")}
                          </span>
                          <span className="text-[var(--line)]">·</span>
                          <span>
                            {p.check_count === 1
                              ? t("int.card.checksOne")
                              : t("int.card.checks", { count: n(p.check_count) })}
                          </span>
                        </span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* setup panel */}
        <div className="space-y-4">
          <div className="card">
            {!current ? (
              <Empty
                compact
                icon={<IconPlug size={18} />}
                title={t("int.detail.noneTitle")}
                body={t("int.detail.noneBody")}
              />
            ) : (
              <>
                <div className="flex items-start gap-2.5">
                  <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] border border-line bg-[var(--surface-2)] text-[var(--accent-soft-text)]">
                    {providerMark(current.id, 15)}
                  </span>
                  <div className="min-w-0 flex-1">
                    <h2 className="h2 truncate">{t(providerKey(current.id, "name"))}</h2>
                    <div className="mt-1 flex flex-wrap items-center gap-x-2 text-[10.5px] tabular-nums text-mute">
                      <span>{t(CAT_KEY[current.category] ?? "int.filter.all")}</span>
                      <span className="text-[var(--line)]">·</span>
                      <span>
                        {current.check_count === 1
                          ? t("int.detail.checkCountOne")
                          : t("int.detail.checkCount", { count: n(current.check_count) })}
                      </span>
                    </div>
                  </div>
                  <Badge
                    value={current.status === "error" ? "error" : current.status === "pending" ? "pending" : current.status === "ok" ? "connected" : current.connected ? "connected" : "awaiting_source"}
                    label={!current.collector_available ? t("int.status.catalogueOnly") : current.status === "error" ? t("int.status.error") : current.status === "pending" ? t("int.status.syncing") : current.status === "ok" ? t("int.status.healthy") : current.connected ? t("int.status.connected") : t("int.status.awaitingSource")}
                    dot
                  />
                </div>

                <div className="mt-3.5">
                  <div className="panel-title">{t("int.detail.value")}</div>
                  <p className="mt-1 text-[12px] leading-relaxed text-dim">
                    {t(providerKey(current.id, "value"))}
                  </p>
                </div>

                <div className="mt-3.5 rounded-[9px] border border-line bg-[var(--bg-soft)] p-3">
                  <div className="flex items-center gap-1.5 text-[11px] font-medium text-[var(--accent-soft-text)]">
                    <IconShieldCheck size={12} /> {t("int.detail.permissions")}
                  </div>
                  <p className="mt-1.5 text-[11.5px] leading-relaxed text-mute">
                    {t(providerKey(current.id, "permissions"))}
                  </p>
                  {current.config_env && (
                    <p className="mt-1.5 text-[10.5px] text-mute">
                      {t("int.detail.env")}{" "}
                      <code className="font-mono text-[10.5px] text-dim">{current.config_env}</code>
                    </p>
                  )}
                </div>

                {current.id !== "perimeter" && <div className="mt-3.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="panel-title">{t("int.detail.config")}</div>
                    <button className="btn-subtle h-6 px-1.5 text-[10.5px]" onClick={copyTemplate}>
                      <IconCopy size={11} />
                      {copied ? t("int.detail.copied") : t("int.detail.copy")}
                    </button>
                  </div>
                  <pre className="mt-1 overflow-x-auto rounded-[9px] border border-line bg-[var(--surface-2)] p-2.5 font-mono text-[10.5px] leading-relaxed text-dim">
{JSON.stringify(current.config_template ?? {}, null, 2)}
                  </pre>
                </div>}

                {/* Domain proof is the same component the Overview uses, mounted here so the
                    record a client must publish is on the main card rather than inside this
                    panel's config section. Keeping one implementation means the two screens
                    cannot drift on how the challenge is shown. */}
                {current.id === "perimeter" ? (
                  <div className="mt-3.5">
                    <DomainVerify
                      clientId={clientId}
                      assets={verifiedAssets}
                      connectedDomain={perimeterConnectedDomain}
                      onChanged={async () => { await load(); }}
                    />
                    <div className="mt-3">
                      <div className="mb-2 text-[11px] font-semibold">{t("int.perimeter.available")}</div>
                      {currentVerifiedAssets.length === 0 ? (
                        <p className="rounded-lg border border-dashed border-line px-3 py-3 text-[11px] leading-relaxed text-mute">{t("int.perimeter.noAssets")}</p>
                      ) : (
                        <ul className="space-y-2">
                          {currentVerifiedAssets.map((asset) => {
                            const isConnected = perimeterConnectedDomain.toLowerCase() === asset.hostname.toLowerCase();
                            return (
                              <li key={asset.id} className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-line px-3 py-2">
                                <div className="min-w-0">
                                  <div className="font-mono text-[12px]">{asset.hostname}</div>
                                  <div className="text-[10px] text-mute">{asset.verified && asset.current ? t("int.perimeter.verifiedUntil", { date: d(asset.verified_until) }) : t("int.perimeter.expired")}</div>
                                </div>
                                <button className={isConnected ? "btn-subtle" : "btn-primary"} type="button" disabled={!asset.verified || !asset.current || isConnected || !!perimeterBusy} onClick={() => void connectPerimeterDomain(asset)}>
                                  {perimeterBusy === asset.id ? t("int.perimeter.connecting") : isConnected ? t("int.perimeter.connected") : !asset.verified || !asset.current ? t("int.perimeter.expired") : t("int.perimeter.connectButton")}
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      )}
                    </div>
                  </div>
                ) : needsNoCredential(current) ? (
                  <p className="mt-3.5 rounded-[9px] border border-line bg-[var(--surface-2)] px-3 py-2.5 text-[11.5px] leading-relaxed text-dim">
                    {t("int.form.noCredential")}
                  </p>
                ) : !current.collector_available ? (
                  <p className="mt-3.5 rounded-[9px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-3 py-2.5 text-[11.5px] leading-relaxed text-warn">
                    {t("int.form.catalogueOnly")}
                  </p>
                ) : (
                  <form onSubmit={connect} className="mt-3.5 space-y-3">
                    <div>
                      <label className="label" htmlFor="int-secret">{t("int.form.credential")}</label>
                      <input
                        id="int-secret"
                        type="password"
                        className="input"
                        value={secret}
                        onChange={(e) => setSecret(e.target.value)}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder={t("int.form.credentialPlaceholder")}
                      />
                      <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                        {t("int.form.credentialHint")}
                      </p>
                    </div>

                    <div>
                      <label className="label" htmlFor="int-config">{t("int.form.config")}</label>
                      <textarea
                        id="int-config"
                        className="input font-mono text-[11px]"
                        rows={4}
                        value={configText}
                        onChange={(e) => setConfigText(e.target.value)}
                        spellCheck={false}
                      />
                      <p className="mt-1 text-[10.5px] leading-relaxed text-mute">
                        {t("int.form.configHint")}
                      </p>
                    </div>

                    <button className="btn-primary w-full" type="submit" disabled={!canConnect || saving}>
                      {saving
                        ? t("int.form.connecting")
                        : !clientId
                          ? t("int.form.noClient")
                          : currentConnected
                            ? t("int.form.reconnect")
                            : t("int.form.connect", { provider: t(providerKey(current.id, "name")) })}
                    </button>
                  </form>
                )}
              </>
            )}
          </div>

          {/* connected sources */}
          <div className="card">
            <div className="flex items-baseline justify-between gap-2">
              <h2 className="h2">{t("int.connected.title")}</h2>
              <span className="text-[11.5px] tabular-nums text-mute">{n(connections.length)}</span>
            </div>
            {connections.length === 0 ? (
              <p className="mt-2 text-[12px] text-mute">{t("int.connected.empty")}</p>
            ) : (
              <ul className="mt-2.5 space-y-2">
                {connections.map((c) => {
                  return (
                    <li
                      key={c.provider}
                      className="flex items-start justify-between gap-2 rounded-[9px] border border-line bg-[var(--surface-2)] px-3 py-2.5"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 text-[12.5px] font-medium">
                          {providerMark(c.provider, 13)}
                          <span className="truncate">
                            {t(providerKey(c.provider, "name"))}
                          </span>
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[10.5px] text-mute">
                          {JSON.stringify(c.config)}
                        </div>
                        <div className="mt-1 space-y-0.5 text-[10px] text-mute">
                          {c.last_attempted_at && <div>{t("int.connected.lastAttempted", { when: d(c.last_attempted_at) })}</div>}
                          {c.last_success_at && <div className="text-ok">{t("int.connected.lastSuccess", { when: d(c.last_success_at) })}</div>}
                          {!c.last_attempted_at && (c.last_used_at
                            ? <div>{t("int.connected.lastUsed", { when: d(c.last_used_at) })}</div>
                            : <div>{t("int.connected.neverUsed")}</div>)}
                          {c.last_error_at && <div className="text-warn">{t("int.connected.lastError", { when: d(c.last_error_at) })}</div>}
                          {c.last_error && <p className="max-w-[320px] whitespace-normal leading-relaxed text-bad">{c.last_error}</p>}
                        </div>
                      </div>
                      <button
                        className="btn-danger shrink-0 px-2 py-1 text-[11px]"
                        onClick={() => disconnect(c.provider)}
                        disabled={removing === c.provider}
                        aria-label={t("int.connected.removeAria", {
                          provider: t(providerKey(c.provider, "name")),
                        })}
                      >
                        {removing === c.provider ? t("int.connected.removing") : t("int.connected.remove")}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          {/* posture cycle */}
          <div className="card">
            <h2 className="h2">{t("int.run.title")}</h2>
            <p className="mt-1 text-[12px] leading-relaxed text-dim">{t("int.run.body")}</p>
            {connections.length === 0 && (
              <p className="mt-2 rounded-[8px] border border-[var(--warn-border)] bg-[var(--warn-soft)] px-2.5 py-1.5 text-[11px] leading-relaxed text-warn">
                {t("int.run.noSources")}
              </p>
            )}
            <button
              className="btn-primary mt-3 w-full"
              onClick={runCycle}
              disabled={running || !clientId || connections.length === 0}
            >
              <IconPlay size={14} />
              {running ? t("int.run.running") : t("int.run.cta")}
            </button>
          </div>

          {/* honesty notes */}
          <div className="card">
            <div className="flex items-center gap-1.5 text-[11.5px] font-medium text-[var(--text)]">
              <IconLock size={12} className="text-[var(--accent-soft-text)]" />
              {t("int.note.title")}
            </div>
            <p className="mt-1.5 text-[11.5px] leading-relaxed text-mute">{t("int.note.body")}</p>
            <div className="mt-3 border-t border-line pt-2.5">
              <div className="text-[11.5px] font-medium text-[var(--text)]">{t("int.perimeter.title")}</div>
              <p className="mt-1 text-[11.5px] leading-relaxed text-mute">{t("int.perimeter.body")}</p>
            </div>
          </div>
        </div>
      </div>
    </AppShell>
  );
}
