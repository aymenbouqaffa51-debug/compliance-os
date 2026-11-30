/**
 * NO SESSION TOKEN IS STORED IN THE BROWSER.
 *
 * WHY THIS FILE GREW SHORTER
 * The session lives in an httpOnly cookie the JavaScript cannot read. That removes the single
 * most valuable XSS payoff: previously a single injected script could read
 * `localStorage.compliance_token` and replay it from anywhere for the full token lifetime.
 * An httpOnly cookie cannot be read, so a script that achieves injection still cannot steal a
 * session.
 *
 * `getToken()`/`setToken()` are GONE rather than deprecated. Leaving them available is how a
 * future component reintroduces the store -- and the old call sites wrote the token on login,
 * so the removal has to be complete to mean anything.
 *
 * WHAT REPLACED THEM
 *  - authentication: the cookie, sent automatically because `api()` uses
 *    `credentials: "include"`.
 *  - CSRF: the `X-Requested-With` header below, which a cross-origin form cannot set.
 *  - the SELECTED WORKSPACE stays in localStorage. It is a UI preference, not a credential:
 *    knowing which workspace someone had open grants nothing.
 */
const CLIENT_KEY = "compliance_client_id";

/** The operator's currently-selected workspace. A UI preference, never a credential. */
export function getSelectedClient(): string {
  if (typeof window === "undefined") return "";
  return window.localStorage.getItem(CLIENT_KEY) || "";
}

/**
 * Persist the operator's chosen workspace.
 *
 * This lives here, next to the reader, because the two must agree on the key. The
 * workspace switcher previously wrote the localStorage entry directly with its own
 * copy of the string, which meant a rename of CLIENT_KEY would silently leave every
 * page scope-less. Writing from a component that does not own the key is the defect;
 * one exported setter removes it.
 */
export function setSelectedClient(id: string): void {
  if (typeof window === "undefined") return;
  if (id) window.localStorage.setItem(CLIENT_KEY, id);
  else window.localStorage.removeItem(CLIENT_KEY);
  /**
   * ANNOUNCE THE CHANGE.
   *
   * Pages scope themselves to the selected workspace by listening for
   * `compliance:client-changed` and re-reading `getSelectedClient()`. Nothing ever
   * dispatched that event, so the listener was dead code. The visible effect was a
   * NEW TENANT'S FIRST VISIT: AppShell auto-selected the workspace and wrote it here,
   * but /monitors had already read an empty selection and never learned otherwise --
   * the page said "No monitoring run yet" while the sidebar badge showed 6 failing
   * checks and readiness showed a real score. Announcing from the single writer keeps
   * every reader consistent, including the shell's own auto-selection.
   */
  window.dispatchEvent(new CustomEvent("compliance:client-changed", { detail: { id } }));
}

export class ApiError extends Error {
  status: number;
  /**
   * Machine-readable reason the API attached to a failed request.
   *
   * `POST /api/auth/login` answers `invalid_credentials` in `X-Auth-Error` for BOTH a wrong
   * password and an unknown address, with no factor hint -- identical headers are what stop
   * the endpoint being an account-enumeration oracle. The actionable guidance is carried by
   * the one-time `X-Auth-Discovery` reply instead (see `discovery` below).
   */
  code: string;
  /** The address the API was asked about; present only on the one-time discovery reply. */
  mailbox: string;
  /** True when this reply is the single per-address answer allowed to reveal existence. */
  discovery: boolean;
  /**
   * True when the backend says a second factor is owed (``X-TOTP-Required: 1``).
   *
   * The sign-in form must not guess this from the message text: every credential failure is
   * also a 401, so inferring "MFA needed" from a 401 sent a user with a simply wrong password
   * to the authenticator screen. Only the explicit header means the password was accepted.
   */
  totpRequired: boolean;
  constructor(status: number, message: string, code = "", mailbox = "",
              discovery = false, totpRequired = false) {
    super(message);
    this.status = status;
    this.code = code;
    this.mailbox = mailbox;
    this.discovery = discovery;
    this.totpRequired = totpRequired;
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(path, {
    ...init,
    /**
     * `credentials: "include"` IS THE POINT OF THE COOKIE MIGRATION.
     *
     * Without it the browser omits the httpOnly session cookie on a same-origin fetch
     * made from a different origin than the page's own navigation, and every request after
     * login would 401. The cookie is what carries the session now, so this flag is not an
     * option -- it is the authentication path.
     */
    credentials: "include",
    headers: {
      // FormData bodies MUST NOT get an explicit Content-Type: the browser sets
      // `multipart/form-data; boundary=...` itself, and without that boundary the server
      // cannot parse the parts. Sending application/json here made every file upload a 422
      // while every JSON call worked, which is exactly the kind of bug that survives a
      // green test suite.
      ...(init.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      /**
       * CSRF DEFENCE FOR THE COOKIE PATH.
       *
       * A cookie is attached automatically by the browser, so a hostile page can trigger a
       * state-changing request. The server requires this header on POST/PUT/PATCH/DELETE:
       * a plain cross-origin form cannot set it, and anything script-driven triggers a CORS
       * preflight the server does not answer. Sending it on every request is harmless (it
       * is ignored for GET) and means no call site has to remember.
       */
      "X-Requested-With": "XMLHttpRequest",
      ...(init.headers || {}),
    },
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  let body: any = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!res.ok) {
    // Expired/revoked browser sessions should return the user to sign-in instead of
    // leaving a protected screen full of 401 banners. Auth endpoints are deliberately
    // excluded: invalid credentials, registration conflicts and verification failures
    // belong to their forms and must never trigger a navigation redirect. A 403 is NOT
    // treated as logout because it can be a legitimate RBAC denial for a signed-in user.
    if (
      res.status === 401 &&
      typeof window !== "undefined" &&
      !path.startsWith("/api/auth/")
    ) {
      const next = window.location.pathname + window.location.search;
      // A full document load on purpose: a client-side route change would keep the
      // in-memory stores of the expired session alive behind the sign-in screen.
      // eslint-disable-next-line @next/next/no-location-assign-relative-destination
      window.location.assign(`/login?reason=session_expired&next=${encodeURIComponent(next)}`);
    }
    const detail = body?.detail ?? body?.message ?? res.statusText;
    throw new ApiError(
      res.status,
      typeof detail === "string" ? detail : JSON.stringify(detail),
      res.headers.get("x-auth-error") || "",
      res.headers.get("x-auth-mailbox") || "",
      res.headers.get("x-auth-discovery") === "1",
      res.headers.get("x-totp-required") === "1",
    );
  }
  return body as T;
}

/** Authenticated binary download (dossier, exports). */
export async function download(path: string, filename: string) {
  const res = await fetch(path, {
    // Same authentication path as `api()`: the httpOnly cookie. A download is a GET, so it
    // needs no CSRF header, but it DOES need the credentials flag or the cookie is omitted.
    credentials: "include",
    headers: { "X-Requested-With": "XMLHttpRequest" },
  });
  if (!res.ok) {
    if (res.status === 401 && typeof window !== "undefined") {
      const next = window.location.pathname + window.location.search;
      // A full document load on purpose: a client-side route change would keep the
      // in-memory stores of the expired session alive behind the sign-in screen.
      // eslint-disable-next-line @next/next/no-location-assign-relative-destination
      window.location.assign(`/login?reason=session_expired&next=${encodeURIComponent(next)}`);
    }
    throw new ApiError(res.status, "Download failed");
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --------------------------------------------------------------------- types
export type Score = {
  framework_id: string;
  framework_name: string;
  /** null is unassessed; zero is a real weighted score. */
  pct: number | null;
  verdict: string;
  applicable: number;
  gaps: number;
  partials: number;
  unassessed: number;
  excluded: number;
  total: number;
  implemented: number;
  score_available: boolean;
  assessed: number;
  assessment_coverage_pct: number;
  weight_applicable: number;
  weight_earned: number;
  score_numerator_weight: number;
  score_denominator_weight: number;
  scope_total_weight: number;
  weight_by_state: Record<string, number>;
  assessed_weight: number;
  assessment_weight_coverage_pct: number;
  weight_excluded: number;
  weight_excluded_by_source: Record<string, number>;
  not_applicable_by_source: Record<string, number>;
  score_methodology: Record<string, unknown>;
  score_basis: "weighted_controls_v1" | string;
  human_signed_off: number;
  awaiting_human_review: number;
  scope_controls: number;
  scope_source: string;
  scope_is_legacy: boolean;
  catalogue_framework_count: number;
  evidence_count: number;
  controls_with_evidence: number;
  automated_observations: number;
  automated_signal_count: number;
  signals_available: boolean;
  automated_overrides: number;
  assessment_conflicts: number;
  human_justified_exclusions: number;
  observed_by_state: Record<string, number>;
  evidence_with_files: number;
  evidence_by_review_state: Record<string, number>;
  calculated_at?: string;
};

export type ClientRow = {
  id: string;
  slug: string;
  legal_name: string;
  sector: string;
  headcount: string;
  rc: string;
  ice: string;
  created_at: string;
};

export type MonitorResult = {
  check_id: string;
  title: string;
  outcome: string;
  severity: string;
  observed: unknown;
  message: string;
  drift: string;
  controls: string[];
};

export type MonitorRun = {
  fingerprint: string;
  score: number;
  counts: Record<string, number>;
  sources: string[];
  started_at: string;
  finished_at: string;
  results: MonitorResult[];
};

export type AgentCitation = { kind: string; ref: string; label: string };

export type AgentAnswer = {
  text: string;
  citations: AgentCitation[];
  intent: string;
  grounded: boolean;
  follow_ups: string[];
  used_llm: boolean;
  /**
   * Which mode produced THIS answer, from the server -- not inferred client-side.
   *   deterministic            no rewrite requested, or no provider configured
   *   deterministic+llm        the rewrite was applied and passed the citation guard
   *   deterministic+fallback   a rewrite was requested but failed or was rejected
   */
  generated_by?: "deterministic" | "deterministic+llm" | "deterministic+fallback";
};

export type AuthResponse = {
  access_token: string;
  token_type?: string;
  role: string;
  tenant_id: string;
  email: string;
  totp_required?: boolean;
};

/** Registration result: an account exists, but no session is issued yet. */
export type RegisterResponse = {
  email: string;
  tenant_id: string;
  verification_required: boolean;
  email_delivered: boolean;
  message: string;
  /** Development-only link returned by the non-production log mail transport. */
  verification_url?: string | null;
};

/**
 * Login may answer with a session, a request to enrol a second factor, or nothing usable
 * because the address is unverified. The UI must distinguish all three, so the shape is
 * declared explicitly rather than assumed.
 */
export type LoginResponse =
  | AuthResponse
  | { mfa_enrolment_required: true; enrol_token: string; message: string };

/** What the onboarding wizard sends. Every field beyond the first three is optional. */
export type RegisterPayload = {
  tenant_name: string;
  email: string;
  password: string;
  first_name?: string;
  last_name?: string;
  job_title?: string;
  /** E.164, e.g. +212612345678. The backend rejects anything else. */
  phone?: string;
  legal_name?: string;
  company_size?: "1-10" | "11-50" | "51-200" | "201-1000" | "1000+";
  /** ISO 3166-1 alpha-2, e.g. MA. */
  country_code?: string;
  industry?: string;
  /** Framework ids from `signupFrameworks()`. Never display names. */
  target_frameworks?: string[];
};

/** One selectable framework in the signup wizard. */
export type SignupFramework = {
  id: string;
  name: string;
  short_name: string;
  category: string;
  region: string;
  jurisdiction: string;
  control_count: number;
};

/** The caller's own profile, from /api/users/me.
 *
 * `avatar_url` is a PATH into this API (`/api/users/{id}/avatar`), never a storage URL:
 * the bytes sit behind an authorization check, so a leaked URL is not a leaked photo.
 * Empty string means "no avatar" -- render initials, not a broken <img>.
 */
export type UserProfile = {
  id: string;
  email: string;
  first_name: string;
  last_name: string;
  full_name: string;
  job_title: string;
  department: string;
  phone: string;
  timezone: string;
  locale: string;
  bio: string;
  role: string;
  security_handles: Record<string, string>;
  has_avatar: boolean;
  avatar_url: string;
  totp_enabled: boolean;
  profile_updated_at: string | null;
};

export type ProfileUpdate = Partial<{
  first_name: string;
  last_name: string;
  job_title: string;
  department: string;
  phone: string;
  timezone: string;
  locale: string;
  bio: string;
  security_handles: Record<string, string>;
}>;

/** One CVE row in the feed. `epss_score` is None when unscored, which is DIFFERENT from
 *  0.0 (scored, very unlikely) -- the UI must not render them the same. */
export type CveFeedItem = {
  id: string;
  description: string;
  severity: string;
  cvss_score: number | null;
  epss_score: number | null;
  epss_percentile: number | null;
  published: string;
  last_modified: string;
  kev: boolean;
  kev_due_date: string;
  references: string[];
  affected: string[];
};

export type CveFeed = {
  window: string;
  items: CveFeedItem[];
  total_count: number;
  returned: number;
  published_today_count: number;
  total_indexed: number;
  last_synced_at: string;
  as_of: string;
  ordering: string;
};

/** One Ka3kou3 template as the workbench lists it. */
export type K3Template = {
  id: string;
  name: string;
  severity: string;
  category?: string;
  description?: string;
  tags?: string[];
  controls?: string[];
  source?: string;
  safety?: string;
};

/** The HTTP exchange captured for a finding, already truncated and secret-masked SERVER-SIDE.
 *
 *  Rendered as TEXT, never as HTML: a response body is attacker-influenced content, so injecting
 *  it would turn the evidence viewer into a stored-XSS sink. `redactions` is surfaced so the
 *  reader knows the excerpt is scrubbed rather than complete. */
export type K3Poc = {
  request?: string;
  response?: string;
  redactions?: number;
  truncated?: boolean;
};

export type K3Finding = {
  id: string;
  template_id: string;
  name: string;
  severity: string;
  matched_at: string;
  host: string;
  description: string;
  cve_ids: string[];
  cwe_ids: string[];
  cvss_score: number | null;
  status: string;
  promoted_risk_id: string;
  engine?: string;
  tags?: string[];
  first_seen?: string;
  last_seen?: string;
  /** Null when no exchange was captured -- distinct from {} so the UI can say so. */
  poc?: K3Poc | null;
  remediation?: string;
  fp_reason?: string;
  fp_note?: string;
  fp_by?: string;
  last_retest_at?: string;
  last_retest_verdict?: string;
};

export type K3Run = {
  id: string;
  workspace_id: string;
  target: string;
  engine: string;
  engine_version: string;
  profile_id: string;
  templates_executed: number;
  requests_made: number;
  counts: Record<string, number>;
  errors: string[];
  started_at: string;
  findings: K3Finding[];
  new_findings?: number;
  quota_warning?: string | null;
};

export type SecurityReviewEngagement = {
  id: string;
  workspace_id: string;
  name: string;
  methodology: string;
  status: string;
  scope_assets: string[];
  scope_exclusions: string[];
  authorized_by: string;
  rules_of_engagement_ref: string;
  starts_on: string;
  ends_on: string;
  lead_tester: string;
  report_issued_at: string | null;
  report_ref: string;
  findings: number;
  is_authorized: boolean;
};

export type SecurityReviewFinding = {
  id: string;
  engagement_id: string;
  title: string;
  severity: string;
  status: string;
  asset: string;
  endpoint: string;
  description: string;
  impact: string;
  reproduction: string;
  remediation: string;
  proof: string[];
  cve_ids: string[];
  cwe_ids: string[];
  cvss_score: number | null;
  tester: string;
  verified: boolean;
  due_at: string;
  days_to_due: number | null;
  sla_state: string;
  closing_retest_id: string;
  reported_at: string | null;
};

export type SecurityReviewCapability = {
  automated: { engine: string; covers: string[] };
  specialist: {
    methodologies: Record<string, string>;
    compliance_drivers: string[];
    limits: { id: string; name: string; why: string }[];
    severities: string[];
    sla_days: Record<string, number>;
    statuses: string[];
  };
};

export type MeryCitation = {
  label?: string;
  kind?: string;
  id?: string;
  href?: string;
};

export type MeryIdentity = {
  identity: {
    name: string;
    role: string;
    languages: string[];
    capabilities: string[];
    approval_required_for: string[];
    cannot: string[];
  };
  greeting: string;
  language: string;
  quick_actions: { kind: string; label: string; prompt: string }[];
  capabilities: string[];
  client_id: string;
  user: { first_name: string; last_name: string; role: string };
  disclosure: string;
};

/** Counts for the rail pills. Kept narrow: only the fields actually rendered. */
export type NavCounts = {
  controls?: number | null;
  tests?: number | null;
  evidence?: number | null;
  policies?: number | null;
  risks?: number | null;
  vendors?: number | null;
};

export type MonitorRunLite = {
  fingerprint: string;
  score: number;
  counts: Record<string, number>;
  sources: string[];
  started_at: string;
  finished_at: string;
  results: { check_id?: string; title?: string; outcome?: string; severity?: string }[];
};

export type EvidenceAlertsEnvelope = { count: number; alerts: unknown[] };

export type RiskSummaryLite = {
  total: number;
  open: number;
  overdue: number;
  accepted_without_reason: number;
  by_status: Record<string, number>;
  by_band: Record<string, number>;
  by_category: Record<string, number>;
  by_owner: Record<string, number>;
};

export type VendorSummaryLite = {
  total: number;
  by_criticality: Record<string, number>;
  by_status: Record<string, number>;
  dpa_missing: number;
  dpa_coverage_pct: number;
  reviews_overdue: number;
};

export type PolicySummaryLite = {
  total: number;
  by_status: Record<string, number>;
  published: number;
  awaiting_approval: number;
  overdue_count: number;
  due_soon_count: number;
  with_review_date: number;
};

/** Mirrors the real /readiness payload: the denominator is TOP LEVEL, and `totals` holds
 *  only the state buckets. Getting this shape wrong produced a pill that silently never
 *  rendered, so the fields are spelled out rather than optional-guessed. */
export type ReadinessLite = {
  client_id: string;
  overall_pct: number | null;
  score_available?: boolean;
  verdict: string;
  score_basis?: string;
  weight_applicable?: number;
  weight_earned?: number;
  score_numerator_weight?: number;
  score_denominator_weight?: number;
  scope_total_weight?: number;
  assessment_coverage_pct?: number;
  assessment_weight_coverage_pct?: number;
  applicable_controls?: number;
  scope_controls?: number;
  assessed_weight?: number;
  weight_by_state?: Record<string, number>;
  weight_excluded?: number;
  weight_excluded_by_source?: Record<string, number>;
  not_applicable_by_source?: Record<string, number>;
  score_methodology?: Record<string, unknown>;
  evidence_count?: number;
  controls_with_evidence?: number;
  evidence_with_files?: number;
  evidence_by_review_state?: Record<string, number>;
  observed_totals?: Record<string, number>;
  automated_observations?: number;
  automated_signal_count?: number;
  signals_available?: boolean;
  automated_overrides?: number;
  assessment_conflicts?: number;
  human_justified_exclusions?: number;
  calculated_at?: string;
  scope_source?: string;
  scope_is_legacy?: boolean;
  catalogue_framework_count?: number;
  denominator: number;
  assessed: number;
  open_gaps: number;
  totals: {
    gap: number;
    partial: number;
    implemented: number;
    not_assessed: number;
    not_applicable: number;
  };
  frameworks?: {
    framework_id: string;
    name?: string;
    total: number;
    score_pct: number | null;
    score_available?: boolean;
  }[];
};

export type MeryProposal = {
  id: string;
  action_type: string;
  label: string;
  summary: string;
  payload: Record<string, unknown>;
  status: "pending" | "confirmed" | "cancelled" | "expired" | "failed";
  expires_at: string | null;
  result_id: string;
  result_error: string;
  can_confirm: boolean;
};

export type MeryAnswer = {
  conversation_id: string;
  text: string;
  citations: MeryCitation[];
  intent: string;
  grounded: boolean;
  engine: string;
  redacted: boolean;
};

export const apiClient = {
  /**
   * Revoke the session ON THE SERVER and clear the cookie.
   *
   * This must be awaited before navigating away. Clearing browser state alone is not logout:
   * the session lives in an httpOnly cookie that script cannot delete, so a copy of that cookie
   * taken earlier keeps working for its full lifetime until the server revokes the row. The
   * endpoint is idempotent, so calling it when already signed out is harmless.
   */
  logout: () => api<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),

  // Registration no longer returns a session: the account is created unverified and the
  // user receives a link. Typing the response as TokenOut here would have made the UI
  // call setToken(undefined) and appear to succeed.
  /**
   * Create an organisation and its first user.
   *
   * Takes a payload object rather than positional strings. The B2B onboarding fields
   * (name, job title, phone, legal name, size, country, industry, target frameworks) are
   * all optional at the API level, and a positional signature with nine arguments is a
   * defect waiting to happen: one transposed pair silently writes a phone number into
   * `job_title`. Named fields make that impossible.
   *
   * `RegisterResponse` is NOT an auth response. Registration never returns a session any
   * more -- the account is created unverified and the user gets a link. Typing it as an
   * auth response would let a caller read `access_token` and get `undefined`.
   */
  register: (payload: RegisterPayload) =>
    api<RegisterResponse>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  /** The curated frameworks the signup wizard may offer. Public, no auth. */
  signupFrameworks: () =>
    api<{
      frameworks: SignupFramework[];
      total: number;
      selection_limit: number;
      trial_plan: string;
    }>("/api/catalogue/signup-frameworks"),

  verifyEmail: (token: string) =>
    api<AuthResponse>("/api/auth/verify-email", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),

  resendVerification: (email: string) =>
    api<{ ok: boolean; message: string }>("/api/auth/resend-verification", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),

  requestPasswordReset: (email: string) =>
    api<{ ok: boolean; message: string }>("/api/auth/password-reset/request", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),

  confirmPasswordReset: (token: string, new_password: string) =>
    api<AuthResponse>("/api/auth/password-reset/confirm", {
      method: "POST",
      body: JSON.stringify({ token, new_password }),
    }),

  enrolPhone: (phone: string) =>
    api<{ ok: boolean; message: string }>("/api/auth/phone/enrol", {
      method: "POST",
      body: JSON.stringify({ phone }),
    }),

  verifyPhone: (code: string) =>
    api<{ ok: boolean; message: string }>("/api/auth/phone/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  smsChallenge: (email: string, password: string) =>
    api<{ ok: boolean; message: string }>("/api/auth/sms/challenge", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  loginWithSms: (email: string, password: string, code: string) =>
    api<AuthResponse>("/api/auth/login/sms", {
      method: "POST",
      body: JSON.stringify({ email, password, code }),
    }),

  // Two legitimate answers: a session, or an MFA-enrolment credential when the
  // workspace enforces MFA and this user has not enrolled. Typing this as AuthResponse
  // alone made the enrolment branch unreachable to the compiler.
  // ───────────────────────────────────────────────── rail counts & pillars
  /**
   * The latest monitoring run, or null when the workspace has never been scanned.
   *
   * ASKS /monitor/status FIRST. `/monitor/latest` answers 404 when nothing exists, which is
   * correct REST but ALWAYS logs a network error in the browser console -- `.catch()` cannot
   * suppress that. Gating on a 200 status probe means a healthy new workspace makes no
   * failing request at all, while `/monitor/latest` keeps its contract for callers that want
   * to distinguish absence.
   */
  monitorLatest: async (clientId: string): Promise<MonitorRunLite | null> => {
    const status = await api<{ has_run: boolean; started_at: string | null }>(
      `/api/clients/${clientId}/monitor/status`,
    ).catch(() => null);
    if (!status?.has_run) return null;
    return api<MonitorRunLite>(`/api/clients/${clientId}/monitor/latest`);
  },

  evidenceAlerts: (clientId: string) =>
    api<EvidenceAlertsEnvelope>(`/api/clients/${clientId}/evidence/alerts`),

  riskSummary: () => api<RiskSummaryLite>("/api/risks/summary"),

  vendorSummary: () => api<VendorSummaryLite>("/api/vendors/summary"),

  policySummary: (clientId: string) =>
    api<PolicySummaryLite>(`/api/clients/${clientId}/policies/summary`),

  readiness: (clientId: string) => api<ReadinessLite>(`/api/clients/${clientId}/readiness`),

  // ─────────────────────────────────────────────────────────── Mery copilot
  //
  // The drawer calls `mery()` once on open and gets identity + greeting + chips in a
  // single round-trip, so it never renders three sequential skeletons before showing
  // anything.
  mery: (params: { lang?: string; current_route?: string; client_id?: string } = {}) => {
    const q = new URLSearchParams();
    if (params.lang) q.set("lang", params.lang);
    if (params.current_route) q.set("current_route", params.current_route);
    if (params.client_id) q.set("client_id", params.client_id);
    const tail = q.toString();
    return api<MeryIdentity>(`/api/ai/mery${tail ? `?${tail}` : ""}`);
  },

  /**
   * Mery action proposals.
   *
   * THREE CALLS, ONE ROW BETWEEN THEM. `propose` mutates nothing; the UI must render a
   * card and require an explicit click before `confirm`. A single call with a
   * `confirmed: true` field would let a client skip the human, which is the whole point
   * of the feature.
   */
  meryActions: () =>
    api<{ actions: { type: string; label: string; requires: string[] }[]; ttl_minutes: number }>(
      "/api/ai/actions",
    ),

  meryProposeAction: (body: {
    action_type: string;
    client_id: string;
    payload: Record<string, unknown>;
    conversation_id?: string;
  }) =>
    api<MeryProposal>("/api/ai/actions/propose", {
      method: "POST",
      body: JSON.stringify(body),
    }),

  meryConfirmAction: (id: string) =>
    api<MeryProposal & { created_id: string }>(`/api/ai/actions/${id}/confirm`, {
      method: "POST",
      body: JSON.stringify({}),
    }),

  meryCancelAction: (id: string) =>
    api<MeryProposal>(`/api/ai/actions/${id}/cancel`, {
      method: "POST",
      body: JSON.stringify({}),
    }),

  meryChat: (body: {
    message: string;
    client_id?: string;
    lang?: string;
    conversation_id?: string;
  }) =>
    api<MeryAnswer>("/api/ai/chat", { method: "POST", body: JSON.stringify(body) }),

  meryConversations: () =>
    api<{ conversations: { id: string; title: string; updated_at: string | null }[]; total: number }>(
      "/api/ai/conversations",
    ),

  meryConversation: (id: string) =>
    api<{
      id: string;
      title: string;
      messages: {
        id: string;
        role: string;
        content: string;
        intent: string;
        citations: MeryCitation[];
        grounded: boolean;
        engine: string;
        created_at: string | null;
      }[];
    }>(`/api/ai/conversations/${id}`),

  meryDeleteConversation: (id: string) =>
    api<{ id: string; deleted: boolean }>(`/api/ai/conversations/${id}`, { method: "DELETE" }),

  /**
   * Ask whether an address should use a password or an identity provider.
   *
   * Enumeration-safe on the server: an unknown address and an address whose workspace has
   * no SSO return the identical `{auth_mode:"password"}`, so this cannot be used to probe
   * for accounts. Only an enabled SSO configuration is distinguishable, which is
   * unavoidable because the button has to render.
   */
  discover: (email: string) =>
    api<{
      auth_mode: "password" | "sso";
      protocol?: string;
      label?: string;
      tenant_slug?: string;
    }>("/api/auth/discover", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),

  // ───────────────────────────────────────────────────────────── MFA enrolment
  //
  // The account panel enrols a second factor in place, so a Moroccan buyer is not
  // sent to another screen to do the one thing a security review asks about first.
  // The contract is two steps on purpose: /totp/setup mints a secret and leaves the
  // factor DISABLED, /totp/verify proves it and only then enables it and issues
  // recovery codes. A set of codes minted before the factor is proven would replace
  // the codes the user could still use to prove the old one.
  totpSetup: (proof?: { password?: string; code?: string; recovery_code?: string }) =>
    api<{ secret: string; uri: string }>(
      "/api/auth/totp/setup",
      { method: "POST", body: JSON.stringify(proof || {}) },
    ),
  totpVerify: (code: string) =>
    api<{ totp_enabled: boolean; recovery_codes: string[]; recovery_codes_note: string }>(
      "/api/auth/totp/verify",
      { method: "POST", body: JSON.stringify({ code }) },
    ),
  totpDisable: (proof: { password: string; code: string }) =>
    api<{ totp_enabled: boolean }>(
      "/api/auth/totp/disable",
      { method: "POST", body: JSON.stringify(proof) },
    ),
  login: (email: string, password: string, totp_code?: string) =>
    api<LoginResponse>(
      "/api/auth/login",
      { method: "POST", body: JSON.stringify({ email, password, totp_code }) },
    ),
  // ──────────────────────────────────────────────────────── security testing
  reviewCapability: () => api<SecurityReviewCapability>("/api/security-review/capability"),

  reviewEngagements: () =>
    api<{ engagements: SecurityReviewEngagement[]; count: number }>("/api/security-review/engagements"),

  reviewEngagement: (id: string) =>
    api<SecurityReviewEngagement & { finding_rows: SecurityReviewFinding[] }>(
      `/api/security-review/engagements/${id}`),

  reviewCreateEngagement: (workspaceId: string, body: Record<string, unknown>) =>
    api<SecurityReviewEngagement>(
      `/api/security-review/engagements?workspace_id=${workspaceId}`,
      { method: "POST", body: JSON.stringify(body) }),

  reviewPatchEngagement: (id: string, body: Record<string, unknown>) =>
    api<SecurityReviewEngagement>(`/api/security-review/engagements/${id}`,
      { method: "PATCH", body: JSON.stringify(body) }),

  reviewAddFinding: (engagementId: string, body: Record<string, unknown>) =>
    api<SecurityReviewFinding>(`/api/security-review/engagements/${engagementId}/findings`,
      { method: "POST", body: JSON.stringify(body) }),

  reviewRetest: (findingId: string, body: { outcome: string; observed: string; artifact_key?: string }) =>
    api<{ retest_id: string; outcome: string; finding: SecurityReviewFinding }>(
      `/api/security-review/findings/${findingId}/retest`,
      { method: "POST", body: JSON.stringify(body) }),

  reviewReport: (id: string) =>
    api<Record<string, unknown>>(`/api/security-review/engagements/${id}/report`),

  // ─────────────────────────────────────────────── CVE feed & Ka3kou3
  cveFeed: (window: "today" | "7d" | "30d" | "all", opts?: {
    severity?: string; kevOnly?: boolean; q?: string; limit?: number; offset?: number;
  }) => {
    const p = new URLSearchParams({ window, limit: String(opts?.limit ?? 50) });
    if (opts?.severity) p.set("severity", opts.severity);
    if (opts?.kevOnly) p.set("kev_only", "true");
    if (opts?.q) p.set("q", opts.q);
    if (opts?.offset) p.set("offset", String(opts.offset));
    return api<CveFeed>("/api/cve/feed?" + p.toString());
  },

  k3Status: () =>
    api<{ engine: string; version: string; available: boolean; kind: string;
          corpus: { count: number; by_severity: Record<string, number>; integrity: string } }>(
      "/api/ka3kou3/status"),

  k3Templates: (opts?: { severity?: string; q?: string; tags?: string }) => {
    const p = new URLSearchParams();
    if (opts?.severity) p.set("severity", opts.severity);
    if (opts?.q) p.set("q", opts.q);
    if (opts?.tags) p.set("tags", opts.tags);
    const qs = p.toString();
    return api<{ templates: K3Template[]; builtin_count: number; custom_count: number;
                total_count: number }>("/api/ka3kou3/templates" + (qs ? "?" + qs : ""));
  },

  k3Scan: (body: {
    workspace_id: string;
    target: string;
    profile_id?: string;
    template_ids?: string[];
    tags?: string[];
    rate_limit_rps?: number;
    wall_clock_budget_s?: number;
    request_timeout_s?: number;
  }) =>
    api<K3Run>("/api/ka3kou3/scan", { method: "POST", body: JSON.stringify(body) }),

  k3Runs: (workspaceId?: string) =>
    api<{ runs: Omit<K3Run, "findings">[]; count: number }>(
      "/api/ka3kou3/runs" + (workspaceId ? `?workspace_id=${workspaceId}` : "")),

  k3Promote: (findingId: string, body?: { title?: string }) =>
    api<{ risk_id: string; created: boolean }>(
      `/api/ka3kou3/findings/${findingId}/promote-risk`,
      { method: "POST", body: JSON.stringify(body ?? {}) }),

  // ---- 2a registers: access reviews, incidents, BCP, training ---------------------
  // Four registers that existed on the server and were reachable from NOTHING in the UI.
  // They are grouped here because they share a shape: a per-client table with a close/decide act.
  listAccessReviews: (clientId: string) =>
    api<AccessReview[]>(
      `/api/clients/${clientId}/access-reviews`),

  listIncidents: (clientId: string) =>
    api<Incident[]>(
      `/api/clients/${clientId}/incidents`),

  closeIncident: (clientId: string, incidentId: string) =>
    api<unknown>(`/api/clients/${clientId}/incidents/${incidentId}/close`,
      { method: "POST" }),

  listBcpPlans: (clientId: string) =>
    api<BcpPlan[]>(`/api/clients/${clientId}/bcp-plans`),

  listTrainingRecords: (clientId: string) =>
    api<TrainingRecord[]>(`/api/clients/${clientId}/training-records`),

  // ---- 2g/2h workbench -------------------------------------------------------------
  // The authorization gate is a REAL server check (403), not merely a disabled button. The UI
  // disables the launch control as a courtesy; the server refuses regardless. Trusting a
  // disabled attribute alone would make the whole control advisory.
  scanAuthorization: (clientId: string) =>
    api<{ authorization_confirmed: boolean; confirmed_at: string; confirmed_by: string;
          scope: string }>(`/api/clients/${clientId}/scan-authorization`),

  confirmScanAuthorization: (clientId: string, scope: string) =>
    api<{ authorization_confirmed: boolean; confirmed_at: string; confirmed_by: string;
          scope: string }>(`/api/clients/${clientId}/scan-authorization`, {
      method: "POST", body: JSON.stringify({ scope }),
    }),

  revokeScanAuthorization: (clientId: string) =>
    api<{ authorization_confirmed: boolean }>(`/api/clients/${clientId}/scan-authorization`, {
      method: "DELETE",
    }),

  /** GRC readiness AND pentest posture together.
   *
   *  Every figure is `number | null`, and the UI MUST render null as "Unknown": a workspace
   *  that has never been scanned has UNKNOWN posture, not a posture of zero. Rendering 0 would
   *  make an untested client look identical to a fully-tested clean one. */
  posture: (clientId: string) =>
    api<{
      grc: { readiness_pct: number | null; controls_total: number; controls_implemented: number };
      pentest: {
        scanned: boolean; last_scan_at: string | null; open_findings: number | null;
        by_severity: Record<string, number> | null;
        authorization_confirmed: boolean; authorized_scope: string;
      };
    }>(`/api/clients/${clientId}/posture`),

  scanFindings: (clientId: string, opts?: { severity?: string; status?: string }) => {
    const p = new URLSearchParams();
    if (opts?.severity) p.set("severity", opts.severity);
    if (opts?.status) p.set("status", opts.status);
    const qs = p.toString();
    return api<K3Finding[]>(`/api/clients/${clientId}/scan/findings` + (qs ? "?" + qs : ""));
  },

  triageFinding: (
    clientId: string, findingId: string,
    body: { status: string; reason?: string; note?: string },
  ) =>
    api<unknown>(`/api/clients/${clientId}/scan/findings/${findingId}`, {
      method: "PATCH", body: JSON.stringify(body),
    }),

  /** Retest runs ONE template, never the corpus: answering "is THIS still there" with 102
   *  templates is an unrequested scan of a production host. "unverified" is a distinct verdict
   *  from "fixed" so a network blip cannot close a real finding. */
  retestFinding: (clientId: string, findingId: string) =>
    api<{ verdict: "fixed" | "still_present" | "unverified"; at?: string; detail?: string }>(
      `/api/clients/${clientId}/scan/findings/${findingId}/retest`, { method: "POST" }),

  findingControls: (clientId: string, findingId: string) =>
    api<{ mappings: { framework: string; control: string; rationale: string;
                      status: string; rule_id: string }[] }>(
      `/api/clients/${clientId}/scan/findings/${findingId}/controls`),

  confirmFindingControl: (
    clientId: string, findingId: string, body: { framework: string; control: string },
  ) =>
    api<{ confirmed: unknown[] }>(
      `/api/clients/${clientId}/scan/findings/${findingId}/controls/confirm`, {
        method: "POST", body: JSON.stringify(body),
      }),

  // ─────────────────────────────────────────────────────── profile & avatar
  profile: () => api<UserProfile>("/api/users/me"),

  updateProfile: (body: ProfileUpdate) =>
    api<UserProfile>("/api/users/me", { method: "PATCH", body: JSON.stringify(body) }),

  uploadAvatar: (file: File) => {
    const form = new FormData();
    form.append("file", file);
    // No Content-Type header: the browser sets multipart/form-data WITH its boundary.
    // Choosing it manually drops the boundary and the server cannot parse the body.
    return api<UserProfile>("/api/users/me/avatar", { method: "POST", body: form });
  },

  deleteAvatar: () =>
    api<void>("/api/users/me/avatar", { method: "DELETE" }),

  me: () =>
    api<{ id: string; email: string; role: string; tenant_name: string; totp_enabled: boolean }>(
      "/api/auth/me",
    ),
  clients: () => api<ClientRow[]>("/api/clients"),
  scores: (clientId: string) => api<Score[]>(`/api/clients/${clientId}/score`),
  latestMonitor: (clientId: string) =>
    api<MonitorRun>(`/api/clients/${clientId}/monitor/latest`),
  runMonitor: (clientId: string) =>
    api<MonitorRun>(`/api/clients/${clientId}/monitor/run`, { method: "POST" }),

  /**
   * Recompute control states from every recorded evidence source.
   *
   * `dryRun` performs the full computation and returns the same counters WITHOUT writing, so a UI
   * can show "what would change" before a user commits. Idempotent either way.
   */
  reconcile: (clientId: string, dryRun = false) =>
    api<ReconcileResult>(
      `/api/clients/${clientId}/reconcile${dryRun ? "?dry_run=true" : ""}`,
      { method: "POST" }),

  /** Per-framework coverage: how many controls exist, and how each is currently settled. */
  frameworkCoverage: (clientId: string) =>
    api<Record<string, unknown>>(`/api/clients/${clientId}/frameworks/coverage`),
  frameworkSelection: (clientId: string) =>
    api<{ client_id: string; framework_ids: string[] }>(`/api/clients/${clientId}/framework-selection`),
  saveFrameworkSelection: (clientId: string, frameworkIds: string[]) =>
    api<{ client_id: string; framework_ids: string[] }>(`/api/clients/${clientId}/framework-selection`, {
      method: "PUT",
      body: JSON.stringify({ framework_ids: frameworkIds }),
    }),
  checks: () =>
    api<{ id: string; title: string; source: string; severity: string; remediation: string }[]>(
      "/api/checks",
    ),
  ask: (clientId: string, question: string, polish = false) =>
    api<AgentAnswer>(`/api/clients/${clientId}/agent/ask`, {
      method: "POST",
      body: JSON.stringify({ question, polish }),
    }),
  agentSuggestions: () =>
    api<{ suggestions: string[] }>("/api/agent/suggestions"),
  agentContext: (clientId: string) =>
    api<Record<string, unknown>>(`/api/clients/${clientId}/agent/context`),

  // ── Clients ────────────────────────────────────────────────────────────
  // createClient sends the gate facts explicitly. They decide which frameworks
  // apply, so a form that omits them silently over-charges the client.
  createClient: (body: Record<string, unknown>) =>
    api<ClientRow>("/api/clients", { method: "POST", body: JSON.stringify(body) }),
  client: (clientId: string) => api<ClientRow>(`/api/clients/${clientId}`),
  updateClient: (clientId: string, body: Record<string, unknown>) =>
    api<ClientRow>(`/api/clients/${clientId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),

  // ── Frameworks ──────────────────────────────────────────────────────────
  frameworks: () => api<FrameworkRow[]>("/api/frameworks"),
  framework: (fid: string) =>
    api<FrameworkRow & { controls: ControlRow[] }>(`/api/frameworks/${fid}`),

  // ── Controls, state and evidence ────────────────────────────────────────
  controlStates: (clientId: string, fid: string) =>
    api<ControlState[]>(`/api/clients/${clientId}/frameworks/${fid}/state`),
  setControlState: (
    clientId: string,
    fid: string,
    controlId: string,
    body: { state: string; notes?: string; owner?: string; due?: string },
  ) =>
    api<ControlState>(
      `/api/clients/${clientId}/frameworks/${fid}/controls/${encodeURIComponent(controlId)}`,
      { method: "PUT", body: JSON.stringify(body) },
    ),
  addEvidence: (
    clientId: string,
    fid: string,
    controlId: string,
    body: { kind: string; summary: string; source: string },
  ) =>
    // The endpoint returns the full `EvidenceOut`, not just an id. Declaring
    // `{ id: string }` forced every caller to invent the digest and review dates
    // locally, which is how a fabricated `created_at` reached the ledger view.
    api<EvidenceRow>(
      `/api/clients/${clientId}/frameworks/${fid}/controls/${encodeURIComponent(controlId)}/evidence`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  evidence: (clientId: string) =>
    api<EvidenceRow[]>(`/api/clients/${clientId}/evidence`),

  // ── Engagements (offensive, gated behind RoE) ───────────────────────────
  engagementCatalogue: () => api<Record<string, unknown>>("/api/engagements/catalogue"),
  engagementSummary: () => api<Record<string, unknown>>("/api/engagements/summary"),
  engagements: (clientId: string) =>
    api<EngagementRow[]>(`/api/clients/${clientId}/engagements`),
  createEngagement: (clientId: string, body: Record<string, unknown>) =>
    api<EngagementRow>(`/api/clients/${clientId}/engagements`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateEngagement: (clientId: string, id: string, body: Record<string, unknown>) =>
    api<EngagementRow>(`/api/clients/${clientId}/engagements/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  scopeCheck: (clientId: string, id: string, host: string) =>
    api<{ in_scope: boolean; reason: string }>(
      `/api/clients/${clientId}/engagements/${id}/scope-check`,
      { method: "POST", body: JSON.stringify({ host }) },
    ),
  testers: () => api<TesterRow[]>("/api/testers"),

  // ── Billing ──────────────────────────────────────────────────────────���───
  // The plan list is data on the server: this file never holds a price, so a
  // price change cannot disagree with the invoice.
  billingPlans: () => api<BillingPlans>("/api/billing/plans"),
  billingSubscription: () => api<BillingSubscription>("/api/billing/subscription"),
  billingUsage: () => api<BillingUsage>("/api/billing/usage"),
  billingCheckout: (plan_id: string, interval: "month" | "year") =>
    api<BillingCheckout>("/api/billing/checkout", {
      method: "POST",
      body: JSON.stringify({ plan_id, interval }),
    }),
  billingPortal: () =>
    api<BillingPortal>("/api/billing/portal", { method: "POST", body: "{}" }),

  // ── Invoice requests ──────────────────────────────────────────────────────
  // The commercial path that works on every deployment: a workspace admin asks
  // for an invoice and the billing desk answers. Both calls are admin-only on
  // the server, so a 403 returned here is a real answer, not a broken request.
  billingInvoiceRequests: () =>
    api<InvoiceRequest[]>("/api/billing/invoice-requests"),
  billingInvoiceRequest: (body: InvoiceRequestInput) =>
    api<InvoiceRequest>("/api/billing/invoice-requests", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

// ── Types the pages consume ───────────────────────────────────────────────
// Declared here rather than in each page so a field added to the API surfaces as
// a type error at every call site that must handle it.

export type FrameworkRow = {
  id: string;
  name: string;
  version: string;
  locale: string;
  control_count: number;
  category: string;
  description: string;
  authority: string;
  granularity: string;
  coverage_note: string;
  custom: boolean;
  disclaimer: string;
  region: string;
  catalogue_type: "curated" | "reference";
  sector: string;
  source_url: string;
};

export type ControlRow = {
  id: string;
  title: string;
  ref: string;
  theme: string;
  objective: string;
  weight: number;
  applicability: string;
  condition: string;
  evidence: string[];
  maps_to: string[];
};

export type ControlState = {
  control_id: string;
  framework_id: string;
  state: string;
  notes: string;
  reconciliation_notes?: string;
  owner: string;
  due: string;
  signed_off_by: string;
  signed_off_at?: string | null;
  updated_at?: string | null;
  evidence_count: number;
  observed_state?: string;
  score_state?: string;
  human_assessed?: boolean;
  signals_available?: boolean;
  applies: boolean;
  reason: string;
  not_applicable: boolean;
  ref: string;
  title: string;
  theme: string;
  objective: string;
  weight: number;
  evidence_expected: string[];
  maps_to: string[];
};

/**
 * One evidence record, mirroring `schemas.EvidenceOut` exactly.
 *
 * The previous shape declared only `created_at`. The API has always returned
 * `collected_at`, the SHA-256 digest, the review cadence, the next review date, the
 * expiry and the derived `review_state`. Declaring fewer fields than the server
 * sends is not a harmless narrowing here: `created_at` was never present, so any
 * screen reading it printed a blank date for every item, and the digest and review
 * date -- the two facts that make evidence auditable -- were unreachable from a
 * typed component.
 */
export type EvidenceRow = {
  id: string;
  framework_id: string;
  control_id: string;
  kind: string;
  summary: string;
  source: string;
  /** SHA-256 of the content. The tamper-evidence claim rests on this value. */
  sha256: string;
  /** When the evidence was collected (ISO 8601). */
  collected_at: string;
  review_cadence_days: number;
  /** Null means no review has been scheduled -- not that it is current. */
  next_review_at?: string | null;
  /** Null means no expiry is recorded -- not that it never expires. */
  expires_at?: string | null;
  /** `current` | `due_soon` | `overdue` | `expired` | `flagged` */
  review_state: string;
  artifact_filename?: string | null;
  artifact_bytes?: number | null;
  artifact_content_type?: string | null;
  artifact_sha256?: string | null;
  artifact_version?: number | null;
  artifact_uploaded_at?: string | null;
  /** Redacted monitor payload, returned only after the server re-verifies its digest. */
  monitor_snapshot?: Record<string, unknown> | null;
  snapshot_sha256?: string | null;
  snapshot_verified?: boolean | null;
};

export type EngagementRow = {
  id: string;
  client_id: string;
  type_id: string;
  status: string;
  title: string;
  scope_hosts: string[];
  scope_notes: string;
  out_of_scope: string[];
  scope_signed: boolean;
  authorisation_ref: string;
  authorisation_contact: string;
  emergency_contact: string;
  window_start: string;
  window_end: string;
  tester: string;
  price_mad: number;
  price_eur: number;
  days: number;
  started_at?: string;
  delivered_at?: string;
};

export type TesterRow = {
  id: string;
  name: string;
  kind: string;
  certifications: string[];
  active: boolean;
};

// ── Billing types ───────────────────────────────────────────────────────────
// Appended at the end of the file on purpose: several pages are being written
// against this module at once, so new declarations go below existing ones and
// nothing above is reordered.

export type BillingPlan = {
  id: string;
  name: string;
  tagline: string;
  price_mad: number;
  price_eur: number;
  price_mad_annual: number;
  price_eur_annual: number;
  interval: "month" | "year" | string;
  price_on_application: boolean;
  /** Plan price plus Moroccan TVA, so the page can show the real invoice total. */
  price_mad_with_vat: number;
  /** Annual price plus TVA. Present on every plan the API returns. */
  price_mad_annual_with_vat: number;
  annual_saving_pct: number;
  annual_saving_mad: number;
  frameworks_included: number;
  framework_note: string;
  /** 0 means unlimited. */
  clients_included: number;
  /** 0 means unlimited. */
  seats: number;
  features: string[];
  highlighted: boolean;
  cta: string;
};

export type BillingPlans = {
  plans: BillingPlan[];
  currency_note: string;
  tax_note: string;
  annual_note: string;
  vat_rate_pct: number;
  mad_per_eur: number;
};


/** An access-review campaign. `items_total`/`items_decided` drive the completion bar. */
export type AccessReview = {
  id: string;
  name: string;
  status: string;
  started_on?: string;
  due_on?: string;
  closed_at?: string;
  items_total?: number;
  items_decided?: number;
};

/** An incident. `hours_remaining` is computed server-side and can be negative (overdue). */
export type Incident = {
  id: string;
  title: string;
  severity: string;
  status: string;
  detected_at?: string;
  notify_due_at?: string;
  hours_remaining?: number | null;
  notified_authority?: boolean;
};

/** A business-continuity plan. `last_tested_on` empty means NEVER TESTED, not "passed". */
export type BcpPlan = {
  id: string;
  title: string;
  status: string;
  rto_hours?: number | null;
  rpo_hours?: number | null;
  last_tested_on?: string;
  owner?: string;
};

/** A training/completion record. */
export type TrainingRecord = {
  id: string;
  person: string;
  course: string;
  completed_on?: string;
  expires_on?: string;
  status?: string;
};

export type BillingSubscription = {
  plan: string;
  plan_name: string;
  status: string;
  interval: string;
  seats_included: number;
  seats_used: number;
  clients_included: number;
  frameworks_included: number;
  trial_ends_at: string;
  renewal_date: string;
  amount_mad: number;
  amount_eur: number;
  amount_mad_with_vat: number;
  tax_note: string;
  /** Says plainly whether this is read from a subscription record or derived. */
  note: string;
};

export type BillingCheckout = {
  configured: boolean;
  plan_id: string;
  interval: string;
  amount_mad: number;
  amount_eur: number;
  amount_mad_with_vat: number;
  checkout_url: string | null;
  message: string;
  tax_note: string;
};

export type BillingPortal = {
  configured: boolean;
  portal_url: string | null;
  message: string;
};

export type BillingUsageMetric = {
  key: string;
  label: string;
  used: number;
  /** 0 means unlimited — and therefore no meaningful percentage. */
  limit: number;
  pct: number | null;
};

export type BillingUsage = {
  plan: string;
  plan_name: string;
  metrics: BillingUsageMetric[];
  note: string;
};

// ══════════════════════════════════════════════════════════════════════════════
// Product registers: vendors, risks, personnel, commitments, AI systems
//
// Appended as one block so the two other workers editing this file never have to

// ─── Reconcile: automated evidence -> control state ───────────────────────────────
//
// These wrap `reconcile_service.sync_control_states_from_evidence`, which ALREADY existed and was
// fully tested but was reachable from no screen. That is why a workspace with connected monitors
// still showed every framework as "Not scored": the bridge ran only from background write paths.
// Exposing it is the fix -- not a second evaluator.

export type ReconcileFramework = {
  framework_id: string;
  framework_name?: string;
  total: number;
  applicable?: number;
  assessed?: number;
  score_available?: boolean;
  score_pct: number | null;
  score_basis?: string;
  score_numerator_weight?: number;
  score_denominator_weight?: number;
  automated_overrides?: number;
  signals_available?: boolean;
  gap: number;
  partial: number;
  implemented: number;
  not_assessed: number;
  not_applicable: number;
};

export type ReconcileResult = {
  client_id: string;
  created: number;
  updated: number;
  unchanged: number;
  gaps: number;
  partial: number;
  implemented: number;
  not_assessed: number;
  not_applicable: number;
  conflicts: number;
  by_source: Record<string, number>;
  frameworks: ReconcileFramework[];
  observation_frameworks?: Record<string, unknown>[];
  observation_counts?: Record<string, unknown>;
  readiness?: Record<string, unknown>;
  duration_ms: number;
};

// reconcile an insertion point. Nothing above this line is reordered.
// ══════════════════════════════════════════════════════════════════════════════

// ── Vendors ──────────────────────────────────────────────────────────────────
export type RiskComponent = {
  key: string;
  label: string;
  points: number;
  detail: string;
};

export type VendorRisk = {
  score: number;
  band: string;
  components: RiskComponent[];
  review_overdue: boolean;
  review_days_overdue: number | null;
  dpa_required: boolean;
};

export type Vendor = {
  id: string;
  name: string;
  category: string;
  criticality: string;
  data_access: string;
  country: string;
  dpa_signed: boolean;
  dpa_ref: string;
  security_review_at: string;
  review_due: string;
  status: string;
  notes: string;
  risk_score: number;
  risk_band: string;
  risk: VendorRisk;
  created_at: string;
  updated_at: string;
};

export type VendorSummary = {
  total: number;
  by_criticality: Record<string, number>;
  by_status: Record<string, number>;
  dpa_required: number;
  dpa_signed: number;
  dpa_missing: number;
  dpa_coverage_pct: number;
  reviews_overdue: number;
  reviews_never_scheduled: number;
  high_risk: number;
  top_vendors: Vendor[];
  note: string;
};

// ── Risks ────────────────────────────────────────────────────────────────────
export type Risk = {
  id: string;
  title: string;
  description: string;
  category: string;
  likelihood: number;
  impact: number;
  inherent_score: number;
  inherent_band: string;
  controls: string;
  residual_likelihood: number;
  residual_impact: number;
  residual_score: number;
  residual_band: string;
  reduction: number;
  reduction_pct: number;
  owner: string;
  status: string;
  due: string;
  due_in_days: number | null;
  overdue: boolean;
  acceptance_reason: string;
  framework_refs: string[];
  mapped: boolean;
  created_at: string;
  updated_at: string;
};

export type RiskSummary = {
  total: number;
  open: number;
  by_status: Record<string, number>;
  by_band: Record<string, number>;
  by_category: Record<string, number>;
  by_owner: Record<string, number>;
  accepted_without_reason: number;
  overdue: number;
  unmapped: number;
  avg_residual: number;
  top_residual: Risk[];
  note: string;
};

// ── Personnel ────────────────────────────────────────────────────────────────
export type Person = {
  id: string;
  full_name: string;
  email: string;
  role: string;
  department: string;
  employment: string;
  start_date: string;
  end_date: string;
  security_training_at: string;
  background_check: boolean;
  mfa_enabled: boolean;
  access_review_at: string;
  privileged: boolean;
  status: string;
  notes: string;
  training_age_months: number | null;
  training_lapsed: boolean;
  access_review_age_days: number | null;
  access_review_stale: boolean;
  needs_attention: boolean;
  created_at: string;
  updated_at: string;
};

export type PersonnelSummary = {
  total: number;
  by_status: Record<string, number>;
  by_employment: Record<string, number>;
  active_headcount: number;
  contractors: number;
  mfa_gaps: number;
  mfa_coverage_pct: number;
  training_lapses: number;
  privileged_count: number;
  privileged_stale_review: number;
  background_check_missing: number;
  offboarding: number;
  attention_list: Person[];
  note: string;
};

export type RevocationItem = {
  key: string;
  label: string;
  reason: string;
  required: boolean;
};

export type OffboardResult = {
  person: Person;
  checklist: RevocationItem[];
  required_count: number;
  note: string;
};

// ── Commitments ──────────────────────────────────────────────────────────────
export type Commitment = {
  id: string;
  customer_name: string;
  commitment: string;
  source: string;
  due_date: string;
  status: string;
  framework_refs: string[];
  evidence_note: string;
  mapped: boolean;
  overdue: boolean;
  due_in_days: number | null;
  near_due: boolean;
  created_at: string;
  updated_at: string;
};

export type CommitmentSummary = {
  total: number;
  by_status: Record<string, number>;
  by_source: Record<string, number>;
  by_customer: Record<string, number>;
  customers: number;
  unmapped: number;
  mapping_pct: number;
  breached: number;
  at_risk: number;
  not_tracked: number;
  overdue: number;
  near_due: Commitment[];
  note: string;
};

// ── AI systems ───────────────────────────────────────────────────────────────
export type AISystem = {
  id: string;
  name: string;
  purpose: string;
  vendor: string;
  risk_class: string;
  annex_iii: boolean;
  human_oversight: boolean;
  data_used: string;
  model_ref: string;
  deployed: boolean;
  assessment_at: string;
  notes: string;
  prohibition_review: string;
  assessment_age_days: number | null;
  assessment_stale: boolean;
  oversight_required: boolean;
  oversight_gap: boolean;
  created_at: string;
  updated_at: string;
};

export type AISummary = {
  total: number;
  deployed: number;
  by_risk_class: Record<string, number>;
  annex_iii: number;
  prohibited_deployed: number;
  oversight_gaps: number;
  stale_assessments: number;
  unassessed: number;
  attention: AISystem[];
  note: string;
};

/**
 * The five product registers.
 *
 * Every list method takes the same optional filter object, so a page can pass
 * only what its own filter strip offers. Filters are sent as query parameters
 * rather than being applied in the browser: the server owns the tenant scope.
 */
function _qs(params: Record<string, string | boolean | undefined>): string {
  const parts = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`);
  return parts.length ? `?${parts.join("&")}` : "";
}

export const productApi = {
  // Vendors
  vendors: (f?: { criticality?: string; status?: string; dpa?: boolean; overdue?: boolean }) =>
    api<Vendor[]>(`/api/vendors${_qs(f || {})}`),
  vendorSummary: () => api<VendorSummary>("/api/vendors/summary"),
  vendor: (id: string) => api<Vendor>(`/api/vendors/${id}`),
  createVendor: (body: Record<string, unknown>) =>
    api<Vendor>("/api/vendors", { method: "POST", body: JSON.stringify(body) }),
  updateVendor: (id: string, body: Record<string, unknown>) =>
    api<Vendor>(`/api/vendors/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteVendor: (id: string) =>
    api<void>(`/api/vendors/${id}`, { method: "DELETE" }),

  // Risks
  risks: (f?: { status?: string; owner?: string; category?: string }) =>
    api<Risk[]>(`/api/risks${_qs(f || {})}`),
  riskSummary: () => api<RiskSummary>("/api/risks/summary"),
  risk: (id: string) => api<Risk>(`/api/risks/${id}`),
  createRisk: (body: Record<string, unknown>) =>
    api<Risk>("/api/risks", { method: "POST", body: JSON.stringify(body) }),
  updateRisk: (id: string, body: Record<string, unknown>) =>
    api<Risk>(`/api/risks/${id}`, { method: "PATCH", body: JSON.stringify(body) }),

  // Personnel
  personnel: (f?: { status?: string; department?: string; privileged?: boolean; attention?: boolean }) =>
    api<Person[]>(`/api/personnel${_qs(f || {})}`),
  personnelSummary: () => api<PersonnelSummary>("/api/personnel/summary"),
  person: (id: string) => api<Person>(`/api/personnel/${id}`),
  createPerson: (body: Record<string, unknown>) =>
    api<Person>("/api/personnel", { method: "POST", body: JSON.stringify(body) }),
  updatePerson: (id: string, body: Record<string, unknown>) =>
    api<Person>(`/api/personnel/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  offboard: (id: string) =>
    api<OffboardResult>(`/api/personnel/${id}/offboard`, { method: "POST" }),

  // Commitments
  commitments: (f?: { status?: string; customer?: string; source?: string; unmapped?: boolean }) =>
    api<Commitment[]>(`/api/commitments${_qs(f || {})}`),
  commitmentSummary: () => api<CommitmentSummary>("/api/commitments/summary"),
  commitment: (id: string) => api<Commitment>(`/api/commitments/${id}`),
  createCommitment: (body: Record<string, unknown>) =>
    api<Commitment>("/api/commitments", { method: "POST", body: JSON.stringify(body) }),
  updateCommitment: (id: string, body: Record<string, unknown>) =>
    api<Commitment>(`/api/commitments/${id}`, { method: "PATCH", body: JSON.stringify(body) }),

  // AI systems
  aiSystems: (f?: { risk_class?: string; deployed?: boolean; annex_iii?: boolean }) =>
    api<AISystem[]>(`/api/ai-systems${_qs(f || {})}`),
  aiSummary: () => api<AISummary>("/api/ai-systems/summary"),
  aiSystem: (id: string) => api<AISystem>(`/api/ai-systems/${id}`),
  createAISystem: (body: Record<string, unknown>) =>
    api<AISystem>("/api/ai-systems", { method: "POST", body: JSON.stringify(body) }),
  updateAISystem: (id: string, body: Record<string, unknown>) =>
    api<AISystem>(`/api/ai-systems/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
};

/* ============================================================================
 * Trust centre, policy register, questionnaires
 *
 * APPENDED. Everything below belongs to the trust/policies/questionnaires
 * surfaces; it is added at the end of the file because other workstreams also
 * append here, and an insertion in the middle is a merge conflict waiting to
 * happen.
 *
 * The two shapes worth reading:
 *
 *   TrustCenterPublic — the exact allowlist the backend publishes. Note what is
 *   missing: no control IDs, no percentages, no evidence hashes, no tenant
 *   identifiers. If a field is added here it becomes public, so add with care.
 *
 *   PolicyRow.published vs .status — they are separate on purpose. `status` is
 *   the lifecycle the approver drives; `published` is whether the document is in
 *   force. A policy can be approved and not yet published, and the backend
 *   refuses published-before-approved.
 * ========================================================================== */

export type TrustCenterConfig = {
  id: string;
  slug: string;
  headline: string;
  summary: string;
  contact_email: string;
  show_frameworks: boolean;
  show_controls_count: boolean;
  show_evidence_categories: boolean;
  show_policies: boolean;
  show_subprocessors: boolean;
  show_uptime: boolean;
  published: boolean;
  public_path: string;
  verify_token: string;
  created_at: string;
  updated_at: string;
};

export type TrustBand = "strong" | "established" | "developing" | "early";

export type TrustFrameworkRow = {
  framework_id: string;
  name: string;
  band: TrustBand;
  band_label: string;
  controls_in_scope: number;
  implemented: number;
  partial: number;
  pending: number;
};

export type TrustPublic = {
  client: { legal_name: string; sector: string };
  headline: string;
  summary: string;
  contact_email: string;
  published_at: string;
  frameworks: TrustFrameworkRow[];
  posture: {
    band: TrustBand;
    band_label: string;
    frameworks_reported: number;
    note: string;
  } | null;
  controls: {
    in_scope: number;
    implemented: number;
    partial: number;
    pending: number;
    note: string;
  } | null;
  evidence_categories: { category: string; items: number }[];
  policies: { title: string; category: string; version: number }[];
  subprocessors: { name: string; country: string; category: string }[];
  uptime: { available: boolean; note: string } | null;
  verification: { token: string; fingerprint: string } | null;
  disclaimer: string;
};

export type SubprocessorRow = {
  id: string;
  name: string;
  country: string;
  category: string;
  purpose: string;
  active: boolean;
};

export type PolicyStatus = "draft" | "in_review" | "approved" | "published" | "retired";

export type PolicyCategory =
  | "access" | "operations" | "hr" | "privacy" | "security" | "continuity" | "other";

export type PolicyRow = {
  id: string;
  title: string;
  category: PolicyCategory;
  version: number;
  status: PolicyStatus;
  owner: string;
  approved_by: string;
  approved_at: string;
  review_due: string;
  review_overdue: boolean;
  /** null when no review date is set — not the same as "not overdue". */
  review_in_days: number | null;
  framework_refs: string[];
  published: boolean;
  /** When this version last came into force. Empty = never published.
   *  Distinguishes "never in force" from "withdrawn", which is why a
   *  republish bumps the version. */
  published_at: string;
  /** Empty in the list response by design; only the detail call fills it. */
  body_md: string;
  created_at: string;
  updated_at: string;
};

export type PolicySummary = {
  total: number;
  by_status: Record<PolicyStatus, number>;
  published: number;
  awaiting_approval: number;
  overdue_count: number;
  overdue: { id: string; title: string; review_due: string; days: number; status: string }[];
  due_soon_count: number;
  due_soon: { id: string; title: string; review_due: string; days: number; status: string }[];
  with_review_date: number;
};

export type AnswerStatus = "unanswered" | "draft" | "answered" | "na";

export type ResolvedControl = {
  control_ref: string;
  known: boolean;
  state: string;
  frameworks: string[];
  evidence_count: number;
};

export type QuestionAnswer = {
  id: string;
  question: string;
  answer_md: string;
  status: AnswerStatus;
  framework_refs: string[];
  control_refs: string[];
  controls: ResolvedControl[];
  /** True when a cited control has real evidence. The distinction the UI shows. */
  backed_by_evidence: boolean;
  evidence_note: string;
  position: number;
};

export type QuestionnaireRow = {
  id: string;
  name: string;
  customer: string;
  due_date: string;
  due_in_days: number | null;
  overdue: boolean;
  status: "draft" | "in_progress" | "submitted";
  framework_hint: string;
  total_questions: number;
  answered: number;
  backed_by_evidence: number;
  pct_answered: number;
  pct_backed: number;
  created_at: string;
  updated_at: string;
};

export type QuestionnaireDetail = QuestionnaireRow & { answers: QuestionAnswer[] };

export type QuestionnaireCoverage = {
  questionnaire_id: string;
  name: string;
  total_questions: number;
  pct_answered: number;
  pct_backed: number;
  answered: number;
  backed_by_evidence: number;
  by_status: Record<AnswerStatus, number>;
  unanswered: { id: string; question: string; status: string }[];
  answered_from_prose_only: { id: string; question: string; control_refs: string[] }[];
  note: string;
};

export const trustCenterApi = {
  config: (clientId: string) =>
    api<TrustCenterConfig>(`/api/clients/${clientId}/trust-center`),
  save: (clientId: string, body: Partial<TrustCenterConfig>) =>
    api<TrustCenterConfig>(`/api/clients/${clientId}/trust-center`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  publish: (clientId: string) =>
    api<{ published: boolean; slug: string; public_path: string; api_path: string; verify_path: string; note: string }>(
      `/api/clients/${clientId}/trust-center/publish`,
      { method: "POST" },
    ),
  subprocessors: (clientId: string) =>
    api<SubprocessorRow[]>(`/api/clients/${clientId}/trust-center/subprocessors`),
  addSubprocessor: (clientId: string, body: { name: string; country: string; category: string }) =>
    api<SubprocessorRow>(`/api/clients/${clientId}/trust-center/subprocessors`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  removeSubprocessor: (clientId: string, id: string) =>
    api<void>(`/api/clients/${clientId}/trust-center/subprocessors/${id}`, { method: "DELETE" }),
  /** The public endpoint itself. Unauthenticated on purpose — this is what a
   *  buyer's browser fetches, and the preview must be the same code path. */
  publicView: (slug: string) => api<TrustPublic>(`/api/public/trust/${slug}`),
};

/**
 * Verified assets.
 *
 * A host must be proven to be the tenant's before it can be scanned. These calls
 * are the customer-facing half of that gate: without them the scan endpoint would
 * correctly refuse with 403 and give the user nowhere to go.
 */
export type VerifiedAsset = {
  id: string;
  hostname: string;
  method: "dns_txt" | "http_file";
  verified: boolean;
  /** False once the proof ages out; a stale proof does not authorise a scan. */
  current: boolean;
  verified_at: string;
  verified_until: string;
};

export type AssetChallenge = {
  id: string;
  hostname: string;
  method: string;
  verified: boolean;
  instructions: { type: string; name?: string; value?: string; url?: string; content?: string };
};

export const assetApi = {
  list: (clientId: string) => api<VerifiedAsset[]>(`/api/clients/${clientId}/assets`),
  add: (clientId: string, hostname: string, method: "dns_txt" | "http_file" = "dns_txt") =>
    api<AssetChallenge>(`/api/clients/${clientId}/assets`, {
      method: "POST",
      body: JSON.stringify({ hostname, method }),
    }),
  verify: (clientId: string, assetId: string) =>
    api<{ id: string; hostname: string; verified: boolean; reason: string; verified_until: string }>(
      `/api/clients/${clientId}/assets/${assetId}/verify`,
      { method: "POST" },
    ),
  connectPerimeter: (clientId: string, assetId: string) =>
    api<{ provider: "perimeter"; connected: boolean; verified: boolean; asset_id: string; domain: string }>(
      `/api/clients/${clientId}/integrations/perimeter/connect`,
      { method: "POST", body: JSON.stringify({ asset_id: assetId }) },
    ),
};

export const policyApi = {
  list: (clientId: string, params?: { category?: string; status?: string }) => {
    const q = new URLSearchParams();
    if (params?.category) q.set("category", params.category);
    if (params?.status) q.set("status", params.status);
    const qs = q.toString();
    return api<PolicyRow[]>(`/api/clients/${clientId}/policies${qs ? `?${qs}` : ""}`);
  },
  summary: (clientId: string) =>
    api<PolicySummary>(`/api/clients/${clientId}/policies/summary`),
  get: (clientId: string, id: string) =>
    api<PolicyRow>(`/api/clients/${clientId}/policies/${id}`),
  create: (clientId: string, body: Record<string, unknown>) =>
    api<PolicyRow>(`/api/clients/${clientId}/policies`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patch: (clientId: string, id: string, body: Record<string, unknown>) =>
    api<PolicyRow>(`/api/clients/${clientId}/policies/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  approve: (clientId: string, id: string, approved_by: string, review_due?: string) =>
    api<PolicyRow>(`/api/clients/${clientId}/policies/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ approved_by, review_due: review_due || "" }),
    }),
  retire: (clientId: string, id: string) =>
    api<PolicyRow>(`/api/clients/${clientId}/policies/${id}/retire`, { method: "POST" }),
};

export const questionnaireApi = {
  list: (clientId: string) => api<QuestionnaireRow[]>(`/api/clients/${clientId}/questionnaires`),
  get: (clientId: string, id: string) =>
    api<QuestionnaireDetail>(`/api/clients/${clientId}/questionnaires/${id}`),
  create: (clientId: string, body: Record<string, unknown>) =>
    api<QuestionnaireDetail>(`/api/clients/${clientId}/questionnaires`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  patch: (clientId: string, id: string, body: Record<string, unknown>) =>
    api<{ id: string; status: string; name: string }>(
      `/api/clients/${clientId}/questionnaires/${id}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),
  importAnswers: (
    clientId: string,
    id: string,
    questions: { question: string; control_refs?: string[] }[],
    replace = false,
  ) =>
    api<{ imported: number; questionnaire_id: string; status: string; answers: QuestionAnswer[] }>(
      `/api/clients/${clientId}/questionnaires/${id}/answers`,
      { method: "POST", body: JSON.stringify({ questions, replace }) },
    ),
  patchAnswer: (clientId: string, id: string, answerId: string, body: Record<string, unknown>) =>
    api<QuestionAnswer>(
      `/api/clients/${clientId}/questionnaires/${id}/answers/${answerId}`,
      { method: "PATCH", body: JSON.stringify(body) },
    ),
  synthesize: (
    clientId: string,
    id: string,
    question: string,
    useAiSynthesis: boolean,
    language = "en",
  ) =>
    api<SynthesisResult>(`/api/clients/${clientId}/questionnaires/${id}/synthesize`, {
      method: "POST",
      body: JSON.stringify({
        question,
        use_ai_synthesis: useAiSynthesis,
        language,
      }),
    }),
  coverage: (clientId: string, id: string) =>
    api<QuestionnaireCoverage>(`/api/clients/${clientId}/questionnaires/${id}/coverage`),
};

export type CustomFrameworkControl = {
  id: string;
  title: string;
  objective: string;
  guidance: string;
  evidence: string[];
  maps_to: string[];
  weight: number;
  state: string;
  notes: string;
  owner: string;
  due: string;
  updated_at: string;
};

export type CustomFrameworkSummary = {
  total: number;
  applicable: number;
  implemented: number;
  partial: number;
  gap: number;
  not_assessed: number;
  not_applicable: number;
  readiness_pct: number | null;
};

export type CustomFramework = {
  id: string;
  slug: string;
  name: string;
  version: string;
  category: string;
  authority: string;
  description: string;
  status: "draft" | "active" | "archived";
  created_by: string;
  control_count: number;
  summary: CustomFrameworkSummary;
  controls: CustomFrameworkControl[];
  created_at: string;
  updated_at: string;
};

export type TemplateSummary = {
  id: string;
  type: "policy" | "risk" | "questionnaire" | "framework";
  name: string;
  description: string;
  category: string;
  tags: string[];
  framework_refs: string[];
  item_count: number;
  version: string;
  source: string;
};

export type TemplateDetail = TemplateSummary & Record<string, unknown>;

export const customFrameworkApi = {
  list: (clientId: string, includeArchived = false) =>
    api<CustomFramework[]>(`/api/clients/${clientId}/custom-frameworks${includeArchived ? "?include_archived=true" : ""}`),
  get: (clientId: string, id: string) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks/${id}`),
  create: (clientId: string, body: Record<string, unknown>) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks`, { method: "POST", body: JSON.stringify(body) }),
  patch: (clientId: string, id: string, body: Record<string, unknown>) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks/${id}`, { method: "PATCH", body: JSON.stringify(body) }),
  clone: (clientId: string, id: string, body: Record<string, unknown> = {}) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks/${id}/clone`, { method: "POST", body: JSON.stringify(body) }),
  addControl: (clientId: string, id: string, body: Record<string, unknown>) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks/${id}/controls`, { method: "POST", body: JSON.stringify(body) }),
  patchControl: (clientId: string, id: string, controlId: string, body: Record<string, unknown>) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks/${id}/controls/${encodeURIComponent(controlId)}`, { method: "PATCH", body: JSON.stringify(body) }),
  deleteControl: (clientId: string, id: string, controlId: string) =>
    api<void>(`/api/clients/${clientId}/custom-frameworks/${id}/controls/${encodeURIComponent(controlId)}`, { method: "DELETE" }),
  setState: (clientId: string, id: string, controlId: string, body: { state: string; notes?: string; owner?: string; due?: string }) =>
    api<CustomFramework>(`/api/clients/${clientId}/custom-frameworks/${id}/controls/${encodeURIComponent(controlId)}/state`, { method: "PUT", body: JSON.stringify(body) }),
  readiness: (clientId: string, id: string) =>
    api<{ framework: CustomFramework; controls: Pick<CustomFrameworkControl, "id" | "title" | "state" | "owner" | "due" | "notes">[] }>(`/api/clients/${clientId}/custom-frameworks/${id}/readiness`),
};

export const templateApi = {
  list: (type = "", q = "") => {
    const params = new URLSearchParams();
    if (type) params.set("type", type);
    if (q) params.set("q", q);
    const query = params.toString();
    return api<{ total: number; templates: TemplateSummary[] }>(`/api/templates${query ? `?${query}` : ""}`);
  },
  get: (id: string) => api<TemplateDetail>(`/api/templates/${id}`),
  apply: (clientId: string, id: string, body: Record<string, unknown> = {}) =>
    api<{ template_id: string; type: string; id: string; name: string; status: string; created_at: string }>(
      `/api/clients/${clientId}/templates/${id}/apply`,
      { method: "POST", body: JSON.stringify(body) },
    ),
};

// ── Billing invoice requests (7.0.1) ────────────────────────────────────────
// Appended at the very end of the module on purpose: this file is edited by more
// than one workstream at once, so additions go below everything that already
// exists and nothing above is reordered. The shapes mirror the agreed backend
// contract for POST/GET /api/billing/invoice-requests (tenant-scoped, admin-only)
// field for field, so a drift on either side is a type error rather than a
// silently ignored property.

/** Commercial tier a plan request is filed under. The server validates this enum. */
export type InvoiceRequestPlanTier = "starter" | "growth" | "enterprise";

/** Where the platform runs. Carried into the request so the quote is unambiguous. */
export type InvoiceRequestDeployment = "hosted_saas" | "self_hosted";

/** How the plan is invoiced. */
export type InvoiceRequestCycle = "monthly" | "annual";

/** Lifecycle of a request as the billing desk moves it forward. */
export type InvoiceRequestStatus = "pending_review" | "invoiced" | "active" | "declined";

export type InvoiceRequest = {
  id: string;
  tenant_id: string;
  requested_by_user_id: string;
  contact_email: string;
  company_name: string;
  plan_tier: InvoiceRequestPlanTier;
  deployment_model: InvoiceRequestDeployment;
  billing_cycle: InvoiceRequestCycle;
  /** Null when the requester left the field empty; never an empty string. */
  notes: string | null;
  status: InvoiceRequestStatus;
  /** ISO 8601, written by the server. Rendered locale-aware, never re-formatted here. */
  created_at: string;
};

/** Body accepted by POST /api/billing/invoice-requests. */
export type InvoiceRequestInput = {
  contact_email: string;
  company_name: string;
  plan_tier: InvoiceRequestPlanTier;
  deployment_model: InvoiceRequestDeployment;
  billing_cycle: InvoiceRequestCycle;
  notes?: string;
};

/* ============================================================================
 * Auditor room, evidence freshness and the trust request queue
 *
 * APPENDED, for the same reason the trust-centre block above was: sibling
 * workstreams append here, and an insertion in the middle is a merge conflict.
 *
 * TWO SHAPES WORTH READING
 *
 *   FreshnessRow.basis  The server says HOW it decided a row's state:
 *                       "expires_at" when the evidence carries a stored expiry,
 *                       or a cadence word ("monthly", "quarterly", "annual")
 *                       when the state was inferred from `collected_at` plus a
 *                       review cadence. The UI must print the basis, because a
 *                       cadence inference is not a stored expiry and a reader
 *                       who is told otherwise will challenge the whole register.
 *
 *   PbcRequest.status  open -> evidence_submitted -> in_review -> accepted, with
 *                       needs_revision as the loop back. The values are data
 *                       (they are sent to the API and compared in filters); only
 *                       their labels are copy.
 * ========================================================================== */

export type PbcStatus =
  | "open"
  | "evidence_submitted"
  | "in_review"
  | "accepted"
  | "needs_revision";

/** Every PBC status the API can return, in workflow order. */
export const PBC_STATUSES: PbcStatus[] = [
  "open",
  "evidence_submitted",
  "in_review",
  "accepted",
  "needs_revision",
];

/** `GET/POST/PATCH /api/auditor/pbc-requests`. */
export type PbcRequest = {
  id: string;
  client_id: string;
  framework_id: string;
  control_id: string;
  title: string;
  description: string;
  /** Empty string when unassigned; the API does not return null here. */
  assignee_user_id: string;
  status: PbcStatus;
  review_notes: string;
  /** Empty string when no due date was set. */
  due_at: string;
  created_at: string;
  updated_at: string;
};

export type PbcCreateInput = {
  client_id: string;
  framework_id: string;
  control_id: string;
  title: string;
  description?: string;
  assignee_user_id?: string;
  due_at?: string;
};

export type PbcUpdateInput = {
  status?: PbcStatus;
  review_notes?: string;
  assignee_user_id?: string;
  due_at?: string;
};

export type FreshnessState = "fresh" | "expiring_soon" | "expired";

/**
 * One evidence row's freshness verdict.
 *
 * `basis` is the server's explanation of the rule it applied. Treat it as data:
 * render it (translated where a known value exists, verbatim otherwise) rather
 * than assuming every row has a stored expiry.
 */
export type FreshnessRow = {
  /** The evidence record's id. The server calls it `evidence_id`, not `id`. */
  evidence_id: string;
  control_id: string;
  framework_id: string;
  kind: string;
  summary: string;
  collected_at: string;
  last_reviewed_at: string;
  /** Empty when the state came from a cadence rather than a stored expiry. */
  expires_at: string;
  next_review_at: string;
  review_cadence_days: number;
  cadence: string;
  state: FreshnessState;
  /**
   * Which date the verdict was computed from: `expires_at`, `next_review_at` or
   * `cadence`. A cadence-derived state is an inference, not a stored fact, and
   * the panel says so rather than presenting it as a recorded expiry.
   */
  basis: string;
  derived: boolean;
  effective_deadline: string;
  days_remaining: number | null;
};


/** SOC 2 Type II observation window (WS4).
 *
 * `observation_days_unmonitored` is deliberately part of the payload: a window with 12
 * observed days out of 90 is a 12-day report, and the UI must show that rather than
 * drawing a continuous line.
 */
export type ObservationWindow = {
  window_days: number;
  window_start: string;
  window_end: string;
  framework_id: string;
  observation_days_covered: number;
  observation_days_unmonitored: number;
  coverage_pct: number | null;
  pass_rate_pct: number | null;
  pass_rate_basis: string;
  drift_events_count: number;
  mean_time_to_remediate_hours: number | null;
  mttr_samples: number;
  daily_posture_series: Array<{
    date: string;
    score_pct: number | null;
    passing: number;
    failing: number;
    unmonitored: boolean;
  }>;
  type2_statement: string;
  audit_chain?: { ok: boolean; records: number; broken_at: number | null; continuity: string };
  control_states?: Record<string, number>;
};


/** WS5: citation-verified AI synthesis result. */
export type SynthesisResult = {
  question: string;
  use_ai_synthesis: boolean;
  grounding_docs: number;
  ai_available: boolean;
  result: {
    question: string;
    draft_is_llm_generated: boolean;
    label_en: string;
    label_fr: string;
    text: string;
    stripped_citations: string[];
    verified_citations: string[];
    review_flag: string;
    provider_used: string;
    fallback_reason: string;
  } | null;
};

export type EvidenceFreshness = {
  client_id: string;
  viewer_role: string;
  /** The window, in days, the server used to decide "expiring soon". */
  expiring_soon_days: number;
  counts: { fresh: number; expiring_soon: number; expired: number };
  total: number;
  count: number;
  rows: FreshnessRow[];
  /** Present only when the caller has no assigned controls, explaining why. */
  note?: string;
};

/**
 * One remediation candidate, as `/api/auditor/remediation-candidates` returns it.
 *
 * A failing monitor check and a KEV exposure share one envelope so the table can
 * render a single list, but only `kind` distinguishes them and only `source_ref`
 * is accepted by the create-task endpoint -- `candidate_id` is the composite
 * identifier the UI keys on, and a stale one is rejected with 422 rather than
 * silently becoming a task.
 */
export type RemediationCandidate = {
  candidate_id: string;
  kind: "monitor_check" | "cve_exposure";
  source: string;
  source_ref: string;
  title: string;
  detail: string;
  remediation: string;
  severity: string;
  controls: string[];
  observed_at: string;
  suggested_due_in_days: number;
  /**
   * Present only on `cve_exposure` candidates: the affected asset and the CVSS
   * score, which the KEV panel shows. A monitor-check candidate has no asset, so
   * these are optional rather than a shared required field -- typing `asset` as
   * required would force the check panel to fabricate one.
   */
  asset?: string;
  cvss_score?: number | null;
};

export type RemediationCandidates = {
  client_id: string;
  count: number;
  by_severity: Record<string, number>;
  sources: { failing_checks: number; kev_exposures: number };
  candidates: RemediationCandidate[];
};

/**
 * Body accepted by POST /api/auditor/remediation-tasks.
 *
 * Field names mirror the server's ``RemediationTaskIn`` exactly. The earlier
 * draft used ``source_kind``/``source_id``, which the server does not read: it
 * would have accepted the body, found no ``source_ref``, and 422'd on every
 * click.
 */
export type RemediationTaskInput = {
  client_id: string;
  /** ``candidate_id`` from the candidate list, e.g. ``monitor:<check_id>``. */
  source_ref: string;
  title?: string;
  detail?: string;
  due_in_days?: number;
  framework_refs?: string[];
};

/** Whatever the created task is, the page only needs its identity to confirm it. */
export type RemediationTask = {
  id: string;
  title?: string;
  status?: string;
  [key: string]: unknown;
};

/* ------------------------------------------------------------------ trust requests */

export type TrustRequestKind = "audit_package" | "nda" | "questionnaire";

export const TRUST_REQUEST_KINDS: TrustRequestKind[] = [
  "audit_package",
  "nda",
  "questionnaire",
];

export type TrustRequestStatus = "pending" | "approved" | "declined" | "fulfilled";

export const TRUST_REQUEST_STATUSES: TrustRequestStatus[] = [
  "pending",
  "approved",
  "declined",
  "fulfilled",
];

/** `GET/PATCH /api/security-center/trust-requests`. */
export type TrustRequest = {
  id: string;
  requester_name: string;
  requester_email: string;
  requester_company: string;
  request_kind: TrustRequestKind;
  message: string;
  status: TrustRequestStatus;
  created_at: string;
  updated_at: string;
};

/** Body accepted by POST /api/public/trust/{slug}/requests. NO authentication. */
export type TrustRequestInput = {
  requester_name: string;
  requester_email: string;
  requester_company?: string;
  request_kind: TrustRequestKind;
  message?: string;
};

export type TrustRequestReceipt = { id: string; status: TrustRequestStatus };

/** The auditor room. Authenticated; every call is scoped to one client. */
export const auditorApi = {
  pbcRequests: (f: {
    client_id: string;
    status?: string;
    framework_id?: string;
    control_id?: string;
  }) =>
    api<{ client_id: string; viewer_role: string; count: number; requests: PbcRequest[] }>(
      `/api/auditor/pbc-requests${_qs(f)}`,
    ).then((r) => r.requests),
  createPbcRequest: (body: PbcCreateInput) =>
    api<PbcRequest>("/api/auditor/pbc-requests", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updatePbcRequest: (id: string, body: PbcUpdateInput) =>
    api<PbcRequest>(`/api/auditor/pbc-requests/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  pbcEvidence: (id: string) =>
    api<{ request_id: string; client_id: string; count: number; evidence: EvidenceRow[] }>(
      `/api/auditor/pbc-requests/${id}/evidence`,
    ).then((r) => r.evidence),
  observationWindow: (clientId: string, windowDays: number, frameworkId?: string) =>
    api<ObservationWindow>(
      `/api/auditor/observation-window${_qs({
        client_id: clientId,
        window_days: String(windowDays),
        framework_id: frameworkId || undefined,
      })}`,
    ),
  evidenceFreshness: (clientId: string) =>
    api<EvidenceFreshness>(`/api/auditor/evidence-freshness${_qs({ client_id: clientId })}`),
  remediationCandidates: (clientId: string) =>
    api<RemediationCandidates>(
      `/api/auditor/remediation-candidates${_qs({ client_id: clientId })}`,
    ),
  createRemediationTask: (body: RemediationTaskInput) =>
    api<RemediationTask>("/api/auditor/remediation-tasks", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /**
   * The SHA-256 manifest audit binder is a ZIP, so it goes through the
   * authenticated binary download helper in this module: the bearer token is on
   * the request, the body is never parsed as JSON, and the filename comes from
   * Content-Disposition on the server plus our own fallback here.
   */
  auditBinder: (clientId: string, filename = "audit-binder.zip") =>
    download(`/api/auditor/audit-binder${_qs({ client_id: clientId })}`, filename),
};

/** The public trust portal's request form. No token is sent; see `api()`. */
export const trustRequestApi = {
  kinds: (slug: string) =>
    api<TrustRequestKind[]>(
      `/api/public/trust/${encodeURIComponent(slug)}/request-kinds`,
    ),
  submit: (slug: string, body: TrustRequestInput) =>
    api<TrustRequestReceipt>(
      `/api/public/trust/${encodeURIComponent(slug)}/requests`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  /** The workspace queue. Admin-only on the server; a 403 here is a real answer. */
  queue: (f?: { status?: string; request_kind?: string }) =>
    api<TrustRequest[]>(`/api/security-center/trust-requests${_qs(f || {})}`),
  setStatus: (id: string, status: TrustRequestStatus) =>
    api<TrustRequest>(`/api/security-center/trust-requests/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status }),
    }),
};

// ── Security & Access Control Center (7.1.0) ────────────────────────────────
// Appended at the very end of the module, like the billing block above: this
// file is edited by more than one workstream at once, so additions go below
// everything that already exists and nothing above is reordered or removed.
//
// The shapes mirror the `/api/security-center` contract field for field, so a
// drift on either side of the wire is a type error here rather than a property
// that silently arrives as `undefined` and renders as an empty cell. The raw
// API enums (`admin`, `read:posture`, `revoked_at`) are carried verbatim: they
// are data, the server validates them, and the page translates only the label
// a human reads.

/** One workspace member, as `GET /api/security-center/members` returns it. */
export type SecurityMember = {
  user_id: string;
  email: string;
  /** Workspace role: `admin` | `compliance_manager` | `auditor` | `employee`. */
  role: string;
  /**
   * The tenant-wide role the workspace role maps onto (`client_admin`,
   * `consultant`, …). Kept because "which workspace roles does this person hold
   * across the account" is a different question from "what may they do here",
   * and the server already resolved it.
   */
  tenant_role: string;
  is_active: boolean;
  totp_enabled: boolean;
  /** How many workspace memberships this person holds on the account. */
  membership_count: number;
  assigned_controls: string[];
  assigned_policies: string[];
  assigned_tasks: string[];
  created_at: string | null;
  /** Null until the member has signed in at least once. */
  last_login_at: string | null;
};

/** Result of `POST /members/invite`. `invite_token` is returned exactly once. */
export type SecurityInvite = {
  user_id: string;
  email: string;
  role: string;
  is_active: boolean;
  /** The single-use token. This response is the only place it ever exists. */
  invite_token: string;
  /** Digest of the token, so a reference can be quoted without the secret. */
  invite_token_sha256: string;
  /** Server-authored delivery note (how the token is meant to be passed on). */
  invite_note: string;
};

/** Body accepted by `PATCH /members/{user_id}`; every field is optional. */
export type SecurityMemberPatch = {
  role?: string;
  assigned_controls?: string[];
  assigned_policies?: string[];
  assigned_tasks?: string[];
};

/** `GET /mfa/status` — the caller's state plus the workspace policy. */
export type SecurityMfaStatus = {
  totp_enabled: boolean;
  enforce_mfa: boolean;
  /**
   * Unused recovery codes left for the caller. Zero with a factor enabled is a
   * real lockout risk, so it is surfaced rather than dropped.
   *
   * NOTE the absent field: the count of members who have NOT enrolled lives on
   * the policy response and on the member list, not here — so this page derives
   * it from `members` rather than reading a property that does not exist.
   */
  recovery_codes_remaining: number;
};

/**
 * `POST /mfa/enroll` — the secret and the setup link an authenticator app scans.
 *
 * The link field is `uri`. It is an `otpauth://` URL, but the wire name is `uri`,
 * and a mismatch here would render an empty box where the QR payload should be.
 */
export type SecurityMfaEnrollment = {
  secret: string;
  uri: string;
  totp_enabled: boolean;
  note: string;
};

/** `POST /mfa/verify` — recovery codes are returned once, at enrolment. */
export type SecurityMfaVerified = {
  totp_enabled: boolean;
  recovery_codes: string[];
  recovery_codes_note: string;
};

/** `PATCH /mfa/policy` — the persisted tenant flag and its live consequence. */
export type SecurityMfaPolicy = {
  enforce_mfa: boolean;
  members_total: number;
  members_without_mfa: number;
  note: string;
};

/** One row of `GET /sessions`. `current` marks the session making the request. */
export type SecuritySession = {
  id: string;
  user_id: string;
  email: string;
  user_agent: string;
  ip_address: string;
  created_at: string | null;
  last_seen_at: string | null;
  revoked_at: string | null;
  current: boolean;
};

/**
 * `POST /sessions/{id}/revoke` and `/sessions/revoke-others`.
 *
 * `revoked` is a COUNT, not a boolean — and `already_revoked` distinguishes
 * "nothing to do" from "it just happened", which is the difference between a
 * reassuring toast and a misleading one.
 */
export type SecuritySessionRevoked = {
  revoked: number;
  session_id: string;
  already_revoked: boolean;
};

/** One row of `GET /api-keys`. Only the prefix is ever readable again. */
export type SecurityApiKey = {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  created_by_user_id: string;
  created_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  /** Server-computed usability. Authoritative over `revoked_at` being null. */
  active: boolean;
};

/** `POST /api-keys` — `key` is the only time the raw secret crosses the wire. */
export type SecurityApiKeyCreated = SecurityApiKey & {
  /** The raw secret, present in this response and nowhere else, ever. */
  key: string;
  shown_once: boolean;
  note: string;
};

/** One entry of the SHA-256 hash-chained audit log. */
export type SecurityAuditRow = {
  id: string;
  seq: number;
  actor_id: string;
  actor_email: string;
  action: string;
  object_type: string;
  /** Empty string, not null, when the entry has no target id. */
  object_id: string;
  ip: string;
  created_at: string | null;
  /** The payload as stored: raw JSON TEXT. The inspector pretty-prints it. */
  detail: string;
  /** The same payload pre-parsed, when the server could parse it. Preferred. */
  detail_json: Record<string, unknown> | null;
  hash: string;
  /** Empty string on the first record in the chain (the genesis entry). */
  previous_hash: string;
};

/** A page of `GET /audit`: the tenant-wide count plus the window served. */
export type SecurityAuditPage = {
  total: number;
  limit: number;
  offset: number;
  rows: SecurityAuditRow[];
};

/** `POST /audit/verify` — the outcome of walking the chain. */
export type SecurityAuditVerification = {
  ok: boolean;
  records: number;
  /** Sequence number of the first record whose hash does not chain, if any. */
  broken_at: number | null;
  reason: string;
  checked_at: string;
};

/** Filters accepted by `GET /audit` and mirrored onto the CSV/JSON export. */
export type SecurityAuditFilter = {
  actor?: string;
  action?: string;
  object_type?: string;
  /** ISO date (YYYY-MM-DD) bounds, passed through untouched. */
  from?: string;
  to?: string;
};

/** Paging window for `GET /audit`. */
export type SecurityAuditWindow = SecurityAuditFilter & { limit?: number; offset?: number };

/**
 * Serialise audit filters into a query string.
 *
 * Exported because the EXPORT link has to carry exactly the filters the table is
 * showing: a CSV that disagrees with the screen it was exported from is a
 * support ticket that is very hard to explain.
 */
export function securityAuditQueryString(query: SecurityAuditWindow = {}): string {
  const params = new URLSearchParams();
  if (query.actor) params.set("actor", query.actor);
  if (query.action) params.set("action", query.action);
  if (query.object_type) params.set("object_type", query.object_type);
  if (query.from) params.set("from", query.from);
  if (query.to) params.set("to", query.to);
  if (typeof query.limit === "number") params.set("limit", String(query.limit));
  if (typeof query.offset === "number") params.set("offset", String(query.offset));
  return params.toString();
}

export const securityCenterApi = {
  /* ── team & granular RBAC ─────────────────────────────────────────────── */
  members: () => api<SecurityMember[]>("/api/security-center/members"),
  inviteMember: (email: string, role: string) =>
    api<SecurityInvite>("/api/security-center/members/invite", {
      method: "POST",
      body: JSON.stringify({ email, role }),
    }),
  patchMember: (userId: string, body: SecurityMemberPatch) =>
    api<SecurityMember>(`/api/security-center/members/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  suspendMember: (userId: string) =>
    api<SecurityMember>(`/api/security-center/members/${encodeURIComponent(userId)}/suspend`, {
      method: "POST",
    }),
  reactivateMember: (userId: string) =>
    api<SecurityMember>(`/api/security-center/members/${encodeURIComponent(userId)}/reactivate`, {
      method: "POST",
    }),

  /* ── MFA & the workspace policy ───────────────────────────────────────── */
  mfaStatus: () => api<SecurityMfaStatus>("/api/security-center/mfa/status"),
  mfaEnroll: () =>
    api<SecurityMfaEnrollment>("/api/security-center/mfa/enroll", { method: "POST" }),
  mfaVerify: (code: string) =>
    api<SecurityMfaVerified>("/api/security-center/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),
  mfaDisable: (password: string, code: string, recoveryCode?: string) =>
    api<{ totp_enabled: boolean; detail?: string }>("/api/security-center/mfa/disable", {
      method: "POST",
      // `code` and `recovery_code` are alternatives server-side: a member who
      // lost the device must still be able to switch the factor off with a
      // stored recovery code, which is exactly what that panel told them to keep.
      body: JSON.stringify(
        recoveryCode ? { password, recovery_code: recoveryCode } : { password, code },
      ),
    }),
  mfaPolicy: (enforce_mfa: boolean) =>
    api<SecurityMfaPolicy>("/api/security-center/mfa/policy", {
      method: "PATCH",
      body: JSON.stringify({ enforce_mfa }),
    }),

  /* ── active session registry ──────────────────────────────────────────── */
  sessions: () => api<SecuritySession[]>("/api/security-center/sessions"),
  revokeSession: (id: string) =>
    api<SecuritySessionRevoked>(`/api/security-center/sessions/${encodeURIComponent(id)}/revoke`, {
      method: "POST",
    }),
  revokeOtherSessions: () =>
    api<SecuritySessionRevoked>("/api/security-center/sessions/revoke-others", {
      method: "POST",
    }),

  /* ── scoped CI/CD API keys ────────────────────────────────────────────── */
  apiKeys: () => api<SecurityApiKey[]>("/api/security-center/api-keys"),
  createApiKey: (name: string, scopes: string[]) =>
    api<SecurityApiKeyCreated>("/api/security-center/api-keys", {
      method: "POST",
      body: JSON.stringify({ name, scopes }),
    }),
  revokeApiKey: (id: string) =>
    api<SecurityApiKey>(`/api/security-center/api-keys/${encodeURIComponent(id)}/revoke`, {
      method: "POST",
    }),

  /* ── tamper-evident audit trail ───────────────────────────────────────── */
  audit: (query: SecurityAuditWindow = {}) => {
    const qs = securityAuditQueryString(query);
    return api<SecurityAuditPage>(`/api/security-center/audit${qs ? `?${qs}` : ""}`);
  },
  verifyAuditChain: () =>
    api<SecurityAuditVerification>("/api/security-center/audit/verify", { method: "POST" }),
};
