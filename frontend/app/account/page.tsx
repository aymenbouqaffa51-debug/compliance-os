"use client";

/**
 * /account — the user's own profile and security hub.
 *
 * WHAT THIS PAGE IS FOR
 * Three things a person does to their own account, in the order they usually need them:
 * change how they are identified (photo, name, role), change how their account is secured
 * (MFA, sessions, tokens), and leave. Nothing here is an admin surface: the identity comes
 * from the session, so this page cannot express another user.
 *
 * THE AVATAR UPLOAD IS OPTIMISTIC ONLY ABOUT PREVIEW
The preview appears the instant a file is chosen, because a spinner before showing the
person their own photo feels broken. The COMMIT is not optimistic: on failure the previous
state is restored and the error is shown, so nobody walks away believing they changed their
picture when they did not.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  Check, ImagePlus, Loader2, ShieldCheck, Trash2, X,
} from "lucide-react";

import { AppShell } from "@/components/AppShell";
import { MfaPanel } from "@/components/MfaPanel";
import { PageHeader } from "@/components/ui/DesignSystem";
import { apiClient, ApiError } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { UserProfile } from "@/lib/api";

const MAX_BYTES = 2 * 1024 * 1024;
const LOCALES = [
  { value: "en", label: "English" },
  { value: "fr", label: "Français" },
  { value: "ar", label: "العربية (معاينة)" },
];

/** The zones a compliance professional actually works in. A full IANA picker is available
 *  by typing an exact id, but the six suggestions cover most users in one click. */
const COMMON_ZONES = [
  "Africa/Casablanca",
  "Europe/Paris",
  "Europe/London",
  "Asia/Dubai",
  "America/New_York",
  "UTC",
];

function initials(p: UserProfile | null): string {
  const f = (p?.first_name || "").trim();
  const l = (p?.last_name || "").trim();
  if (f || l) return ((f[0] || "") + (l[0] || "")).toUpperCase();
  return (p?.email || "?").slice(0, 1).toUpperCase();
}

export default function AccountPage() {
  const { t } = useI18n();
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState("");

  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ kind: "ok" | "bad"; text: string } | null>(null);

  const [uploading, setUploading] = useState(false);
  const [preview, setPreview] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const [form, setForm] = useState({
    first_name: "", last_name: "", job_title: "", department: "",
    phone: "", timezone: "UTC", locale: "en", bio: "",
  });
  const [handles, setHandles] = useState<{ k: string; v: string }[]>([]);

  const load = useCallback(async () => {
    setLoading(true);
    setLoadError("");
    try {
      const p = await apiClient.profile();
      setProfile(p);
      setForm({
        first_name: p.first_name, last_name: p.last_name, job_title: p.job_title,
        department: p.department, phone: p.phone, timezone: p.timezone,
        // The shipped UI is fully localized in English and French. Older accounts may
        // still carry an unsupported locale value; show the safe English fallback rather
        // than a blank select option or a partially translated interface.
        locale: p.locale === "fr" ? "fr" : "en", bio: p.bio,
      });
      setHandles(Object.entries(p.security_handles || {}).map(([k, v]) => ({ k, v })));
    } catch (e) {
      setLoadError(
        e instanceof ApiError ? e.message : t("acc.loadFailedHint"),
      );
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async () => {
    setSaving(true);
    setNotice(null);
    try {
      const security_handles: Record<string, string> = {};
      for (const h of handles) {
        if (h.k.trim()) security_handles[h.k.trim()] = h.v.trim();
      }
      const updated = await apiClient.updateProfile({ ...form, security_handles });
      setProfile(updated);
      setNotice({ kind: "ok", text: t("acc.saved") });
    } catch (e) {
      setNotice({
        kind: "bad",
        text: e instanceof ApiError ? e.message : t("acc.saveFailed"),
      });
    } finally {
      setSaving(false);
    }
  };

  const pickFile = () => fileInput.current?.click();

  const onFile = async (file: File | undefined) => {
    if (!file) return;
    setNotice(null);

    // Reject locally so the user gets an instant, specific answer instead of waiting for a
    // round trip. The server re-checks all of this -- a client-side check is a courtesy,
    // never a control.
    if (file.size > MAX_BYTES) {
      setNotice({ kind: "bad", text: t("acc.photoTooBig") });
      return;
    }
    if (!/^image\/(png|jpeg|webp)$/.test(file.type)) {
      setNotice({ kind: "bad", text: t("acc.photoWrongType") });
      return;
    }

    const localUrl = URL.createObjectURL(file);
    setPreview(localUrl);
    setUploading(true);
    try {
      const updated = await apiClient.uploadAvatar(file);
      setProfile(updated);
      setNotice({ kind: "ok", text: t("acc.photoUpdated") });
    } catch (e) {
      // Restore the previous preview: the upload did NOT happen, and showing the chosen
      // image would imply it had.
      setPreview(null);
      setNotice({
        kind: "bad",
        text: e instanceof ApiError ? e.message : t("acc.photoFailed"),
      });
    } finally {
      setUploading(false);
      URL.revokeObjectURL(localUrl);
      if (fileInput.current) fileInput.current.value = "";
    }
  };

  const removePhoto = async () => {
    setUploading(true);
    setNotice(null);
    try {
      await apiClient.deleteAvatar();
      setProfile((p) => (p ? { ...p, has_avatar: false, avatar_url: "" } : p));
      setPreview(null);
      setNotice({ kind: "ok", text: t("acc.photoRemoved") });
    } catch (e) {
      setNotice({
        kind: "bad",
        text: e instanceof ApiError ? e.message : t("acc.photoRemoveFailed"),
      });
    } finally {
      setUploading(false);
    }
  };

  const avatarSrc = preview || (profile?.has_avatar ? profile.avatar_url : "");

  return (
    <AppShell>
      <div className="mx-auto max-w-[960px] px-5 py-6">
        <PageHeader
          title={t("acc.title")}
          description={t("acc.subtitle")}
          actions={
            <Link href="/security-center" className="btn-secondary h-8 px-3 text-[12px]">
              <ShieldCheck size={14} strokeWidth={1.5} aria-hidden="true" />
              {t("acc.securityCenter")}
            </Link>
          }
        />

        {notice ? (
          <div
            role="status"
            className={
              "mb-4 flex items-start gap-2 rounded-[var(--radius)] border px-3 py-2 text-[12px] " +
              (notice.kind === "ok"
                ? "border-[var(--ok-border)] bg-[var(--ok-soft)] text-[var(--ok)]"
                : "border-[var(--bad-border)] bg-[var(--bad-soft)] text-bad")
            }
          >
            {notice.kind === "ok" ? (
              <Check size={14} strokeWidth={1.5} aria-hidden="true" />
            ) : (
              <X size={14} strokeWidth={1.5} aria-hidden="true" />
            )}
            <span>{notice.text}</span>
          </div>
        ) : null}

        {loading ? (
          <div className="space-y-3">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-24 animate-pulse rounded-[var(--radius)] border border-line bg-[var(--surface)]" />
            ))}
          </div>
        ) : loadError ? (
          <div className="rounded-[var(--radius)] border border-line bg-[var(--surface)] px-4 py-8 text-center">
            <p className="text-[12.5px] font-medium text-bad">{t("acc.loadFailed")}</p>
            <p className="mx-auto mt-1 max-w-[52ch] text-[11.5px] text-dim">{loadError}</p>
            <button type="button" onClick={() => void load()} className="btn-secondary mt-3 h-8 px-3 text-[12px]">
              {t("acc.retry")}
            </button>
          </div>
        ) : (
          <div className="space-y-4">
            {/* ─────────────────────────────────────────── photo */}
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
              <h2 className="text-[11px] font-semibold uppercase tracking-wider text-mute">{t("acc.photo")}</h2>
              <div className="mt-3 flex flex-wrap items-center gap-4">
                <div className="relative h-16 w-16 shrink-0 overflow-hidden rounded-full border border-line bg-[var(--surface-2)]">
                  {avatarSrc ? (
                    // eslint-disable-next-line @next/next/no-img-element
                    <img src={avatarSrc} alt={t("acc.avatarAlt")} className="h-full w-full object-cover" />
                  ) : (
                    <span className="flex h-full w-full items-center justify-center text-[18px] font-semibold text-mute">
                      {initials(profile)}
                    </span>
                  )}
                  {uploading ? (
                    <span className="absolute inset-0 flex items-center justify-center bg-black/40">
                      <Loader2 size={16} strokeWidth={1.5} className="animate-spin text-white" aria-hidden="true" />
                    </span>
                  ) : null}
                </div>

                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={pickFile}
                      disabled={uploading}
                      className="btn-secondary h-8 px-3 text-[12px] disabled:opacity-50"
                    >
                      <ImagePlus size={14} strokeWidth={1.5} aria-hidden="true" />
                      {profile?.has_avatar ? t("acc.changePhoto") : t("acc.uploadPhoto")}
                    </button>
                    {profile?.has_avatar ? (
                      <button
                        type="button"
                        onClick={() => void removePhoto()}
                        disabled={uploading}
                        className="btn-secondary h-8 px-3 text-[12px] text-bad disabled:opacity-50"
                      >
                        <Trash2 size={14} strokeWidth={1.5} aria-hidden="true" />
                        {t("acc.removePhoto")}
                      </button>
                    ) : null}
                  </div>
                  <p className="mt-1.5 max-w-[46ch] text-[11px] leading-relaxed text-dim">
                    {t("acc.photoHint")}
                  </p>
                </div>

                <input
                  ref={fileInput}
                  type="file"
                  accept="image/png,image/jpeg,image/webp"
                  className="sr-only"
                  aria-label={t("acc.uploadAria")}
                  onChange={(e) => void onFile(e.target.files?.[0])}
                />
              </div>
            </section>

            {/* ─────────────────────────────────────────── identity */}
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
              <h2 className="text-[11px] font-semibold uppercase tracking-wider text-mute">
                {t("acc.identity")}
              </h2>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <Field label={t("acc.firstName")} value={form.first_name}
                  onChange={(v) => setForm((f) => ({ ...f, first_name: v }))} />
                <Field label={t("acc.lastName")} value={form.last_name}
                  onChange={(v) => setForm((f) => ({ ...f, last_name: v }))} />
                <Field label={t("acc.jobTitle")} value={form.job_title}
                  onChange={(v) => setForm((f) => ({ ...f, job_title: v }))}
                  placeholder={t("acc.jobTitlePlaceholder")} />
                <Field label={t("acc.department")} value={form.department}
                  onChange={(v) => setForm((f) => ({ ...f, department: v }))} />
                <Field label={t("acc.phone")} value={form.phone}
                  onChange={(v) => setForm((f) => ({ ...f, phone: v }))}
                  placeholder="+212 6…" />
                <div>
                  <label htmlFor="acc-email" className="text-[10px] font-medium uppercase tracking-wider text-mute">
                    {t("acc.email")}
                  </label>
                  <input
                    id="acc-email"
                    value={profile?.email || ""}
                    readOnly
                    className="input mt-1 h-8 w-full text-[12px] opacity-70"
                  />
                  <p className="mt-1 text-[10px] text-mute">
                    {t("acc.emailHint")}
                  </p>
                </div>
              </div>

              <div className="mt-3">
                <label htmlFor="acc-bio" className="text-[10px] font-medium uppercase tracking-wider text-mute">
                  {t("acc.bio")}
                </label>
                <textarea
                  id="acc-bio"
                  value={form.bio}
                  onChange={(e) => setForm((f) => ({ ...f, bio: e.target.value }))}
                  rows={3}
                  maxLength={2000}
                  className="input mt-1 w-full py-1.5 text-[12px]"
                  placeholder={t("acc.bioPlaceholder")}
                />
              </div>
            </section>

            {/* ─────────────────────────────────────────── preferences */}
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
              <h2 className="text-[11px] font-semibold uppercase tracking-wider text-mute">
                {t("acc.preferences")}
              </h2>
              <div className="mt-3 grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="acc-locale" className="text-[10px] font-medium uppercase tracking-wider text-mute">
                    {t("acc.language")}
                  </label>
                  <select
                    id="acc-locale"
                    value={form.locale}
                    onChange={(e) => setForm((f) => ({ ...f, locale: e.target.value }))}
                    className="input mt-1 h-8 w-full text-[12px]"
                  >
                    {LOCALES.map((l) => (
                      <option key={l.value} value={l.value}>{l.label}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="acc-tz" className="text-[10px] font-medium uppercase tracking-wider text-mute">
                    {t("acc.timezone")}
                  </label>
                  <input
                    id="acc-tz"
                    list="acc-tz-list"
                    value={form.timezone}
                    onChange={(e) => setForm((f) => ({ ...f, timezone: e.target.value }))}
                    className="input mt-1 h-8 w-full font-mono text-[11.5px]"
                  />
                  <datalist id="acc-tz-list">
                    {COMMON_ZONES.map((z) => <option key={z} value={z} />)}
                  </datalist>
                </div>
              </div>
            </section>

            {/* ─────────────────────────────────────────── security handles */}
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
              <h2 className="text-[11px] font-semibold uppercase tracking-wider text-mute">
                {t("acc.handles")}
              </h2>
              <p className="mt-1 max-w-[60ch] text-[11px] leading-relaxed text-dim">
                {t("acc.handlesHint")}
              </p>
              <div className="mt-3 space-y-2">
                {handles.map((h, i) => (
                  <div key={i} className="flex gap-2">
                    <input
                      value={h.k}
                      onChange={(e) => setHandles((xs) => xs.map((x, j) => j === i ? { ...x, k: e.target.value } : x))}
                      placeholder={t("acc.handleLabel")}
                      aria-label={t("acc.handleLabel")}
                      className="input h-8 w-[150px] text-[12px]"
                    />
                    <input
                      value={h.v}
                      onChange={(e) => setHandles((xs) => xs.map((x, j) => j === i ? { ...x, v: e.target.value } : x))}
                      placeholder={t("acc.handleValue")}
                      aria-label={t("acc.handleValue")}
                      className="input h-8 min-w-0 flex-1 font-mono text-[11.5px]"
                    />
                    <button
                      type="button"
                      onClick={() => setHandles((xs) => xs.filter((_, j) => j !== i))}
                      aria-label={t("acc.handleRemove")}
                      className="rounded-md px-2 text-mute transition hover:bg-[var(--surface-2)] hover:text-bad"
                    >
                      <X size={14} strokeWidth={1.5} aria-hidden="true" />
                    </button>
                  </div>
                ))}
                <button
                  type="button"
                  onClick={() => setHandles((xs) => [...xs, { k: "", v: "" }])}
                  className="btn-secondary h-8 px-3 text-[12px]"
                >
                  {t("acc.handlesAdd")}
                </button>
              </div>
            </section>

            <div className="flex items-center justify-end gap-2">
              <button type="button" onClick={() => void load()} disabled={saving}
                className="btn-secondary h-8 px-3 text-[12px] disabled:opacity-50">
                {t("acc.reset")}
              </button>
              <button type="button" onClick={() => void save()} disabled={saving}
                className="btn-primary h-8 px-4 text-[12px] disabled:opacity-50">
                {saving ? t("acc.saving") : t("acc.save")}
              </button>
            </div>

            {/* ─────────────────────────────────────────── security summary */}
            <section className="rounded-[var(--radius)] border border-line bg-[var(--surface)] p-4">
              <h2 className="text-[11px] font-semibold uppercase tracking-wider text-mute">
                {t("acc.security")}
              </h2>
              <dl className="mt-3 grid gap-3 sm:grid-cols-2">
                <div className="rounded-[var(--radius)] border border-line-soft px-3 py-2">
                  <dt className="text-[10px] uppercase tracking-wider text-mute">{t("acc.twoFactor")}</dt>
                  <dd className="mt-0.5 flex items-center gap-1.5 text-[12px]">
                    <span
                      className="inline-block h-1.5 w-1.5 rounded-full"
                      style={{ background: profile?.totp_enabled ? "var(--ok-fill)" : "var(--warn-fill)" }}
                      aria-hidden="true"
                    />
                    {profile?.totp_enabled ? t("acc.enabled") : t("acc.notEnrolled")}
                  </dd>
                </div>
                <div className="rounded-[var(--radius)] border border-line-soft px-3 py-2">
                  <dt className="text-[10px] uppercase tracking-wider text-mute">{t("acc.role")}</dt>
                  <dd className="mt-0.5 font-mono text-[11.5px]">{profile?.role}</dd>
                </div>
              </dl>
              <div className="mt-3">
                <MfaPanel
                  enabled={Boolean(profile?.totp_enabled)}
                  onDone={(on) =>
                    setProfile((p) => (p ? { ...p, totp_enabled: on } : p))
                  }
                />
              </div>
              <Link
                href="/security-center"
                className="mt-3 inline-flex items-center gap-1 text-[11.5px] text-[var(--accent-soft-text)] hover:underline"
              >
                {t("acc.manage")}
                <span aria-hidden="true">&rarr;</span>
              </Link>
            </section>
          </div>
        )}
      </div>
    </AppShell>
  );
}

function Field({
  label, value, onChange, placeholder,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
}) {
  const id = "acc-" + label.toLowerCase().replace(/\s+/g, "-");
  return (
    <div>
      <label htmlFor={id} className="text-[10px] font-medium uppercase tracking-wider text-mute">
        {label}
      </label>
      <input
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="input mt-1 h-8 w-full text-[12px]"
      />
    </div>
  );
}
