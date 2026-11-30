"use client";

/**
 * The Mery command centre at /ai.
 *
 * WHY A PAGE WHEN THE DRAWER EXISTS
 * The drawer is for a quick question about the screen you are on. This page is for the
 * task that needs room: reviewing several frameworks, keeping an audit trail of what you
 * asked, and returning to a thread days later. Deleting the page because a drawer exists
 * would mean a copilot you cannot have a long conversation with.
 *
 * Both surfaces use the SAME endpoints and the SAME guardrails, so an answer cannot differ
 * by where you asked it.
 */

import { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { AppShell } from "@/components/AppShell";
import { apiClient, ApiError } from "@/lib/api";
import { useI18n } from "@/lib/locale";
import type { MeryCitation, MeryIdentity } from "@/lib/api";

type Turn = {
  role: "user" | "assistant";
  text: string;
  citations?: MeryCitation[];
  grounded?: boolean;
  engine?: string;
};

type Thread = { id: string; title: string; updated_at: string | null };

export default function MeryPage() {
  const { t } = useI18n();
  const [identity, setIdentity] = useState<MeryIdentity | null>(null);
  const [threads, setThreads] = useState<Thread[]>([]);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [conversationId, setConversationId] = useState("");
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const scroller = useRef<HTMLDivElement | null>(null);

  const loadThreads = useCallback(async () => {
    try {
      const r = await apiClient.meryConversations();
      setThreads(r.conversations);
    } catch {
      // A thread list failure must not block asking a question.
      setThreads([]);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    Promise.all([apiClient.mery({ current_route: "ai" }).catch(() => null), loadThreads()])
      .then(([id]) => {
        if (!cancelled && id) setIdentity(id);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [loadThreads]);

  useEffect(() => {
    const el = scroller.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [turns, busy]);

  const send = useCallback(
    async (text: string) => {
      const message = text.trim();
      if (!message || busy) return;
      setError("");
      setDraft("");
      setTurns((t) => [...t, { role: "user", text: message }]);
      setBusy(true);
      try {
        const a = await apiClient.meryChat({
          message,
          conversation_id: conversationId || undefined,
          client_id: identity?.client_id || undefined,
          lang: identity?.language || undefined,
        });
        setConversationId(a.conversation_id);
        setTurns((t) => [
          ...t,
          { role: "assistant", text: a.text, citations: a.citations,
            grounded: a.grounded, engine: a.engine },
        ]);
        void loadThreads();
      } catch (err) {
        setError(
          err instanceof ApiError && err.status === 401
            ? "Your session has expired. Sign in again."
            : "Mery could not answer that. Try again.",
        );
      } finally {
        setBusy(false);
      }
    },
    [busy, conversationId, identity, loadThreads],
  );

  async function openThread(id: string) {
    setError("");
    try {
      const t = await apiClient.meryConversation(id);
      setConversationId(t.id);
      setTurns(
        t.messages.map((m) => ({
          role: m.role === "user" ? "user" : "assistant",
          text: m.content,
          citations: m.citations,
          grounded: m.grounded,
          engine: m.engine,
        })),
      );
    } catch {
      setError("That conversation could not be opened.");
    }
  }

  function newThread() {
    setConversationId("");
    setTurns([]);
    setError("");
  }

  return (
    <AppShell>
      <div className="mx-auto max-w-[1200px] px-5 pt-4">
        <Link
          href="/dashboard"
          className="inline-flex items-center gap-1 text-[11.5px] text-dim transition hover:text-[var(--text)]"
        >
          <span aria-hidden="true">&larr;</span> Dashboard
        </Link>
      </div>

<div className="mx-auto grid max-w-[1200px] grid-cols-1 gap-5 px-5 py-6 lg:grid-cols-[240px_1fr]">
      {/* ── threads ───────────────────────────────────────────────── */}
      <aside className="order-2 lg:order-1">
        <div className="flex items-center justify-between">
          <h2 className="text-[10.5px] font-semibold uppercase tracking-wider text-mute">
            Conversations
          </h2>
          <button
            type="button"
            onClick={newThread}
            className="rounded-md border border-line px-2 py-0.5 text-[10.5px] text-dim transition hover:text-[var(--text)]"
          >
            New
          </button>
        </div>

        {loading ? (
          <div className="mt-2 space-y-1.5" aria-busy="true">
            {[0, 1, 2].map((i) => (
              <div key={i} className="h-7 animate-pulse rounded bg-[var(--sunken)]" />
            ))}
          </div>
        ) : threads.length === 0 ? (
          <p className="mt-2 text-[11px] leading-relaxed text-mute">
            No conversations yet. Ask your first question.
          </p>
        ) : (
          <ul className="mt-2 space-y-0.5">
            {threads.map((t) => (
              <li key={t.id}>
                <button
                  type="button"
                  onClick={() => void openThread(t.id)}
                  className={`w-full truncate rounded-md px-2 py-1.5 text-start text-[11.5px] transition hover:bg-[var(--sunken)] ${
                    t.id === conversationId ? "bg-[var(--sunken)] text-[var(--text)]" : "text-dim"
                  }`}
                  title={t.title}
                >
                  {t.title || "Untitled"}
                </button>
              </li>
            ))}
          </ul>
        )}
      </aside>

      {/* ── main ──────────────────────────────────────────────────── */}
      <section className="order-1 flex min-h-[70vh] flex-col rounded-[12px] border border-line bg-[var(--surface)] lg:order-2">
        <header className="border-b border-line px-4 py-3">
          <h1 className="text-[15px] font-semibold tracking-tight text-[var(--text)]">Mery</h1>
          <p className="mt-0.5 text-[10.5px] text-mute">
            {identity?.disclosure ||
              "Answers from your own workspace data. Cannot certify compliance."}
          </p>
        </header>

        <div ref={scroller} className="flex-1 space-y-3 overflow-y-auto px-4 py-4">
          {turns.length === 0 && (
            <div className="space-y-3">
              <p className="text-[13px] leading-relaxed text-[var(--text)]">
                {identity?.greeting || "Assessing what I can see in this workspace…"}
              </p>
              {identity?.quick_actions?.length ? (
                <div className="flex flex-wrap gap-1.5">
                  {identity.quick_actions.map((a) => (
                    <button
                      key={a.kind + a.label}
                      type="button"
                      onClick={() => void send(a.prompt)}
                      className="rounded-full border border-line bg-[var(--sunken)] px-2.5 py-1 text-[11px] text-dim transition hover:border-[var(--accent-border)] hover:text-[var(--text)]"
                    >
                      {a.label}
                    </button>
                  ))}
                </div>
              ) : null}
            </div>
          )}

          {turns.map((t, i) => (
            <div key={i}>
              {t.role === "user" ? (
                <div className="ms-auto max-w-[85%] rounded-[10px] bg-[var(--accent-tint)] px-3 py-2 text-[12.5px] text-[var(--text)]">
                  {t.text}
                </div>
              ) : (
                <div>
                  <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-[var(--text)]">
                    {t.text}
                  </p>
                  {t.grounded === false && (
                    <p className="mt-1 text-[10.5px] font-medium text-warn">
                      Not assessed — no supporting data on record.
                    </p>
                  )}
                  {t.citations?.length ? (
                    <ul className="mt-2 flex flex-wrap gap-x-3 gap-y-1">
                      {t.citations.map((c, ci) => (
                        <li key={ci} className="text-[11px]">
                          {c.href ? (
                            <a href={c.href} className="text-[var(--accent-soft-text)] underline underline-offset-2">
                              {c.label || c.id}
                            </a>
                          ) : (
                            <span className="text-dim">{c.label || c.id}</span>
                          )}
                        </li>
                      ))}
                    </ul>
                  ) : null}
                </div>
              )}
            </div>
          ))}

          {busy && (
            <div role="status" className="text-[11px] text-mute">{t("mery.reading")}</div>
          )}
        </div>

        {error && (
          <div role="alert" className="mx-4 mb-2 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[11.5px] text-bad">
            {error}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void send(draft);
          }}
          className="border-t border-line px-4 py-3"
        >
          <label htmlFor="mery-page-input" className="sr-only">Ask Mery</label>
          <div className="flex items-end gap-2">
            <textarea
              id="mery-page-input"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void send(draft);
                }
              }}
              rows={2}
              maxLength={4000}
              placeholder="Ask about gaps, readiness, evidence, policies…"
              className="input max-h-32 min-h-[44px] flex-1 resize-none py-2 text-[12.5px]"
            />
            <button type="submit" disabled={busy || !draft.trim()} className="btn-primary h-[44px] px-4">
              Send
            </button>
          </div>
        </form>
        </section>
      </div>
    </AppShell>
  );
}
