"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import { apiClient, ApiError } from "@/lib/api";
import MeryActionCard from "./MeryActionCard";
import type { MeryAnswer, MeryCitation, MeryIdentity, MeryProposal } from "@/lib/api";

/**
 * Mery — the compliance copilot drawer.
 *
 * DESIGN DECISIONS THAT MATTER
 *
 * A SLIDE-OVER, NOT A PAGE. The point of a copilot is answering a question about the
 * screen you are already looking at. Navigating away would destroy the context the
 * question is about, so the drawer overlays and the page keeps its state.
 *
 * NO INVENTED TYPING ANIMATION. The answer arrives from a deterministic backend function,
 * so it is complete when the response lands. Rendering it word-by-word over a timer would
 * fake latency for visual effect -- exactly the simulated-loading pattern this product is
 * not allowed to ship. The short fade is a real state transition (request settled), not a
 * decorative delay.
 *
 * CITATIONS ARE CLICKABLE. An answer about control A.5.15 that you cannot open is a
 * rumour. Each citation links to the real record.
 *
 * THE DISCLOSURE IS ALWAYS VISIBLE. "She cannot certify compliance" is in the header, not
 * buried in a footer, because the most damaging failure mode for this product is a
 * customer believing software gave them a certificate.
 */

type Turn = {
  role: "user" | "assistant";
  text: string;
  citations?: MeryCitation[];
  grounded?: boolean;
  intent?: string;
  engine?: string;
  // A proposal attached to an assistant turn. Rendered as a card, NEVER auto-confirmed.
  proposal?: MeryProposal;
};

export default function MeryDrawer({
  open,
  onClose,
  clientId = "",
}: {
  open: boolean;
  onClose: () => void;
  /**
   * The workspace the user currently has selected in the shell.
   *
   * FOUND BY A LIVE HARNESS, NOT A UNIT TEST: without this the identity endpoint
   * correctly reports no workspace, Mery can only answer generically, and the proposal
   * chips never appear -- which reads as a broken feature rather than a missing argument.
   */
  clientId?: string;
}) {
  const pathname = usePathname() || "";
  const [identity, setIdentity] = useState<MeryIdentity | null>(null);
  const [turns, setTurns] = useState<Turn[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [conversationId, setConversationId] = useState<string>("");
  const scroller = useRef<HTMLDivElement | null>(null);

  // Load identity once per open, with the route so the chips match the surface.
  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    apiClient
      .mery({ current_route: pathname, client_id: clientId })
      .then((id) => {
        if (!cancelled) setIdentity(id);
      })
      .catch(() => {
        if (!cancelled) setError("Mery is unavailable right now.");
      });
    return () => {
      cancelled = true;
    };
    // Re-run when the workspace changes: the greeting names the role IN that workspace,
    // and the chips depend on having one.
  }, [open, pathname, clientId]);

  // Escape closes. A modal that traps the user is an accessibility failure.
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  // Keep the newest turn in view.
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
        const answer: MeryAnswer = await apiClient.meryChat({
          message,
          conversation_id: conversationId || undefined,
          client_id: identity?.client_id || undefined,
          lang: identity?.language || undefined,
        });
        if (answer.conversation_id) setConversationId(answer.conversation_id);
        setTurns((t) => [
          ...t,
          {
            role: "assistant",
            text: answer.text,
            citations: answer.citations,
            grounded: answer.grounded,
            intent: answer.intent,
            engine: answer.engine,
          },
        ]);
      } catch (err) {
        // A refused request and an outage must read differently: one is a rule, the other
        // is a fault. Collapsing them would make a guardrail look like a bug.
        const msg =
          err instanceof ApiError && err.status === 403
            ? "Your session needs the CSRF header. Reload the page and try again."
            : err instanceof ApiError && err.status === 401
              ? "Your session has expired. Sign in again."
              : "Mery could not answer that. Try again.";
        setError(msg);
      } finally {
        setBusy(false);
      }
    },
    [busy, conversationId, identity],
  );


  /**
   * Ask Mery to PROPOSE something. This does not create anything.
   *
   * The payload is built from what the user typed so the card shows a real suggestion
   * rather than a placeholder; the user then edits nothing and simply confirms or
   * discards. If they want different wording they ask again -- which is honest, because a
   * half-editable card would imply the proposal was already a draft document.
   */
  const propose = useCallback(
    async (actionType: "create_policy" | "log_risk", subject: string) => {
      if (!identity?.client_id) {
        setError("Select a workspace first.");
        return;
      }
      setError("");
      setBusy(true);
      try {
        const payload: Record<string, unknown> =
          actionType === "create_policy"
            ? { title: subject.slice(0, 200), body_md: `# ${subject}

_Draft prepared by Mery._
` }
            : { title: subject.slice(0, 200), description: "Raised from a Mery conversation.", likelihood: 3, impact: 3 };
        const proposal = await apiClient.meryProposeAction({
          action_type: actionType,
          client_id: identity.client_id,
          payload,
          conversation_id: conversationId || undefined,
        });
        setTurns((t) => [
          ...t,
          { role: "assistant", text: "Here is what I would create. Nothing exists yet.", proposal },
        ]);
      } catch (err) {
        setError(
          err instanceof ApiError && err.status === 403
            ? "Your role cannot propose that action."
            : "Mery could not prepare that suggestion.",
        );
      } finally {
        setBusy(false);
      }
    },
    // `busy` is only WRITTEN here (setBusy), never read, so it is not a dependency.
    [conversationId, identity],
  );

  if (!open) return null;

  return (
    <>
      {/* Backdrop: clicking it closes, and it is inert for screen readers. */}
      <div
        className="fixed inset-0 z-40 bg-black/40"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside
        role="dialog"
        aria-modal="true"
        aria-label="Mery, compliance copilot"
        className="fixed inset-y-0 end-0 z-50 flex w-full max-w-[420px] flex-col border-s border-line bg-[var(--surface)] shadow-2xl"
      >
        {/* ── header ───────────────────────────────────────────────── */}
        <header className="flex items-start justify-between gap-3 border-b border-line px-4 py-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span
                aria-hidden="true"
                className="grid h-6 w-6 place-items-center rounded-md bg-[var(--accent-tint)] text-[11px] font-semibold text-[var(--accent-soft-text)]"
              >
                M
              </span>
              <h2 className="text-[13px] font-semibold tracking-tight text-[var(--text)]">
                Mery
              </h2>
              <span className="text-[10px] uppercase tracking-wider text-mute">
                Compliance copilot
              </span>
            </div>
            {/* The limit is stated up front, not hidden in a footer. */}
            <p className="mt-1 text-[10.5px] leading-snug text-mute">
              Answers from your own data. Cannot certify compliance or approve policies.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Mery"
            className="rounded-md p-1.5 text-mute transition hover:bg-[var(--sunken)] hover:text-[var(--text)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
          >
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none"
                 stroke="currentColor" strokeWidth={1.5} strokeLinecap="round" aria-hidden="true">
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </button>
        </header>

        {/* ── transcript ───────────────────────────────────────────── */}
        <div ref={scroller} className="flex-1 overflow-y-auto px-4 py-4">
          {/* Opening state: greeting + real capabilities + action chips. */}
          {turns.length === 0 && (
            <div className="space-y-3">
              <p className="text-[12.5px] leading-relaxed text-[var(--text)]">
                {identity?.greeting || "Loading what I can see in this workspace…"}
              </p>

              {identity?.capabilities?.length ? (
                <ul className="space-y-1.5">
                  {identity.capabilities.slice(0, 4).map((c) => (
                    <li key={c} className="flex gap-2 text-[11.5px] leading-relaxed text-dim">
                      <span aria-hidden="true" className="mt-[3px] text-ok">
                        <svg width="11" height="11" viewBox="0 0 24 24" fill="none"
                             stroke="currentColor" strokeWidth={1.5} strokeLinecap="round">
                          <path d="M4 12.5l5 5L20 6.5" />
                        </svg>
                      </span>
                      <span>{c}</span>
                    </li>
                  ))}
                </ul>
              ) : null}

              {identity?.quick_actions?.length ? (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {identity.quick_actions.map((a) => (
                    <button
                      key={a.kind + a.label}
                      type="button"
                      onClick={() => void send(a.prompt)}
                      className="rounded-full border border-line bg-[var(--sunken)] px-2.5 py-1 text-[11px] text-dim transition hover:border-[var(--accent-border)] hover:text-[var(--text)] focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-[var(--accent)]"
                    >
                      {a.label}
                    </button>
                  ))}
                </div>
              ) : null}

              {/* Proposal chips: these create a CARD, never a row. Shown only when a
                  workspace is selected, because an action needs one to attach to. */}
              {identity?.client_id ? (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <button
                    type="button"
                    onClick={() => void propose("create_policy", "Access control policy")}
                    className="rounded-full border border-dashed border-line px-2.5 py-1 text-[11px] text-mute transition hover:border-[var(--accent-border)] hover:text-dim"
                  >
                    Draft a policy
                  </button>
                  <button
                    type="button"
                    onClick={() => void propose("log_risk", "Unresolved control gap")}
                    className="rounded-full border border-dashed border-line px-2.5 py-1 text-[11px] text-mute transition hover:border-[var(--accent-border)] hover:text-dim"
                  >
                    Log a risk
                  </button>
                </div>
              ) : null}
            </div>
          )}

          {/* Turns */}
          <div className="mt-3 space-y-3">
            {turns.map((t, i) => (
              <div key={i}>
                {t.role === "user" ? (
                  <div className="ms-auto max-w-[88%] rounded-[10px] bg-[var(--accent-tint)] px-3 py-2 text-[12px] leading-relaxed text-[var(--text)]">
                    {t.text}
                  </div>
                ) : (
                  <div className="max-w-full">
                    <p className="whitespace-pre-wrap text-[12.5px] leading-relaxed text-[var(--text)]">
                      {t.text}
                    </p>

                    {/* Ungrounded answers are labelled. A user must be able to tell
                        "no data" from "here is the data". */}
                    {t.grounded === false && (
                      <p className="mt-1.5 text-[10.5px] font-medium text-warn">
                        Not assessed — no supporting data on record.
                      </p>
                    )}

                    {t.citations?.length ? (
                      <ul className="mt-2 space-y-1">
                        {t.citations.map((c, ci) => (
                          <li key={ci}>
                            {c.href ? (
                              <a
                                href={c.href}
                                className="text-[11px] text-[var(--accent-soft-text)] underline underline-offset-2 hover:text-[var(--text)]"
                              >
                                {c.label || c.id || "source"}
                              </a>
                            ) : (
                              <span className="text-[11px] text-dim">
                                {c.label || c.id || "source"}
                              </span>
                            )}
                            {c.kind ? (
                              <span className="ms-1.5 text-[10px] uppercase tracking-wide text-mute">
                                {c.kind}
                              </span>
                            ) : null}
                          </li>
                        ))}
                      </ul>
                    ) : null}

                    {t.proposal ? <MeryActionCard proposal={t.proposal} /> : null}

                    {t.engine && t.engine !== "deterministic" && t.engine !== "guardrail" ? (
                      <p className="mt-1 text-[10px] text-mute">
                        Wording refined by a language model; facts unchanged.
                      </p>
                    ) : null}
                  </div>
                )}
              </div>
            ))}

            {/* Real pending state: a request is in flight. */}
            {busy && (
              <div role="status" className="flex items-center gap-2 text-[11px] text-mute">
                <span className="inline-block h-1.5 w-1.5 animate-pulse rounded-full bg-[var(--accent)]" />
                Reading your workspace data…
              </div>
            )}
          </div>
        </div>

        {/* ── error ────────────────────────────────────────────────── */}
        {error && (
          <div
            role="alert"
            className="mx-4 mb-2 rounded-[9px] border border-bad-soft bg-bad-soft px-3 py-2 text-[11.5px] leading-relaxed text-bad"
          >
            {error}
          </div>
        )}

        {/* ── composer ─────────────────────────────────────────────── */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            void send(draft);
          }}
          className="border-t border-line px-4 py-3"
        >
          <label htmlFor="mery-input" className="sr-only">
            Ask Mery about your compliance data
          </label>
          <div className="flex items-end gap-2">
            <textarea
              id="mery-input"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => {
                // Enter sends, Shift+Enter breaks the line: the expected behaviour for a
                // chat composer, and the reason a plain input would feel wrong.
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  void send(draft);
                }
              }}
              rows={2}
              maxLength={4000}
              placeholder="Ask about gaps, readiness, evidence…"
              className="input max-h-28 min-h-[42px] flex-1 resize-none py-2 text-[12px]"
            />
            <button
              type="submit"
              disabled={busy || !draft.trim()}
              className="btn-primary h-[42px] px-3 text-[12px]"
              aria-label="Send to Mery"
            >
              Send
            </button>
          </div>
          <p className="mt-1.5 text-[10px] text-mute">
            Paste nothing sensitive — credentials are stripped before anything leaves this server.
          </p>
        </form>
      </aside>
    </>
  );
}
