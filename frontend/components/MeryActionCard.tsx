"use client";

import { useState } from "react";
import { apiClient, ApiError } from "@/lib/api";
import type { MeryProposal } from "@/lib/api";

/**
 * A Mery Action Card: a mutation that has NOT happened yet.
 *
 * WHY THIS IS A COMPONENT AND NOT A CHAT BUTTON
 * The card is the only place a proposal can be turned into a real row. Keeping it separate
 * means the confirm control is visible, labelled with what it will create, and impossible
 * to trigger by sending another chat message.
 *
 * THREE DESIGN RULES, EACH PROTECTING AGAINST A REAL FAILURE
 *
 * 1. THE CARD NEVER AUTO-CONFIRMS. Not on mount, not on a timer, not when the conversation
 *    scrolls past. A mutation that happens because a user scrolled is not consented to.
 *
 * 2. THE BUTTON LABEL NAMES THE CONSEQUENCE ("Create draft policy"), not "OK". A generic
 *    confirm teaches people to click through without reading.
 *
 * 3. THE RESULT IS SHOWN, INCLUDING FAILURE. On success the card says what was created (and
 *    that it is a draft); on failure it shows the server's reason. Silently vanishing on
 *    success is how a user ends up unsure whether they just created a duplicate.
 */

export default function MeryActionCard({
  proposal,
  onDecided,
}: {
  proposal: MeryProposal;
  onDecided?: (p: MeryProposal) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [current, setCurrent] = useState<MeryProposal>(proposal);

  const pending = current.status === "pending" && current.can_confirm;

  async function act(kind: "confirm" | "cancel") {
    setBusy(true);
    setError("");
    try {
      const next =
        kind === "confirm"
          ? await apiClient.meryConfirmAction(current.id)
          : await apiClient.meryCancelAction(current.id);
      setCurrent(next);
      onDecided?.(next);
    } catch (err) {
      // A 409 means the state moved under us (already confirmed, or expired). Reloading
      // the card is the honest response; pretending nothing happened is not.
      if (err instanceof ApiError && err.status === 409) {
        setError(err.message);
      } else if (err instanceof ApiError && err.status === 422) {
        setError("The suggestion was incomplete: " + err.message);
      } else {
        setError("That could not be completed. Nothing was changed.");
      }
    } finally {
      setBusy(false);
    }
  }

  const stateColour =
    current.status === "confirmed"
      ? "border-ok-soft bg-ok-soft"
      : current.status === "failed" || current.status === "expired"
        ? "border-warn-soft bg-warn-soft"
        : "border-line bg-[var(--sunken)]";

  return (
    <div className={`mt-2 rounded-[10px] border ${stateColour} px-3 py-2.5`}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-[9.5px] font-semibold uppercase tracking-wider text-mute">
            {pending ? "Proposed action" : "Action " + current.status}
          </p>
          <p className="mt-0.5 text-[12px] font-medium text-[var(--text)]">
            {current.label}
          </p>
          <p className="mt-0.5 break-words text-[11px] leading-relaxed text-dim">
            {current.summary}
          </p>
        </div>
      </div>

      {pending ? (
        <>
          <p className="mt-1.5 text-[10.5px] leading-snug text-mute">
            Nothing has been created yet. Confirming runs this as you, and is recorded in the
            audit log.
          </p>
          <div className="mt-2 flex gap-1.5">
            <button
              type="button"
              disabled={busy}
              onClick={() => void act("confirm")}
              className="btn-primary h-7 px-2.5 text-[11px]"
            >
              {busy ? "Working…" : current.label}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void act("cancel")}
              className="h-7 rounded-md border border-line px-2.5 text-[11px] text-dim transition hover:text-[var(--text)]"
            >
              Discard
            </button>
          </div>
        </>
      ) : current.status === "confirmed" ? (
        <p className="mt-1.5 text-[10.5px] font-medium text-ok">
          Created as a draft. Review and approve it in Policies.
        </p>
      ) : current.status === "failed" ? (
        <p className="mt-1.5 text-[10.5px] leading-snug text-bad">
          Not created. {current.result_error || "The server rejected it."}
        </p>
      ) : current.status === "expired" ? (
        <p className="mt-1.5 text-[10.5px] text-warn">
          Expired. Ask Mery again if you still want this.
        </p>
      ) : (
        <p className="mt-1.5 text-[10.5px] text-mute">Discarded.</p>
      )}

      {error && (
        <p role="alert" className="mt-1.5 text-[10.5px] leading-snug text-bad">
          {error}
        </p>
      )}
    </div>
  );
}
