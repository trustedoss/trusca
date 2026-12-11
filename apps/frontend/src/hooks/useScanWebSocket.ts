// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * useScanWebSocket — Phase 2 PR #9 task 2.10.
 *
 * Connects to `ws(s)://<host>/ws/scans/<scan_id>` and streams progress
 * frames per the backend contract pinned in apps/backend/api/v1/ws.py.
 *
 * Lifecycle:
 *   1. Mount → state="connecting" → open WebSocket.
 *   2. onopen → state="authenticating" → send `{type:"auth", token}` (read
 *      from the auth store at send time, never cached).
 *   3. Server emits initial sync frame → state="open" → onmessage drives
 *      `lastMessage` updates.
 *   4. Terminal step (succeeded / failed / cancelled) → close 1000 ourselves
 *      and stay in state="closed" with `isTerminal=true`. No reconnect.
 *
 * Reconnect policy (close codes — see ws.py):
 *   - 1000 (normal) / 1001 (newer_connection) → no reconnect.
 *   - 1008 (auth_*)                            → dispatch `auth:expired`,
 *                                                stop reconnecting.
 *   - 4400 (bad_message) / 4403 / 4404         → no reconnect (client bug
 *                                                or server-rejected access).
 *   - 4429 (capacity_at_limit, W4)             → no automatic reconnect
 *                                                (retrying immediately would
 *                                                hammer an already-full
 *                                                server), but NOT treated as
 *                                                an auth bounce, see
 *                                                StreamStopped.tsx for why
 *                                                this needed its own code
 *                                                rather than reusing 1008.
 *   - 1011 / network failure                   → exponential backoff
 *                                                (1s → 2s → 4s → 8s → 30s).
 *                                                Stop after 5 minutes
 *                                                cumulative.
 *
 * StrictMode + HMR safety: every effect cleans up its socket and timers, so
 * the double-mount pattern never leaks. Tests stub `globalThis.WebSocket`.
 */
import { useCallback, useEffect, useRef, useState } from "react";

import { isStaticDemo } from "@/lib/staticDemo";
import { buildScanProgressUrl } from "@/lib/wsBase";
import { useAuthStore } from "@/stores/authStore";

export type ScanStep =
  | "bootstrap"
  | "fetch"
  | "cdxgen"
  | "scancode"
  // v2.4.0 (ADR-0001): `trivy` replaces the historical `dt_findings` /
  // `dt_upload` slots. The backend no longer emits the legacy slugs and
  // v2.4.0 is the first public release — no shim retained (per the project's
  // explicit "no back-compat shim" decision for the pre-public DT removal).
  | "trivy"
  | "finalize"
  | "succeeded"
  | "failed"
  // BUG-007: a user/admin cancellation is a terminal disposition too. The
  // backend cancel path may not publish a `cancelled` progress frame today
  // (it mutates the DB row + revokes Celery), but if it ever does, the hook
  // must treat it as terminal so the drawer stops at the cancelled state
  // instead of leaving the bar stuck near completion.
  | "cancelled"
  // The publisher may emit other strings if the pipeline grows; keeping
  // the type open at the boundary keeps callers honest.
  | (string & {});

export interface ScanProgressMessage {
  /**
   * P2 #8c — explicit frame-type discriminator. Older backends omit this
   * field; the hook treats a missing `type` as `"progress"` for back-compat.
   */
  type?: "progress";
  percent: number;
  step: ScanStep;
  ts: string;
}

/**
 * P2 #8c — a single tool log line streamed from a subprocess (cdxgen /
 * scancode). The backend publishes one of these per stdout/stderr line; the
 * scan drawer renders them as a live tool trace.
 */
export interface ScanLogMessage {
  type: "log";
  /** Pipeline stage that produced the line (e.g. `"cdxgen"` / `"scancode"`). */
  stage: ScanStep | string;
  stream: "stdout" | "stderr";
  /** Line text, truncated server-side. May carry a `…(truncated)` suffix. */
  line: string;
  ts: string;
}

export type ScanWebSocketState =
  | "idle"
  | "connecting"
  | "authenticating"
  | "open"
  | "closed"
  | "error";

export interface UseScanWebSocketResult {
  state: ScanWebSocketState;
  lastMessage: ScanProgressMessage | null;
  /**
   * P2 #8 — append-only ring buffer of every PROGRESS frame the hook has
   * received for this connection, capped at {@link MESSAGE_HISTORY_CAP}.
   * The pipeline glyph row in ScanProgress consults this for the per-step
   * trace (timestamps, percent jumps, step transitions). Oldest entries
   * are dropped FIFO once the cap is hit.
   *
   * Tool log lines (cdxgen / scancode stdout / stderr) are NOT carried
   * here — they live on `logMessages` so the log panel can FIFO-cap them
   * independently at a much higher ceiling (subprocess output volume is
   * orders of magnitude larger than progress event volume).
   */
  messages: ScanProgressMessage[];
  /**
   * P2 #8c — append-only ring buffer of every LOG frame (tool stdout /
   * stderr line) received for this connection, capped at
   * {@link LOG_HISTORY_CAP}. The log panel in ScanProgress renders these
   * verbatim, color-coded by stream. Oldest entries are dropped FIFO once
   * the cap is hit. Cleared when the hook reconnects to a fresh `scanId`.
   */
  logMessages: ScanLogMessage[];
  closeCode: number | null;
  closeReason: string | null;
  reconnectAttempt: number;
  /**
   * C4: the hook has stopped trying and will not start again on its own.
   *
   * Distinct from `state === "error"`, which this hook also sets for a
   * transient socket error it is about to retry, and for a `WebSocket`
   * constructor that threw. Only this flag means "nothing more will happen
   * unless someone asks", which is the only condition under which it is
   * honest to show a reader a Reconnect button.
   *
   * Two ways to get here: the five-minute reconnect budget ran out, or the
   * server closed with a code this hook does not retry (an eviction by a
   * newer connection, a rejected request, a scan that is not there). An
   * expired session is deliberately NOT one of them: that path dispatches
   * `auth:expired` and the app signs the reader out, so a Reconnect button
   * would be offering to retry something that is about to navigate away.
   */
  gaveUp: boolean;
  /**
   * Open a new socket now, clearing the reconnect budget and the attempt
   * counter. Safe to call at any time; a no-op while a socket is alive.
   */
  reconnect: () => void;
  /**
   * True once the latest frame's step is a terminal value
   * (succeeded / failed / cancelled).
   */
  isTerminal: boolean;
}

/** P2 #8 — hard cap on the progress-message history ring buffer. */
const MESSAGE_HISTORY_CAP = 500;
/**
 * P2 #8c — hard cap on the tool-log ring buffer. Tool stdout/stderr is
 * far higher-volume than progress events (a 30-minute scan can emit
 * thousands of lines), so the budget is correspondingly larger. The
 * backend independently caps at SCAN_LOG_MAX_LINES_PER_SCAN — this UI
 * cap defends against the rare case where the operator dialled up the
 * server-side cap past 5000.
 */
const LOG_HISTORY_CAP = 5000;

interface UseScanWebSocketOptions {
  /** Disable the connection without unmounting the component. */
  enabled?: boolean;
  /**
   * Override the WebSocket constructor (tests inject a mock). Real callers
   * should leave this unset — we read globalThis.WebSocket at connect time.
   */
  socketFactory?: (url: string) => WebSocket;
  /**
   * Override the URL builder. Tests use this so they don't need to mock
   * `import.meta.env`.
   */
  urlBuilder?: (scanId: string) => string;
  /**
   * Override the dispatcher for `auth:expired`. Tests use this to assert.
   */
  onAuthExpired?: () => void;
  /**
   * BUG-007 fallback — invoked when the socket closes WITHOUT having reached a
   * terminal step (succeeded / failed / cancelled) and the close is not an
   * auth bounce. The backend cancel path closes the stream without publishing
   * a `cancelled` frame, so the drawer uses this hook to refetch the scan
   * status once and reflect the real disposition (e.g. cancelled). `code`
   * carries the WebSocket close code so callers can ignore expected codes if
   * they want to.
   */
  onNonTerminalClose?: (code: number) => void;
}

// Reconnect schedule (ms). The 5th and beyond cap at 30s.
const RECONNECT_BACKOFF_MS = [1_000, 2_000, 4_000, 8_000, 30_000];
// Stop reconnecting once cumulative attempts have spanned 5 minutes —
// the user is almost certainly offline.
const RECONNECT_BUDGET_MS = 5 * 60_000;

const TERMINAL_STEPS: ReadonlySet<string> = new Set([
  "succeeded",
  "failed",
  // BUG-007: cancellation is terminal — the drawer must recognise it so the
  // progress bar stops and the close handler skips reconnect.
  "cancelled",
]);

const NO_RECONNECT_CODES: ReadonlySet<number> = new Set([
  1000, 1001, 1008, 4400, 4403, 4404, 4429,
]);

function isTerminalStep(step: string | null | undefined): boolean {
  return typeof step === "string" && TERMINAL_STEPS.has(step);
}

function pickBackoff(attempt: number): number {
  const idx = Math.min(attempt, RECONNECT_BACKOFF_MS.length - 1);
  return RECONNECT_BACKOFF_MS[idx];
}

export function useScanWebSocket(
  scanId: string | null,
  opts: UseScanWebSocketOptions = {},
): UseScanWebSocketResult {
  const {
    enabled = true,
    socketFactory,
    urlBuilder,
    onAuthExpired,
    onNonTerminalClose,
  } = opts;

  const [state, setState] = useState<ScanWebSocketState>("idle");
  const [lastMessage, setLastMessage] = useState<ScanProgressMessage | null>(
    null,
  );
  // P2 #8 — progress-frame history for the per-step glyph row.
  const [messages, setMessages] = useState<ScanProgressMessage[]>([]);
  // P2 #8c — tool log lines (cdxgen / scancode stdout / stderr) separated
  // from progress frames so the log panel can FIFO-cap them at a higher
  // ceiling than progress events.
  const [logMessages, setLogMessages] = useState<ScanLogMessage[]>([]);
  const [closeCode, setCloseCode] = useState<number | null>(null);
  const [closeReason, setCloseReason] = useState<string | null>(null);
  const [reconnectAttempt, setReconnectAttempt] = useState(0);
  const [gaveUp, setGaveUp] = useState(false);

  // Refs survive across renders and StrictMode double-invocation. We use
  // refs (not state) for anything the cleanup path needs to read without
  // triggering a re-render.
  const socketRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reconnectStartedAtRef = useRef<number | null>(null);
  const cancelledRef = useRef(false);
  const terminalReachedRef = useRef(false);
  // Tracks the latest reconnect attempt index so the `visibilitychange`
  // handler can resume from the right slot when the tab becomes visible
  // mid-backoff. We do not want to use React state here — the handler
  // must read the freshest value synchronously without re-running the
  // effect.
  const lastAttemptRef = useRef(0);
  // Set by the effect on every run so `reconnect()` can reach the current
  // `open`. The effect closes over `scanId`, so the callback cannot be
  // defined outside it, and the hook's consumers need a stable identity.
  const reopenRef = useRef<(() => void) | null>(null);
  // Mirrors the `gaveUp` state for the handlers, which run outside React's
  // render and must read the freshest value synchronously.
  const gaveUpRef = useRef(false);

  // Keep the latest `onNonTerminalClose` in a ref so the close handler (which
  // is created once per effect run, keyed on scanId/enabled) always calls the
  // freshest callback without re-opening the socket.
  const onNonTerminalCloseRef = useRef(onNonTerminalClose);
  onNonTerminalCloseRef.current = onNonTerminalClose;

  // Stable identity across renders so a consumer can hand this straight to
  // an onClick without re-rendering the button on every frame.
  const reconnect = useCallback(() => {
    reopenRef.current?.();
  }, []);

  useEffect(() => {
    cancelledRef.current = false;
    terminalReachedRef.current = false;
    lastAttemptRef.current = 0;
    gaveUpRef.current = false;
    setGaveUp(false);
    // P2 #8 — reset the log buffer on every connect; a fresh scanId must
    // not carry frames from a previous scan into the new panel.
    setMessages([]);
    // P2 #8c — same for the tool-log buffer.
    setLogMessages([]);

    // The static demo has no server to stream from; the scan's REST record
    // is all there is.
    if (!enabled || isStaticDemo() || scanId == null || scanId === "") {
      // Nothing to do — make sure we report idle and clear any leftover state.
      setState("idle");
      return () => {
        // No-op — nothing was opened.
      };
    }

    function clearReconnectTimer() {
      if (reconnectTimerRef.current !== null) {
        clearTimeout(reconnectTimerRef.current);
        reconnectTimerRef.current = null;
      }
    }

    function dispatchAuthExpired() {
      if (onAuthExpired) {
        onAuthExpired();
        return;
      }
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("auth:expired"));
      }
    }

    function notifyNonTerminalClose(code: number) {
      const cb = onNonTerminalCloseRef.current;
      if (cb) cb(code);
    }

    /** Stop, and say so. Nothing reopens the socket until someone asks. */
    function giveUp() {
      gaveUpRef.current = true;
      setGaveUp(true);
      setState("error");
    }

    function open(attempt: number) {
      if (cancelledRef.current) {
        return;
      }
      const builder = urlBuilder ?? buildScanProgressUrl;
      const url = builder(scanId as string);

      // Read the token *now*, never at module scope (CLAUDE.md §11).
      const token = useAuthStore.getState().accessToken;
      if (!token) {
        // No token yet — flip to closed and wait for a remount once auth
        // bootstraps. RequireAuth gates on the same store so production
        // routes never reach here token-less, but tests can.
        setState("closed");
        return;
      }

      setState("connecting");

      let socket: WebSocket;
      try {
        const factory =
          socketFactory ??
          ((u: string) => new (globalThis.WebSocket as typeof WebSocket)(u));
        socket = factory(url);
      } catch (err) {
        // WebSocket constructor can throw on hostile URLs — treat like a
        // network failure and back off.
        console.error("useScanWebSocket: socket constructor failed", err);
        setState("error");
        scheduleReconnect(attempt);
        return;
      }

      socketRef.current = socket;

      socket.onopen = () => {
        if (cancelledRef.current) {
          return;
        }
        setState("authenticating");
        // Re-read the token at send time so a refresh that landed between
        // construction and open uses the freshest value.
        const sendToken = useAuthStore.getState().accessToken;
        if (!sendToken) {
          // Lost the token while the handshake was in-flight; close
          // gracefully and let auth bootstrap re-trigger.
          try {
            socket.close(1000, "no_token");
          } catch {
            // Ignore — already-closed sockets throw on .close in some
            // environments.
          }
          return;
        }
        try {
          socket.send(JSON.stringify({ type: "auth", token: sendToken }));
        } catch (err) {
          console.error("useScanWebSocket: send(auth) failed", err);
        }
      };

      socket.onmessage = (event: MessageEvent) => {
        if (cancelledRef.current) {
          return;
        }
        // P2 #8c — parse first, then dispatch on the `type` discriminator.
        // Older backends omit `type`; the historical {percent, step, ts}
        // shape is interpreted as a progress frame (back-compat). A log
        // frame is recognised by `type: "log"` AND a string `line` — both
        // checks are belt-and-suspenders because the payload is JSON parsed
        // from untrusted bytes.
        let parsedProgress: ScanProgressMessage | null = null;
        let parsedLog: ScanLogMessage | null = null;
        try {
          const raw =
            typeof event.data === "string"
              ? event.data
              : new TextDecoder().decode(event.data as ArrayBuffer);
          const obj = JSON.parse(raw) as Record<string, unknown>;
          const ty = typeof obj?.type === "string" ? obj.type : undefined;
          if (ty === "log") {
            if (
              typeof obj.stage === "string" &&
              (obj.stream === "stdout" || obj.stream === "stderr") &&
              typeof obj.line === "string" &&
              typeof obj.ts === "string"
            ) {
              parsedLog = {
                type: "log",
                stage: obj.stage,
                stream: obj.stream,
                line: obj.line,
                ts: obj.ts,
              };
            }
          } else {
            // `progress` OR missing `type` (legacy) — same shape as before.
            if (
              typeof obj.percent === "number" &&
              typeof obj.step === "string" &&
              typeof obj.ts === "string"
            ) {
              parsedProgress = {
                type: "progress",
                percent: obj.percent,
                step: obj.step,
                ts: obj.ts,
              };
            }
          }
        } catch (err) {
          console.error("useScanWebSocket: bad frame", err);
        }

        // Any valid frame counts as the connection being live — reset the
        // reconnect budget BEFORE we decide what to do with the payload.
        if (parsedProgress != null || parsedLog != null) {
          setState("open");
          reconnectStartedAtRef.current = null;
          lastAttemptRef.current = 0;
          setReconnectAttempt(0);
        }

        if (parsedProgress != null) {
          setLastMessage(parsedProgress);
          setMessages((prev) => {
            const next = prev.length >= MESSAGE_HISTORY_CAP
              ? prev.slice(prev.length - MESSAGE_HISTORY_CAP + 1)
              : prev.slice();
            next.push(parsedProgress!);
            return next;
          });
          if (isTerminalStep(parsedProgress.step)) {
            terminalReachedRef.current = true;
            // Close cleanly; the close handler will record code 1000 and
            // skip reconnect.
            try {
              socket.close(1000, "terminal");
            } catch {
              // Already-closed is fine.
            }
          }
        }

        if (parsedLog != null) {
          // P2 #8c — append into the bounded log buffer. We use a
          // functional update so concurrent renders see a consistent
          // buffer; FIFO eviction keeps the array length ≤ LOG_HISTORY_CAP.
          setLogMessages((prev) => {
            const next = prev.length >= LOG_HISTORY_CAP
              ? prev.slice(prev.length - LOG_HISTORY_CAP + 1)
              : prev.slice();
            next.push(parsedLog!);
            return next;
          });
        }
      };

      socket.onerror = () => {
        // The Browser fires a generic Event without code/reason. The close
        // handler runs immediately after with the real disposition — let it
        // own the reconnect decision.
        if (cancelledRef.current) {
          return;
        }
        setState("error");
      };

      socket.onclose = (event: CloseEvent) => {
        if (cancelledRef.current) {
          return;
        }
        setCloseCode(event.code);
        setCloseReason(event.reason || null);
        socketRef.current = null;

        // Terminal step → we initiated the close ourselves; stay closed.
        if (terminalReachedRef.current) {
          setState("closed");
          return;
        }

        // 1008 → auth: bounce to login, no reconnect. NOT a candidate for the
        // BUG-007 status refetch — the session is gone, a refetch would 401.
        if (event.code === 1008) {
          setState("closed");
          dispatchAuthExpired();
          return;
        }

        if (NO_RECONNECT_CODES.has(event.code)) {
          setState("closed");
          // C4: these end the stream as surely as the budget running out,
          // and until now the panel went on saying "reconnecting" while
          // nothing reconnected. 1000 is the exception: this hook sends it
          // itself on unmount and on a terminal frame, so it is us leaving
          // rather than the stream stopping.
          if (event.code !== 1000) {
            giveUp();
          }
          if (event.code === 4400) {
            console.error(
              "useScanWebSocket: server rejected first frame (4400)",
              event.reason,
            );
          }
          // BUG-007: the stream ended without a terminal frame and we will
          // NOT reconnect — refetch the scan status so a cancellation that the
          // backend never published over WS still surfaces in the drawer.
          notifyNonTerminalClose(event.code);
          return;
        }

        // Everything else (1011, 1006 transport, 0) → reconnect. We still
        // signal a non-terminal close so the drawer can refetch the scan
        // status — a cancellation revokes the worker, which can drop the
        // socket with 1011/1006 and never sends a `cancelled` frame.
        setState("closed");
        notifyNonTerminalClose(event.code);
        scheduleReconnect(attempt);
      };
    }

    function scheduleReconnect(prevAttempt: number) {
      if (cancelledRef.current) {
        return;
      }
      if (reconnectStartedAtRef.current == null) {
        reconnectStartedAtRef.current = Date.now();
      }
      const elapsed = Date.now() - reconnectStartedAtRef.current;
      if (elapsed > RECONNECT_BUDGET_MS) {
        // Give up. Five minutes of failed attempts is long enough that
        // something bigger has gone wrong than a lost packet, and a progress
        // bar that says "reconnecting" for an hour is a lie told slowly.
        //
        // `gaveUp` rather than `state` alone: this hook sets `state="error"`
        // for a transient socket error too, and the reader can only be
        // offered a Reconnect button when nothing else is coming.
        giveUp();
        return;
      }
      const nextAttempt = prevAttempt + 1;
      const delay = pickBackoff(prevAttempt);
      lastAttemptRef.current = nextAttempt;
      setReconnectAttempt(nextAttempt);
      reconnectTimerRef.current = setTimeout(() => {
        reconnectTimerRef.current = null;
        open(nextAttempt);
      }, delay);
    }

    /**
     * Visibility-change handler — Phase 6 PR #19 chore D.
     *
     * When the tab regains focus, an in-flight backoff timer can be
     * stale: the network may have come back ten seconds ago but our
     * timer is still queued for another 20 seconds (or 30, the cap).
     * Browsers also throttle setTimeout in hidden tabs, so the user
     * can sit on a "Reconnecting in 30s" UI long after the issue is
     * gone.
     *
     * Behavior:
     *   - On `visibilitychange` to `"visible"`: if the socket is
     *     missing/closing OR a reconnect timer is pending, cancel the
     *     pending timer and immediately call `open()` with the next
     *     attempt index. We do NOT reset `reconnectStartedAtRef` —
     *     the 5-minute budget continues to tick so a wedged backend
     *     still surfaces as `state="error"` eventually.
     *   - When the tab is hidden, we do nothing (no pause). The
     *     active socket keeps streaming so a long scan completes even
     *     if the user steps away.
     */
    function handleVisibilityChange() {
      if (cancelledRef.current) return;
      if (typeof document === "undefined") return;
      if (document.visibilityState !== "visible") return;
      // C4: once the hook has given up, coming back to the tab does not
      // quietly start it again. It used to, without clearing the budget, so
      // the panel flickered out of its "stopped" state and back into it on
      // the next failure. Having said "stopped", the only thing that starts
      // it is the reader pressing the button.
      if (gaveUpRef.current) return;
      const sock = socketRef.current;
      const isWaiting = reconnectTimerRef.current !== null;
      // readyState: 0=CONNECTING, 1=OPEN, 2=CLOSING, 3=CLOSED.
      const isDownOrClosing =
        sock == null || sock.readyState === 2 || sock.readyState === 3;
      if (!isWaiting && !isDownOrClosing) {
        // Healthy connection — nothing to do.
        return;
      }
      // Cancel the pending backoff slot, then reconnect now without
      // resetting the cumulative budget.
      clearReconnectTimer();
      open(lastAttemptRef.current);
    }

    /**
     * The Reconnect button's handler.
     *
     * Clears the budget as well as the attempt counter: the reader asking
     * for another go is new information, and starting them mid-backoff at
     * a 30-second slot with four minutes of budget already spent would make
     * the button look broken.
     */
    reopenRef.current = () => {
      if (cancelledRef.current) return;
      const sock = socketRef.current;
      if (sock != null && (sock.readyState === 0 || sock.readyState === 1)) {
        return;
      }
      clearReconnectTimer();
      reconnectStartedAtRef.current = null;
      lastAttemptRef.current = 0;
      setReconnectAttempt(0);
      gaveUpRef.current = false;
      setGaveUp(false);
      open(0);
    };

    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }

    open(0);

    return () => {
      cancelledRef.current = true;
      reopenRef.current = null;
      clearReconnectTimer();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibilityChange);
      }
      const sock = socketRef.current;
      socketRef.current = null;
      if (sock != null) {
        try {
          // 1000 = normal closure. We deliberately close even mid-handshake
          // so HMR / StrictMode double-mounts do not leak.
          sock.close(1000, "unmount");
        } catch {
          // Already closed.
        }
      }
    };
    // We deliberately re-run when scanId / enabled change. Other deps are
    // refs / module-level — they don't trigger this.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId, enabled]);

  return {
    state,
    lastMessage,
    messages,
    logMessages,
    closeCode,
    closeReason,
    reconnectAttempt,
    gaveUp,
    reconnect,
    isTerminal: isTerminalStep(lastMessage?.step ?? null),
  };
}
