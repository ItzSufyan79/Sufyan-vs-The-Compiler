/**
 * Caveatix gate for OpenCode V2.
 *
 * Hooks every shell command OpenCode's permission scanner produces and asks the
 * local Caveatix verdict service BEFORE the command executes:
 *
 *   ALLOW -> leave OpenCode's own permission decision alone (0.1 ms fast path)
 *   REVIEW -> force `ask` (even under V2's default allow-all) + explain + push to phone
 *   BLOCK -> force `deny` with reason codes (explicit configured deny stays final)
 *
 * No model calls, no cloud, no extra dependencies. The OpenCode session ID is
 * forwarded as Caveatix's `session_id`, so source-to-sink taint chains work
 * across real agent sessions automatically.
 *
 * Env:
 *   CAVEATIX_API                    default http://127.0.0.1:8787
 *   CAVEATIX_OPENCODE_TIMEOUT_MS    default 2500
 *   CAVEATIX_OPENCODE_FAIL          ask | deny | allow when service is down (default ask)
 *   CAVEATIX_OPENCODE_PUSH          0 disables phone push (default 1)
 *   CAVEATIX_OPENCODE_ACTIONS       comma-separated actions (default shell)
 */

const API = (process.env.CAVEATIX_API || "http://127.0.0.1:8787").replace(/\/$/, "");
const TIMEOUT_MS = Math.max(200, Number(process.env.CAVEATIX_OPENCODE_TIMEOUT_MS || 2500));
const FAIL_MODE = process.env.CAVEATIX_OPENCODE_FAIL || "ask";
const PUSH_ENABLED = process.env.CAVEATIX_OPENCODE_PUSH !== "0";
const GATED_ACTIONS = new Set(
  (process.env.CAVEATIX_OPENCODE_ACTIONS || "shell")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean),
);

const recentPushes = new Map();

function summarize(result) {
  const reasons = (result.reasons || [])
    .slice(0, 5)
    .map((r) => `${r.code}(+${r.weight})`)
    .join(", ") || "no reason codes";
  return { reasons, route: result.route || "-", layers: (result.layers || []).join(" -> ") };
}

async function getJSON(path) {
  const res = await fetch(API + path, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function scan(resource, sessionID, action) {
  try {
    const res = await fetch(API + "/scan", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        kind: "command",
        target: resource,
        session_id: sessionID,
        metadata: { origin: "opencode", action },
      }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return await res.json();
  } catch (err) {
    if (FAIL_MODE === "allow") return null;
    return {
      id: "offline",
      verdict: FAIL_MODE === "deny" ? "block" : "review",
      degraded: true,
      reasons: [{ code: "CAVEATIX_UNAVAILABLE", weight: 0, detail: String(err?.message || err) }],
      notification: null,
      route: "fail_closed",
      layers: [],
    };
  }
}

async function notify(ctx, event, result, verdictLabel, reasons) {
  if (!PUSH_ENABLED || !ctx.experimental?.push?.send) return;
  const key = `${event.sessionID}:${result.id}:${verdictLabel}`;
  const now = Date.now();
  if (recentPushes.get(key) && now - recentPushes.get(key) < 60_000) return;
  recentPushes.set(key, now);
  if (recentPushes.size > 200) {
    for (const [k, ts] of recentPushes) if (now - ts > 60_000) recentPushes.delete(k);
  }
  const n = result.notification || {};
  const lines = [
    `Caveatix ${verdictLabel} [${result.id}] route=${result.route}`,
    reasons,
  ];
  if (n.approve) lines.push(`approve: ${n.approve}`);
  if (n.deny) lines.push(`deny: ${n.deny}`);
  try {
    await ctx.experimental.push.send({
      id: `caveatix-${result.id}`,
      sessionID: event.sessionID,
      body: lines.join("\n"),
      attention: verdictLabel === "BLOCK",
    });
  } catch {
    // Phone push is best-effort; never break the gate.
  }
}

export default {
  id: "caveatix.gate",

  async setup(ctx) {
    const registrations = [];

    try {
      const health = await getJSON("/health");
      console.log(`[caveatix] gate connected at ${API} (${health.status}, dynamic=${health.dynamic})`);
    } catch {
      console.warn(`[caveatix] gate unreachable at ${API}; fail mode = ${FAIL_MODE}`);
    }

    registrations.push(await ctx.permission.hook("evaluate", async (event) => {
      if (!GATED_ACTIONS.has(event.action)) return;
      const resources = (event.resources || []).filter((r) => typeof r === "string" && r.trim());
      if (!resources.length) return;

      let blocked = null;
      let review = null;
      for (const resource of resources) {
        const result = await scan(resource, event.sessionID, event.action);
        if (!result) continue;
        if (result.verdict === "block") {
          blocked = { resource, result };
          break;
        }
        if (result.verdict === "review" && !review) review = { resource, result };
      }

      if (blocked) {
        const { reasons, route, layers } = summarize(blocked.result);
        event.effect = "deny";
        event.message = `Caveatix BLOCK [${blocked.result.id}] ${reasons} (route=${route}, layers=${layers})`;
        await notify(ctx, event, blocked.result, "BLOCK", reasons);
        return;
      }

      if (review) {
        const { reasons, route } = summarize(review.result);
        const n = review.result.notification || {};
        // V2's base policy allows everything; escalate to a human decision.
        event.effect = "ask";
        event.message = [
          `Caveatix REVIEW [${review.result.id}] ${reasons} (route=${route})`,
          n.approve ? `Remember this trust decision: ${n.approve}` : "",
          n.deny ? `Persistent deny: ${n.deny}` : "",
        ].filter(Boolean).join("\n");
        await notify(ctx, event, review.result, "REVIEW", reasons);
      }
    }));

    // Best-effort status slash command.
    try {
      registrations.push(await ctx.command.transform((editor) => {
        editor.add({
          name: "caveatix",
          description: "Show local Caveatix gate status and last verdicts",
          execute: async ({ sessionID }) => {
            let body;
            try {
              const health = await getJSON("/health");
              const audit = await getJSON("/audit");
              const last = (Array.isArray(audit) ? audit : []).slice(-5).map((e) => {
                const r = e.result || {};
                return `${(r.verdict || e.event || "-").toUpperCase()} ${r.id || ""} ${(r.reasons || []).map((x) => x.code).join(",") || ""}`;
              });
              body = `Caveatix ${health.status} @ ${API}\nRecent:\n${last.join("\n") || "(empty)"}`;
            } catch (err) {
              body = `Caveatix unreachable @ ${API}: ${err?.message || err}`;
            }
            console.log(`[caveatix] ${body}`);
            if (PUSH_ENABLED && ctx.experimental?.push?.send) {
              try {
                await ctx.experimental.push.send({
                  id: "caveatix-status",
                  sessionID,
                  body,
                });
              } catch {}
            }
          },
        });
      }));
    } catch (err) {
      console.warn(`[caveatix] status command unavailable: ${err?.message || err}`);
    }

    return () => {
      for (const r of registrations) void r?.dispose?.();
    };
  },
};
