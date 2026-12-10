/**
 * ANH Retention, Normalization & Security Utility Engine
 * Shared across global.js, ANH Dashboard (app.js), and Admin Console (admin.js).
 */

export const DAY_MS = 24 * 60 * 60 * 1000;
export const IRREGULAR_RETENTION_DAYS = 180;
export const REGULAR_HEAVY_RETENTION_DAYS = 90;

/**
 * Escapes HTML special characters to prevent DOM XSS when rendering strings.
 */
export function escapeHtml(value) {
  if (value === null || value === undefined) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Validates URLs to allow only safe http(s) schemes.
 */
export function sanitizeUrl(url) {
  if (!url || typeof url !== "string") return "#";
  try {
    const base = typeof window !== "undefined" && window.location ? window.location.origin : "https://anh-dashboard-881238.web.app";
    const parsed = new URL(url.trim(), base);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
  } catch (_) {}
  return "#";
}

/**
 * Normalizes a URL into a canonical project/site key so multiple visit logs
 * pointing to different pages/queries of the same site resolve to 1 Feedback Pool entry.
 */
export function normalizeSiteKey(url) {
  if (!url || typeof url !== "string") return "";
  try {
    const parsed = new URL(url.trim());
    const origin = parsed.origin.toLowerCase();
    const host = parsed.hostname.toLowerCase();
    if (host.endsWith(".github.io")) {
      const segs = parsed.pathname.split("/").filter(Boolean);
      if (segs.length > 0) {
        return `${origin}/${segs[0].toLowerCase()}`;
      }
    }
    return origin;
  } catch (_) {
    return String(url).trim().toLowerCase().slice(0, 200);
  }
}

/**
 * Maps known Akshat Network Hub URLs/hosts to a friendly project name.
 */
export function detectProjectName(url, fallbackTitle = "") {
  const siteKey = normalizeSiteKey(url);
  if (!siteKey) return fallbackTitle || "Akshat Network Hub";
  if (siteKey.includes("anh-dashboard-881238")) return "ANH Dashboard";
  if (siteKey.includes("dpgnotes")) return "DPGNotes";
  if (siteKey.includes("ai-advance-url-analyzer")) return "AI URL Analyzer";
  if (siteKey.includes("/quizzone")) return "Quizzone";
  if (siteKey.includes("/searchengine")) return "ANH Search Engine";
  if (siteKey.includes("/dpgstudent-881238")) return "DPG STM Blog";
  if (siteKey.includes("/url-inspector-seo-analyst")) return "URL Inspector & SEO Analyst";
  if (siteKey.includes("/sitemapgeneratorxml")) return "Sitemap Generator XML";
  if (siteKey.includes("/akshatnetworkhub")) return "Akshat Network Hub";
  if (siteKey.includes("/myportfoliosite") || siteKey.includes("/portfolio")) return "Akshat Portfolio";
  try {
    return new URL(url).hostname;
  } catch (_) {
    return fallbackTitle || "ANH Project";
  }
}

/**
 * Normalizes both legacy flat (global2.js) and nested (global.js) visit_logs documents.
 */
export function normalizeVisitLog(docId, data = {}) {
  const current = data.current && typeof data.current === "object" ? data.current : {};
  const previous = data.previous && typeof data.previous === "object" ? data.previous : {};
  const next = data.next && typeof data.next === "object" ? data.next : {};
  const diagnostics = data.diagnostics && typeof data.diagnostics === "object" ? data.diagnostics : {};

  const url = current.url || data.url || "";
  const title = current.title || data.title || url || "Untitled Page";
  const description = current.description || data.description || "No Description";
  const logId = current.log_id || data.log_id || docId;
  const tsIso = data.timestamp || new Date().toISOString();
  const parsedTs = Date.parse(tsIso);
  const timestampMs = Number.isFinite(parsedTs) ? parsedTs : Date.now();

  const siteKey = data.site_key || normalizeSiteKey(url);
  const project = data.project || detectProjectName(url, title);

  return {
    id: docId,
    uid: data.uid || "",
    email: data.email || "",
    project,
    siteKey,
    current: {
      log_id: logId,
      url,
      path: current.path || "",
      title,
      description
    },
    previous: {
      log_id: previous.log_id || data.previous_log_id || null,
      url: previous.url || data.previous_page_url || null,
      title: previous.title || (previous.url || data.previous_page_url ? "Previous Page" : null)
    },
    next: {
      log_id: next.log_id || data.next_log_id || null,
      url: next.url || data.next_page_url || null,
      title: next.title || (next.url || data.next_page_url ? "Next Page" : null)
    },
    diagnostics: {
      device: diagnostics.device || data.device || "-",
      viewport: diagnostics.viewport || data.viewport || "-",
      language: diagnostics.language || data.language || "-",
      platform: diagnostics.platform || "-",
      online: diagnostics.online !== undefined ? diagnostics.online : (data.online !== undefined ? data.online : true),
      referrer: diagnostics.referrer || data.referrer || "",
      user_agent: diagnostics.user_agent || data.user_agent || "",
      load_time: diagnostics.load_time ?? null,
      console_errors: Array.isArray(diagnostics.console_errors)
        ? diagnostics.console_errors
        : (Array.isArray(data.console_errors) ? data.console_errors : []),
      warnings: Array.isArray(diagnostics.warnings) ? diagnostics.warnings : []
    },
    retention: data.retention || null,
    timestamp: tsIso,
    timestampMs
  };
}

/**
 * Adaptive Log Retention Algorithm:
 * Detects whether a user's activity pattern represents:
 *  - Heavy Usage / Regular Routine Visit Case -> purge after 90 days
 *  - Irregular Usage / Visit Case -> purge after 180 days
 *
 * Criteria for Heavy / Regular Routine Usage:
 *  - >= 25 visits in the last 30 days, OR
 *  - >= 12 distinct active days in the last 30 days, OR
 *  - >= 6 distinct active days in the last 14 days with average inter-visit gap <= 3.0 days.
 */
export function classifyUsagePattern(logs = [], nowMs = Date.now()) {
  const cutoff30d = nowMs - 30 * DAY_MS;
  const cutoff14d = nowMs - 14 * DAY_MS;

  const days30Set = new Set();
  const days14Set = new Set();
  const dayTimestamps = [];
  let visits30d = 0;
  let visits14d = 0;

  for (const item of logs) {
    const ts = typeof item === "number"
      ? item
      : (item?.timestampMs ?? Date.parse(item?.timestamp || ""));
    if (!Number.isFinite(ts) || ts <= 0 || ts > nowMs + 60000) continue;

    if (ts >= cutoff30d) {
      visits30d += 1;
      const dayKey = new Date(ts).toISOString().slice(0, 10);
      if (!days30Set.has(dayKey)) {
        days30Set.add(dayKey);
        dayTimestamps.push(Date.parse(`${dayKey}T00:00:00.000Z`));
      }
      if (ts >= cutoff14d) {
        visits14d += 1;
        days14Set.add(dayKey);
      }
    }
  }

  dayTimestamps.sort((a, b) => a - b);
  let avgGapDays = 30;
  if (dayTimestamps.length >= 2) {
    let gapSum = 0;
    for (let i = 1; i < dayTimestamps.length; i++) {
      gapSum += (dayTimestamps[i] - dayTimestamps[i - 1]) / DAY_MS;
    }
    avgGapDays = Number((gapSum / (dayTimestamps.length - 1)).toFixed(2));
  }

  const activeDays30d = days30Set.size;
  const activeDays14d = days14Set.size;

  const isHeavyVolume = visits30d >= 25;
  const isFrequentMonthly = activeDays30d >= 12;
  const isRegularRoutine = activeDays14d >= 6 && avgGapDays <= 3.0;

  const isRegularHeavy = isHeavyVolume || isFrequentMonthly || isRegularRoutine;
  const tier = isRegularHeavy ? "regular_heavy" : "irregular";
  const retentionDays = isRegularHeavy ? REGULAR_HEAVY_RETENTION_DAYS : IRREGULAR_RETENTION_DAYS;

  let reason = "Sporadic / irregular visit cadence (180-day retention)";
  if (isHeavyVolume) {
    reason = `Heavy usage detected (${visits30d} visits in 30d -> 90-day auto-purge)`;
  } else if (isFrequentMonthly) {
    reason = `Regular monthly activity (${activeDays30d} active days in 30d -> 90-day auto-purge)`;
  } else if (isRegularRoutine) {
    reason = `Regular routine cadence (${activeDays14d} active days in 14d, avg gap ${avgGapDays}d -> 90-day auto-purge)`;
  }

  return {
    tier,
    label: isRegularHeavy ? "Heavy / Regular Routine" : "Irregular Usage",
    retentionDays,
    cutoffMs: nowMs - retentionDays * DAY_MS,
    visits30d,
    visits14d,
    activeDays30d,
    activeDays14d,
    avgGapDays,
    reason
  };
}

/**
 * Returns true when a normalized visit log exceeds the user's adaptive retention window.
 */
export function isLogExpired(log, classification, nowMs = Date.now()) {
  const ts = log?.timestampMs ?? Date.parse(log?.timestamp || "");
  if (!Number.isFinite(ts)) return false;
  const cutoffMs = classification?.cutoffMs ?? (nowMs - IRREGULAR_RETENTION_DAYS * DAY_MS);
  return ts < cutoffMs;
}

/**
 * Deduplicates visit logs into unique site entries for the Feedback Pool.
 * Each site appears exactly once regardless of how many visit logs refer to it.
 */
export function buildUniqueFeedbackPool(logs = []) {
  const sorted = [...logs].sort((a, b) => (b.timestampMs || 0) - (a.timestampMs || 0));
  const siteMap = new Map();

  for (const log of sorted) {
    const url = log.current?.url || "";
    const title = log.current?.title || "";
    const logId = log.current?.log_id || log.id || "";
    if (!url && !title) continue;

    const siteKey = log.siteKey || normalizeSiteKey(url) || title.toLowerCase();
    const existing = siteMap.get(siteKey);
    if (!existing) {
      siteMap.set(siteKey, {
        siteKey,
        project: log.project || detectProjectName(url, title),
        latestDocId: log.id,
        latestLogId: logId,
        url,
        title: title || log.project || siteKey,
        description: log.current?.description || "No Description",
        latestTimestamp: log.timestamp,
        latestTimestampMs: log.timestampMs || 0,
        visitCount: 1,
        relatedLogIds: logId ? [logId] : []
      });
    } else {
      existing.visitCount += 1;
      if (logId && existing.relatedLogIds.length < 25 && !existing.relatedLogIds.includes(logId)) {
        existing.relatedLogIds.push(logId);
      }
    }
  }

  return Array.from(siteMap.values());
}
