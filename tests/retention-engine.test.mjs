import test from "node:test";
import assert from "node:assert/strict";
import {
  DAY_MS,
  escapeHtml,
  sanitizeUrl,
  normalizeSiteKey,
  detectProjectName,
  normalizeVisitLog,
  classifyUsagePattern,
  isLogExpired,
  buildUniqueFeedbackPool
} from "../retention-engine.js";

test("escapeHtml and sanitizeUrl neutralize XSS payloads", () => {
  assert.equal(escapeHtml('<script>alert("x")</script>'), "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
  assert.equal(sanitizeUrl("javascript:alert(1)"), "#");
  assert.equal(sanitizeUrl("https://dpgnotes.web.app/study-hub.html"), "https://dpgnotes.web.app/study-hub.html");
});

test("normalizeSiteKey groups dedicated domains and GitHub Pages sub-projects accurately", () => {
  assert.equal(
    normalizeSiteKey("https://dpgnotes.web.app/study-hub.html?id=123"),
    "https://dpgnotes.web.app"
  );
  assert.equal(
    normalizeSiteKey("https://dpgnotes.web.app/dashboard.html"),
    "https://dpgnotes.web.app"
  );
  assert.equal(
    normalizeSiteKey("https://akshat-881236.github.io/Quizzone/play.html"),
    "https://akshat-881236.github.io/quizzone"
  );
  assert.equal(
    normalizeSiteKey("https://akshat-881236.github.io/SearchEngine/"),
    "https://akshat-881236.github.io/searchengine"
  );
  assert.equal(detectProjectName("https://dpgnotes.web.app/"), "DPGNotes");
  assert.equal(detectProjectName("https://ai-advance-url-analyzer.vercel.app/"), "AI URL Analyzer");
});

test("classifyUsagePattern detects irregular (180d) vs heavy/regular routine (90d)", () => {
  const now = Date.UTC(2026, 11, 10, 12, 0, 0);

  // Irregular: 3 visits spread out over 30 days
  const irregularLogs = [
    { timestampMs: now - 2 * DAY_MS },
    { timestampMs: now - 15 * DAY_MS },
    { timestampMs: now - 26 * DAY_MS }
  ];
  const irregular = classifyUsagePattern(irregularLogs, now);
  assert.equal(irregular.tier, "irregular");
  assert.equal(irregular.retentionDays, 180);

  // Regular routine: 7 distinct active days over 14 days (every 2 days)
  const routineLogs = Array.from({ length: 7 }, (_, i) => ({
    timestampMs: now - i * 2 * DAY_MS
  }));
  const routine = classifyUsagePattern(routineLogs, now);
  assert.equal(routine.tier, "regular_heavy");
  assert.equal(routine.retentionDays, 90);

  // Heavy volume: 26 visits within last 3 days
  const heavyLogs = Array.from({ length: 26 }, (_, i) => ({
    timestampMs: now - i * 3600 * 1000
  }));
  const heavy = classifyUsagePattern(heavyLogs, now);
  assert.equal(heavy.tier, "regular_heavy");
  assert.equal(heavy.retentionDays, 90);

  // Expiry boundary checks
  const log95d = { timestampMs: now - 95 * DAY_MS };
  const log185d = { timestampMs: now - 185 * DAY_MS };
  assert.equal(isLogExpired(log95d, routine, now), true);
  assert.equal(isLogExpired(log95d, irregular, now), false);
  assert.equal(isLogExpired(log185d, irregular, now), true);
});

test("buildUniqueFeedbackPool shows each site once irrespective of multiple visit logs", () => {
  const now = Date.UTC(2026, 11, 10, 12, 0, 0);
  const logs = [
    normalizeVisitLog("LOG_1", {
      uid: "u1",
      timestamp: new Date(now - 1000).toISOString(),
      current: { log_id: "LOG_1", url: "https://dpgnotes.web.app/dashboard.html", title: "DPGNotes Dashboard", description: "Dashboard" }
    }),
    normalizeVisitLog("LOG_2", {
      uid: "u1",
      timestamp: new Date(now - 5000).toISOString(),
      url: "https://dpgnotes.web.app/study-hub.html",
      title: "DPGNotes Study Hub",
      log_id: "LOG_2"
    }),
    normalizeVisitLog("LOG_3", {
      uid: "u1",
      timestamp: new Date(now - 9000).toISOString(),
      current: { log_id: "LOG_3", url: "https://ai-advance-url-analyzer.vercel.app/", title: "AI URL Analyzer", description: "SEO Audit" }
    })
  ];

  const pool = buildUniqueFeedbackPool(logs);
  assert.equal(pool.length, 2);
  assert.equal(pool[0].project, "DPGNotes");
  assert.equal(pool[0].visitCount, 2);
  assert.deepEqual(pool[0].relatedLogIds, ["LOG_1", "LOG_2"]);
  assert.equal(pool[0].latestLogId, "LOG_1");
  assert.equal(pool[1].project, "AI URL Analyzer");
  assert.equal(pool[1].visitCount, 1);
});
