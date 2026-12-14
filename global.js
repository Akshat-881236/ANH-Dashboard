/* =========================================================
   ANH GLOBAL NAVIGATION INTELLIGENCE & RETENTION ENGINE
   FILE : global.js
========================================================= */

import { auth, provider, db } from "./firebase-init.js";
import {
  signInWithPopup,
  onAuthStateChanged
} from "https://www.gstatic.com/firebasejs/12.13.0/firebase-auth.js";
import {
  collection,
  query,
  where,
  getDocs,
  doc,
  getDoc,
  setDoc,
  updateDoc,
  writeBatch
} from "https://www.gstatic.com/firebasejs/12.13.0/firebase-firestore.js";
import {
  DAY_MS,
  escapeHtml,
  sanitizeUrl,
  normalizeSiteKey,
  detectProjectName,
  normalizeVisitLog,
  classifyUsagePattern,
  isLogExpired
} from "./retention-engine.js";

if (!window.__ANH_GLOBAL_LOADED__) {
  window.__ANH_GLOBAL_LOADED__ = true;

  const DASHBOARD_URL = "https://anh-dashboard-881238.web.app";
  const PURGE_THROTTLE_MS = 6 * 60 * 60 * 1000;
  const AUTH_POPUP_DELAY_MS = 25000;

  let currentUser = null;
  let currentLogID = null;
  const capturedErrors = [];
  const capturedWarnings = [];

  const pageInfo = {
    url: window.location.href,
    path: window.location.pathname,
    title: document.title || window.location.hostname || "ANH Page",
    description:
      document.querySelector('meta[name="description"]')?.getAttribute("content") || "No Description",
    referrer: document.referrer || "",
    viewport: `${window.innerWidth}x${window.innerHeight}`,
    language: navigator.language || "en",
    platform: navigator.platform || "unknown",
    online: navigator.onLine,
    userAgent: navigator.userAgent || "",
    device: detectDevice(),
    project: detectProjectName(window.location.href, document.title),
    siteKey: normalizeSiteKey(window.location.href),
    timestamp: new Date().toISOString()
  };

  function getSessionId() {
    try {
      let sid = sessionStorage.getItem("anh_session_id");
      if (!sid) {
        sid = `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
        sessionStorage.setItem("anh_session_id", sid);
      }
      return sid;
    } catch (_) {
      return `sess_${Date.now().toString(36)}`;
    }
  }

  function verifyAnhDashboardSessionViaBridge() {
    return new Promise((resolve) => {
      try {
        const cachedRaw = sessionStorage.getItem("anh_verified_session_v1");
        if (cachedRaw) {
          const cached = JSON.parse(cachedRaw);
          if (cached && cached.authenticated && Date.now() - Number(cached.ts || 0) < 10 * 60 * 1000) {
            resolve(cached);
            return;
          }
        }
      } catch (_) {}

      const iframe = document.createElement("iframe");
      iframe.src = `${DASHBOARD_URL}/session-bridge.html`;
      iframe.style.cssText = "position:fixed;width:0;height:0;border:0;opacity:0;pointer-events:none;";
      iframe.setAttribute("aria-hidden", "true");

      let done = false;
      const finish = (result) => {
        if (done) return;
        done = true;
        window.removeEventListener("message", onMsg);
        if (iframe.parentNode) iframe.parentNode.removeChild(iframe);
        if (result && result.authenticated) {
          try {
            sessionStorage.setItem("anh_verified_session_v1", JSON.stringify({ ...result, ts: Date.now() }));
          } catch (_) {}
        }
        resolve(result || { authenticated: false });
      };

      const onMsg = (event) => {
        if (event.origin !== DASHBOARD_URL) return;
        if (!event.data || event.data.type !== "ANH_BRIDGE_SESSION") return;
        finish(event.data);
      };

      window.addEventListener("message", onMsg);
      setTimeout(() => finish({ authenticated: false }), 3000);
      (document.body || document.documentElement).appendChild(iframe);
    });
  }

  onAuthStateChanged(auth, async (user) => {
    if (user) {
      currentUser = user;
      const existingOverlay = document.getElementById("anhAuthOverlay");
      if (existingOverlay) existingOverlay.remove();
      await initializeVisitSession();
    } else if (!window.__ANH_IS_DASHBOARD__) {
      const bridgeResult = await verifyAnhDashboardSessionViaBridge();
      if (bridgeResult && bridgeResult.authenticated) {
        currentUser = {
          uid: bridgeResult.uid,
          email: bridgeResult.email || "",
          displayName: bridgeResult.displayName || "ANH Member",
          isBridgeSession: true
        };
        const existingOverlay = document.getElementById("anhAuthOverlay");
        if (existingOverlay) existingOverlay.remove();
        return;
      }
      const dismissed = sessionStorage.getItem("anh_guest_dismissed") === "1";
      if (!dismissed) {
        setTimeout(() => {
          if (!auth.currentUser && !currentUser && sessionStorage.getItem("anh_guest_dismissed") !== "1") {
            injectAuthCard();
          }
        }, AUTH_POPUP_DELAY_MS);
      }
    }
  });

  async function initializeVisitSession() {
    if (!currentUser) return;
    currentLogID = generateLogID();

    const previousLogID = sessionStorage.getItem("anh_current_log_id");
    const previousPageURL = sessionStorage.getItem("anh_current_page_url");
    const previousPageTitle = sessionStorage.getItem("anh_current_page_title");

    // Read local last URL BEFORE updating localStorage so return popup works accurately
    const lastLocalURL = localStorage.getItem("anh_last_url");
    const lastLocalTitle = localStorage.getItem("anh_last_title");

    let dpgUid = null;
    let cachedTier = "irregular";
    let cachedDays = 180;
    try {
      const userSnap = await getDoc(doc(db, "users", currentUser.uid));
      if (userSnap.exists()) {
        const uData = userSnap.data();
        dpgUid = uData.linked_accounts?.dpgnotes?.dpg_uid || null;
        if (uData.usage_profile?.tier) {
          cachedTier = uData.usage_profile.tier;
          cachedDays = Number(uData.usage_profile.retention_days || 180);
        }
      }
    } catch (_) {}

    const nowMs = Date.now();
    const visitObject = {
      uid: currentUser.uid,
      email: currentUser.email || "",
      project: pageInfo.project,
      site_key: pageInfo.siteKey,
      dpg_uid: dpgUid,
      session_id: getSessionId(),
      current: {
        log_id: currentLogID,
        url: pageInfo.url,
        path: pageInfo.path,
        title: pageInfo.title,
        description: pageInfo.description
      },
      previous: {
        log_id: previousLogID || null,
        url: previousPageURL || null,
        title: previousPageTitle || null
      },
      next: {
        log_id: null,
        url: null,
        title: null
      },
      diagnostics: {
        device: pageInfo.device,
        viewport: pageInfo.viewport,
        language: pageInfo.language,
        platform: pageInfo.platform,
        online: pageInfo.online,
        referrer: pageInfo.referrer,
        user_agent: pageInfo.userAgent,
        load_time: Math.round(performance.now() * 10) / 10,
        console_errors: [],
        warnings: []
      },
      retention: {
        tier: cachedTier,
        ttl_days: cachedDays,
        expires_at: new Date(nowMs + cachedDays * DAY_MS).toISOString()
      },
      timestamp: pageInfo.timestamp
    };

    try {
      await setDoc(doc(db, "visit_logs", currentLogID), visitObject);
    } catch (err) {
      console.warn("[ANH Global] Could not save visit log:", err.message);
    }

    if (previousLogID && previousLogID !== currentLogID) {
      try {
        await updateDoc(doc(db, "visit_logs", previousLogID), {
          "next.log_id": currentLogID,
          "next.url": pageInfo.url,
          "next.title": pageInfo.title
        });
      } catch (_) {}
    }

    sessionStorage.setItem("anh_current_log_id", currentLogID);
    sessionStorage.setItem("anh_current_page_url", pageInfo.url);
    sessionStorage.setItem("anh_current_page_title", pageInfo.title);

    localStorage.setItem("anh_last_url", pageInfo.url);
    localStorage.setItem("anh_last_title", pageInfo.title);

    if (!window.__ANH_IS_DASHBOARD__ && lastLocalURL && lastLocalURL !== pageInfo.url) {
      injectReturnPopup(lastLocalURL, lastLocalTitle || lastLocalURL);
    }

    initializeConsoleTracking();
    runThrottledAdaptivePurge(currentUser.uid);
  }

  /**
   * Adaptive Server Auto-Purge:
   * Evaluates the user's visit cadence via classifyUsagePattern():
   *  - Heavy Usage / Regular Routine -> purge logs older than 90 days
   *  - Irregular Usage -> purge logs older than 180 days
   */
  async function runThrottledAdaptivePurge(uid) {
    try {
      const throttleKey = `anh_last_purge_${uid}`;
      const lastPurge = Number(localStorage.getItem(throttleKey) || 0);
      if (Date.now() - lastPurge < PURGE_THROTTLE_MS) return;
      localStorage.setItem(throttleKey, String(Date.now()));

      const snap = await getDocs(query(collection(db, "visit_logs"), where("uid", "==", uid)));
      const logs = [];
      snap.forEach((d) => logs.push(normalizeVisitLog(d.id, d.data())));
      if (logs.length === 0) return;

      const classification = classifyUsagePattern(logs);
      const expired = logs.filter((log) => isLogExpired(log, classification));

      if (expired.length > 0) {
        for (let i = 0; i < expired.length; i += 400) {
          const batch = writeBatch(db);
          expired.slice(i, i + 400).forEach((item) => {
            batch.delete(doc(db, "visit_logs", item.id));
          });
          await batch.commit();
        }
      }

      // Sync detected retention tier on user profile and current log
      await updateDoc(doc(db, "users", uid), {
        usage_profile: {
          tier: classification.tier,
          retention_days: classification.retentionDays,
          total_visits_30d: classification.visits30d,
          active_days_14d: classification.activeDays14d,
          last_visit_at: pageInfo.timestamp,
          last_purge_at: new Date().toISOString()
        },
        updated_at: new Date().toISOString()
      }).catch(() => {});

      if (currentLogID) {
        await updateDoc(doc(db, "visit_logs", currentLogID), {
          retention: {
            tier: classification.tier,
            ttl_days: classification.retentionDays,
            expires_at: new Date(Date.now() + classification.retentionDays * DAY_MS).toISOString()
          }
        }).catch(() => {});
      }
    } catch (err) {
      console.warn("[ANH Global] Adaptive purge notice:", err.message);
    }
  }

  function injectAuthCard() {
    if (document.getElementById("anhAuthOverlay")) return;

    const overlay = document.createElement("div");
    overlay.id = "anhAuthOverlay";
    overlay.setAttribute("role", "dialog");
    overlay.setAttribute("aria-modal", "true");
    overlay.setAttribute("aria-labelledby", "anhAuthCardTitle");

    overlay.innerHTML = `
      <div id="anhAuthCard">
        <div class="anh-card-badge">Akshat Network Hub</div>
        <h2 id="anhAuthCardTitle">Sign In to Akshat Network Hub</h2>
        <p>Connect your unified ANH Dashboard account to unlock:</p>
        <ul>
          <li>Cross-Site Visit History &amp; Diagnostics</li>
          <li>DPGNotes &amp; AI URL Analyzer Sync + 2FA</li>
          <li>Smart Site Feedback Pool</li>
          <li>Adaptive Privacy Log Retention</li>
        </ul>
        <button type="button" id="anhDashboardBtn">Sign In via ANH Dashboard</button>
        <button type="button" id="anhGoogleBtn">Quick Sign In with Google</button>
        <button type="button" id="anhGuestBtn">Continue as Guest</button>
      </div>
    `;

    if (!document.getElementById("anhGlobalStyles")) {
      const style = document.createElement("style");
      style.id = "anhGlobalStyles";
      style.textContent = `
        #anhAuthOverlay {
          position: fixed; inset: 0;
          background: rgba(2, 6, 23, 0.78);
          backdrop-filter: blur(6px);
          z-index: 999999;
          display: flex; justify-content: center; align-items: center;
          padding: 16px;
          font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
        }
        #anhAuthCard {
          width: 100%; max-width: 420px;
          background: #0f172a; color: #f8fafc;
          border: 1px solid rgba(148, 163, 184, 0.3);
          border-radius: 18px; padding: 24px;
          box-shadow: 0 24px 50px rgba(0, 0, 0, 0.55);
        }
        #anhAuthCard .anh-card-badge {
          display: inline-block; font-size: 11px; font-weight: 700;
          letter-spacing: 0.06em; text-transform: uppercase;
          color: #67e8f9; background: rgba(6, 182, 212, 0.14);
          border: 1px solid rgba(6, 182, 212, 0.35);
          padding: 4px 10px; border-radius: 999px; margin-bottom: 10px;
        }
        #anhAuthCard h2 { font-size: 20px; margin: 0 0 8px 0; color: #fff; }
        #anhAuthCard p { font-size: 14px; color: #cbd5e1; margin: 0 0 10px 0; }
        #anhAuthCard ul { margin: 0 0 16px 18px; color: #94a3b8; font-size: 13px; line-height: 1.6; }
        #anhAuthCard button {
          width: 100%; padding: 12px 14px; margin-top: 8px;
          border: none; border-radius: 10px; cursor: pointer;
          font-weight: 700; font-size: 14px;
        }
        #anhDashboardBtn { background: linear-gradient(135deg, #3b82f6, #6366f1); color: #fff; }
        #anhGoogleBtn { background: rgba(255,255,255,0.08); color: #f8fafc; border: 1px solid rgba(148,163,184,0.35) !important; }
        #anhGuestBtn { background: transparent; color: #94a3b8; }
      `;
      document.head.appendChild(style);
    }

    document.body.appendChild(overlay);

    const redirectToDashboard = () => {
      window.location.href = `${DASHBOARD_URL}/?mode=injector&redirect=${encodeURIComponent(window.location.href)}`;
    };

    document.getElementById("anhDashboardBtn").addEventListener("click", redirectToDashboard);

    document.getElementById("anhGoogleBtn").addEventListener("click", async () => {
      try {
        await signInWithPopup(auth, provider);
        redirectToDashboard();
      } catch (error) {
        console.warn("[ANH Global] Google sign-in error:", error.message);
      }
    });

    document.getElementById("anhGuestBtn").addEventListener("click", () => {
      sessionStorage.setItem("anh_guest_dismissed", "1");
      overlay.remove();
    });
  }

  function injectReturnPopup(lastURL, lastTitle) {
    const safeUrl = sanitizeUrl(lastURL);
    if (safeUrl === "#" || document.getElementById("anhReturnPopup")) return;

    const popup = document.createElement("div");
    popup.id = "anhReturnPopup";
    popup.innerHTML = `
      <div style="font-size:12px; font-weight:700; color:#67e8f9; margin-bottom:4px;">Previous Visit</div>
      <p style="margin:0 0 6px 0; font-size:13px; color:#cbd5e1;">Continue where you left off:</p>
      <a href="${escapeHtml(safeUrl)}">${escapeHtml(lastTitle)}</a>
      <button type="button" id="anhClosePopup">Dismiss</button>
    `;

    if (!document.getElementById("anhReturnPopupStyle")) {
      const style = document.createElement("style");
      style.id = "anhReturnPopupStyle";
      style.textContent = `
        #anhReturnPopup {
          position: fixed; right: 16px; bottom: 16px;
          width: min(320px, calc(100vw - 32px));
          background: #0f172a; color: #f8fafc;
          border: 1px solid rgba(148, 163, 184, 0.32);
          padding: 16px; border-radius: 14px;
          z-index: 999998;
          box-shadow: 0 18px 40px rgba(0,0,0,0.45);
          font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
        }
        #anhReturnPopup a {
          display: block; margin: 6px 0 10px 0;
          color: #60a5fa; word-break: break-word;
          font-size: 13px; font-weight: 600; text-decoration: none;
        }
        #anhReturnPopup a:hover { text-decoration: underline; }
        #anhReturnPopup button {
          width: 100%; padding: 9px; border: none; border-radius: 8px;
          background: #2563eb; color: #fff; cursor: pointer; font-weight: 600;
        }
      `;
      document.head.appendChild(style);
    }

    document.body.appendChild(popup);
    document.getElementById("anhClosePopup").addEventListener("click", () => popup.remove());
  }

  function initializeConsoleTracking() {
    window.addEventListener("error", async (event) => {
      if (!currentLogID || !event?.message) return;
      if (capturedErrors.length >= 20) return;
      capturedErrors.push(String(event.message).slice(0, 300));
      try {
        await updateDoc(doc(db, "visit_logs", currentLogID), {
          "diagnostics.console_errors": capturedErrors
        });
      } catch (_) {}
    });

    window.addEventListener("unhandledrejection", async (event) => {
      if (!currentLogID) return;
      if (capturedWarnings.length >= 20) return;
      capturedWarnings.push(String(event?.reason?.message || event?.reason || "Unhandled Promise Rejection").slice(0, 300));
      try {
        await updateDoc(doc(db, "visit_logs", currentLogID), {
          "diagnostics.warnings": capturedWarnings
        });
      } catch (_) {}
    });
  }

  function detectDevice() {
    const width = window.innerWidth;
    if (width <= 600) return "Mobile";
    if (width <= 992) return "Tablet";
    return "Desktop";
  }

  function generateLogID() {
    return "LOG_" + Math.floor(100000 + Math.random() * 900000);
  }
}
