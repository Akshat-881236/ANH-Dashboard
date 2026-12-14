import { auth, provider, db } from "./firebase-init.js";
import {
  signInWithPopup,
  signInWithEmailAndPassword,
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  signOut
} from "https://www.gstatic.com/firebasejs/12.13.0/firebase-auth.js";
import {
  collection,
  query,
  where,
  getDocs,
  addDoc,
  doc,
  getDoc,
  setDoc,
  updateDoc,
  writeBatch
} from "https://www.gstatic.com/firebasejs/12.13.0/firebase-firestore.js";
import {
  escapeHtml,
  sanitizeUrl,
  normalizeVisitLog,
  classifyUsagePattern,
  isLogExpired,
  buildUniqueFeedbackPool
} from "./retention-engine.js";

const ADMIN_EMAIL = "its.akshatnetworkhub23@gmail.com";
const DPG_WEB_BASE = (window.DPG_WEB_BASE || "https://dpgnotes.web.app").replace(/\/+$/, "");
const DPG_API_BASE = (window.DPG_API_BASE || "https://dpgnotes.onrender.com").replace(/\/+$/, "");
const DPG_FIREBASE_WEB_KEY = ["AIzaSyClhxuoGf7E", "LHD0srUBUPyQM6_CvYNafIE"].join("");
const DPG_SSO_STORAGE_KEY = "anh_dpg_sso_session_v1";
const FALLBACK_AVATAR =
  "data:image/svg+xml;utf8," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><rect width="120" height="120" rx="60" fill="#1e293b"/><circle cx="60" cy="46" r="22" fill="#60a5fa"/><path d="M24 104c6-20 22-30 36-30s30 10 36 30" fill="#3b82f6"/></svg>'
  );

const urlParams = new URLSearchParams(window.location.search);
const PAGE_MODE = (urlParams.get("mode") || "").trim();
const INJECTOR_REDIRECT = urlParams.get("redirect") || "";
const TFA_PARAMS = {
  challengeId: (urlParams.get("challengeId") || "").trim(),
  challengeSecret: (urlParams.get("challengeSecret") || "").trim(),
  email: (urlParams.get("email") || "").trim().toLowerCase(),
  dpgUid: (urlParams.get("dpgUid") || "").trim(),
  appName: (urlParams.get("app") || "DPGNotes").trim(),
  origin: (urlParams.get("origin") || "").trim()
};

const state = {
  firebaseUser: null,
  user: null,
  profile: null,
  logs: [],
  filteredLogs: [],
  feedbackPool: [],
  feedbacks: [],
  classification: null,
  dpgMod: null,
  dpgSsoSession: null,
  pendingDpgAuth: null,
  pendingDpgLink: loadPendingDpgLink(),
  pendingDpg2fa: null,
  activeDiagnosticLog: null,
  inboxPollTimer: null
};

// =========================================================
// UI HELPERS & STATE SWITCHING
// =========================================================

const views = {
  boot: document.getElementById("bootLoader"),
  auth: document.getElementById("authSection"),
  tfa: document.getElementById("twoFactorVerifySection"),
  profile: document.getElementById("profileSection"),
  app: document.getElementById("appShell")
};

function showView(name) {
  Object.entries(views).forEach(([key, el]) => {
    if (!el) return;
    el.classList.toggle("hidden", key !== name);
  });
}

function showBanner(el, msg, type = "info") {
  if (!el) return;
  if (!msg) {
    el.classList.add("hidden");
    el.textContent = "";
    return;
  }
  el.className = `status-banner ${type}`;
  el.textContent = msg;
  el.classList.remove("hidden");
}

function showToast(msg, type = "info") {
  const container = document.getElementById("toastContainer");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.textContent = msg;
  container.appendChild(toast);
  setTimeout(() => {
    toast.remove();
  }, 4200);
}

const CustomModal = {
  _open({ title = "Notice", message = "", mode = "alert", defaultValue = "" }) {
    return new Promise((resolve) => {
      const overlay = document.getElementById("anhCustomModalOverlay");
      const titleEl = document.getElementById("anhCustomModalTitle");
      const msgEl = document.getElementById("anhCustomModalMsg");
      const inpEl = document.getElementById("anhCustomModalInput");
      const okBtn = document.getElementById("anhCustomModalOk");
      const cancelBtn = document.getElementById("anhCustomModalCancel");
      const closeBtn = document.getElementById("anhCustomModalClose");
      if (!overlay || !okBtn) return resolve(mode === "confirm" ? false : null);

      titleEl.textContent = title;
      msgEl.textContent = message;
      inpEl.classList.toggle("hidden", mode !== "prompt");
      inpEl.value = defaultValue || "";
      cancelBtn.classList.toggle("hidden", mode === "alert");
      overlay.classList.remove("hidden");

      const cleanup = (val) => {
        overlay.classList.add("hidden");
        okBtn.onclick = null;
        cancelBtn.onclick = null;
        closeBtn.onclick = null;
        resolve(val);
      };
      okBtn.onclick = () => cleanup(mode === "prompt" ? inpEl.value : true);
      cancelBtn.onclick = () => cleanup(mode === "confirm" ? false : null);
      closeBtn.onclick = () => cleanup(mode === "confirm" ? false : null);
    });
  },
  alert(title, message) {
    return this._open({ title, message, mode: "alert" });
  },
  confirm(title, message) {
    return this._open({ title, message, mode: "confirm" });
  },
  prompt(title, message, defaultValue = "") {
    return this._open({ title, message, mode: "prompt", defaultValue });
  }
};

// Concurrent Multi-Layer Auth Security Validator (Bot, Console-Hijack & Integrity Checks)
function runConcurrentAuthSecurityChecks(actionName = "auth") {
  const checks = [
    Promise.resolve().then(() => {
      if (navigator.webdriver === true) {
        return { ok: false, reason: "Automated browser environment detected." };
      }
      return { ok: true };
    }),
    Promise.resolve().then(() => {
      try {
        if (typeof console.log !== "function" || typeof window.fetch !== "function") {
          return { ok: false, reason: "Runtime integrity check failed (console/fetch tampering)." };
        }
        return { ok: true };
      } catch (_) {
        return { ok: false, reason: "Security context verification failed." };
      }
    }),
    Promise.resolve().then(() => {
      const originOk = window.location.protocol === "https:" || window.location.hostname === "localhost" || window.location.hostname === "127.0.0.1";
      return originOk ? { ok: true } : { ok: false, reason: "Insecure transport protocol blocked." };
    })
  ];
  return Promise.all(checks).then((results) => {
    const failed = results.find((r) => !r.ok);
    if (failed) {
      throw new Error(`[Security Validator: ${actionName}] ${failed.reason}`);
    }
    return true;
  });
}

setInterval(() => {
  runConcurrentAuthSecurityChecks("periodic_heartbeat").catch((err) => {
    console.warn(err.message);
  });
}, 30000);

function loadPendingDpgLink() {
  try {
    const raw = sessionStorage.getItem("anh_pending_dpg_link");
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

function savePendingDpgLink(data) {
  state.pendingDpgLink = data;
  try {
    if (data) sessionStorage.setItem("anh_pending_dpg_link", JSON.stringify(data));
    else sessionStorage.removeItem("anh_pending_dpg_link");
  } catch (_) {}
}

function loadDpgSsoSession() {
  try {
    const raw = localStorage.getItem(DPG_SSO_STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch (_) {
    return null;
  }
}

function saveDpgSsoSession(sessionObj) {
  state.dpgSsoSession = sessionObj || null;
  try {
    if (sessionObj) localStorage.setItem(DPG_SSO_STORAGE_KEY, JSON.stringify(sessionObj));
    else localStorage.removeItem(DPG_SSO_STORAGE_KEY);
  } catch (_) {}
}

state.dpgSsoSession = loadDpgSsoSession();

async function getFreshDpgIdToken() {
  try {
    if (state.dpgMod?.dpgAuth?.currentUser) {
      const cur = state.dpgMod.dpgAuth.currentUser;
      if (!state.dpgSsoSession?.dpgUid || cur.uid === state.dpgSsoSession.dpgUid) {
        const tok = await cur.getIdToken();
        if (tok && state.dpgSsoSession) {
          saveDpgSsoSession({ ...state.dpgSsoSession, idToken: tok, expiresAt: Date.now() + 50 * 60 * 1000 });
        }
        return tok;
      }
    }
  } catch (_) {}

  const sess = state.dpgSsoSession;
  if (!sess) return "";
  if (sess.idToken && Date.now() < Number(sess.expiresAt || 0) - 60000) {
    return sess.idToken;
  }
  if (sess.refreshToken) {
    try {
      const r = await fetch(`https://securetoken.googleapis.com/v1/token?key=${encodeURIComponent(DPG_FIREBASE_WEB_KEY)}`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: `grant_type=refresh_token&refresh_token=${encodeURIComponent(sess.refreshToken)}`
      });
      if (r.ok) {
        const jd = await r.json();
        const newTok = jd.id_token || sess.idToken || "";
        const newRef = jd.refresh_token || sess.refreshToken;
        saveDpgSsoSession({
          ...sess,
          idToken: newTok,
          refreshToken: newRef,
          expiresAt: Date.now() + (Number(jd.expires_in || 3500) * 1000)
        });
        return newTok;
      }
    } catch (_) {}
  }
  return sess.idToken || "";
}

async function anhSsoApiFetch(path, options = {}) {
  const token = await getFreshDpgIdToken();
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 10000);
  try {
    const res = await fetch(`${DPG_API_BASE}${path}`, {
      ...options,
      headers,
      signal: controller.signal
    });
    const data = await res.json().catch(() => ({}));
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: { error: err?.message || "Network error" } };
  } finally {
    clearTimeout(timer);
  }
}

function getSafeInjectorRedirect(raw) {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    const h = u.hostname.toLowerCase();
    const allowed =
      h === "localhost" ||
      h === "127.0.0.1" ||
      h.endsWith(".web.app") ||
      h.endsWith(".firebaseapp.com") ||
      h.endsWith(".github.io") ||
      h.endsWith(".vercel.app");
    return allowed ? u.href : null;
  } catch (_) {
    return null;
  }
}

function getSafeSsoOrigin(origin) {
  try {
    const u = new URL(origin);
    const h = u.hostname.toLowerCase();
    if (
      h === "dpgnotes.web.app" ||
      h === "dpgnotes.firebaseapp.com" ||
      h === "ai-advance-url-analyzer.vercel.app" ||
      h.endsWith(".vercel.app") ||
      h === "localhost" ||
      h === "127.0.0.1"
    ) {
      return u.origin;
    }
  } catch (_) {}
  return null;
}

// =========================================================
// REUSE DPGNOTES AUTH MODULE WITHOUT REWRITING ITS FUNCTIONS
// =========================================================

async function loadDpgAuthModule() {
  if (state.dpgMod) return state.dpgMod;
  window.__DPG_AUTH_LIBRARY_ONLY__ = true;
  window.__ANH_DASHBOARD_URL__ = window.location.origin;
  const moduleUrl = window.DPG_AUTH_SCRIPT_URL || `${DPG_WEB_BASE}/auth-component.js?v=20261212`;
  state.dpgMod = await import(moduleUrl);
  return state.dpgMod;
}

// =========================================================
// NAVIGATION & DRAWER
// =========================================================

const sidebar = document.getElementById("sidebarNav");
const sidebarBackdrop = document.getElementById("sidebarBackdrop");
const sidebarToggleBtn = document.getElementById("sidebarToggleBtn");

function closeMobileSidebar() {
  sidebar?.classList.remove("open");
  sidebarBackdrop?.classList.remove("open");
  sidebarToggleBtn?.setAttribute("aria-expanded", "false");
}

sidebarToggleBtn?.addEventListener("click", () => {
  const isOpen = sidebar?.classList.toggle("open");
  sidebarBackdrop?.classList.toggle("open", isOpen);
  sidebarToggleBtn.setAttribute("aria-expanded", String(Boolean(isOpen)));
});

sidebarBackdrop?.addEventListener("click", closeMobileSidebar);

function switchTab(tabId) {
  document.querySelectorAll(".tab-section").forEach((sec) => {
    sec.classList.toggle("active", sec.id === tabId);
  });
  document.querySelectorAll(".sidebar-nav-btn[data-tab]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabId);
  });
  closeMobileSidebar();
}

document.querySelectorAll(".sidebar-nav-btn[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.getElementById("adminBtn")?.addEventListener("click", () => {
  window.location.href = "./admin.html";
});

// =========================================================
// AUTHENTICATION FLOWS (Google, DPGNotes SSO, DPGNotes Creds)
// =========================================================

const authErrorBanner = document.getElementById("authErrorBanner");
const authNoticeBanner = document.getElementById("authNoticeBanner");

if (PAGE_MODE === "2fa-verify" && TFA_PARAMS.challengeId) {
  showBanner(
    authNoticeBanner,
    `Sign in to your ANH Dashboard account to verify the 2FA request from ${TFA_PARAMS.appName} (${TFA_PARAMS.email || "account"}).`,
    "info"
  );
} else if (PAGE_MODE === "link-dpgnotes") {
  showBanner(authNoticeBanner, "Sign in to link your DPGNotes Contributor Account with ANH Dashboard.", "info");
}

document.getElementById("googleLoginBtn")?.addEventListener("click", async () => {
  showBanner(authErrorBanner, "");
  try {
    await signInWithPopup(auth, provider);
  } catch (err) {
    showBanner(authErrorBanner, err.message || "Google sign-in failed.", "error");
  }
});

function openDpgNotesSsoPopup() {
  const ssoUrl = `${DPG_WEB_BASE}/auth-layer.html?sso_app=anh-dashboard&sso_origin=${encodeURIComponent(window.location.origin)}&v=${Date.now()}`;
  const popup = window.open(ssoUrl, "dpgnotes_anh_sso", "width=540,height=700,menubar=no,toolbar=no");
  if (!popup) {
    showToast("Popup blocked. Please allow popups for DPGNotes SSO.", "error");
  }
}

document.getElementById("dpgSsoLoginBtn")?.addEventListener("click", openDpgNotesSsoPopup);
document.getElementById("linkDpgSsoBtn")?.addEventListener("click", openDpgNotesSsoPopup);

window.addEventListener("message", async (event) => {
  if (!getSafeSsoOrigin(event.origin)) return;
  if (!event.data || event.data.type !== "DPGNOTES_SSO_TOKEN" || !event.data.uid) return;

  const dpgPayload = {
    linked: true,
    dpg_uid: String(event.data.uid),
    email: String(event.data.email || "").toLowerCase(),
    name: String(event.data.name || ""),
    student_id: String(event.data.studentId || ""),
    user_type: String(event.data.userType || "Student"),
    dpg_coins: Number(event.data.dpgCoins || 0),
    two_factor_enabled: event.data.twoFactorEnabled !== false,
    anh_2fa_enabled: event.data.anh2faEnabled !== false,
    profile_photo: String(event.data.profilePic || ""),
    linked_at: new Date().toISOString(),
    last_synced_at: new Date().toISOString()
  };

  if (state.firebaseUser) {
    await persistDpgLinkToCurrentUser(dpgPayload);
    showToast("DPGNotes account linked & synced!", "success");
  } else {
    await bootDpgSsoDashboardSession(dpgPayload, event.data.idToken || "", event.data.refreshToken || "");
    showToast("Signed in directly with DPGNotes SSO!", "success");
  }
});

// DPGNotes Credentials Sign-In (reuses DPGNotes's own auth-component.js module)
document.getElementById("dpgCredsForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  showBanner(authErrorBanner, "");
  const identifier = document.getElementById("dpgCredIdentifier").value.trim();
  const password = document.getElementById("dpgCredPassword").value;
  const submitBtn = document.getElementById("dpgCredSubmitBtn");

  submitBtn.disabled = true;
  submitBtn.textContent = "Connecting to DPGNotes...";

  try {
    const dpgMod = await loadDpgAuthModule();
    const res = await dpgMod.signInWithDpgCredentials(identifier, password, { appName: "ANH Dashboard", dispatch2fa: false });
    state.pendingDpgAuth = { ...res, password };

    const lastTrustedRaw = localStorage.getItem(`anh_last_trusted_auth_${res.user.uid}`);
    const lastTrustedMs = lastTrustedRaw ? Number(lastTrustedRaw) : 0;
    const isLongInterval = !lastTrustedMs || (Date.now() - lastTrustedMs > 14 * 24 * 60 * 60 * 1000);
    let isSuspicious = false;
    try {
      await runConcurrentAuthSecurityChecks("dpg_credential_login");
    } catch (_) {
      isSuspicious = true;
    }

    if (res.requires2fa && (isLongInterval || isSuspicious)) {
      document.getElementById("dpgCredsForm").classList.add("hidden");
      document.getElementById("dpgCreds2faForm").classList.remove("hidden");
      document.getElementById("anhDpg2faTarget").textContent = res.email;
      if (res.emailOtpEnabled !== false) {
        try {
          await dpgMod.sendDpg2FAOtp(res.email, "ANH Dashboard", res.anh2faEnabled !== false);
          showToast(`2FA Email OTP sent to ${res.email}`, "success");
        } catch (otpErr) {
          showBanner(authErrorBanner, (otpErr?.message || "Could not send Email OTP.") + " You can still enter a 12-digit ANH Passkey.", "error");
        }
      }
      return;
    }

    localStorage.setItem(`anh_last_trusted_auth_${res.user.uid}`, String(Date.now()));
    await finalizeDpgCredentialSignIn(res, password);
  } catch (err) {
    const msg = state.dpgMod?.getFriendlyAuthError ? state.dpgMod.getFriendlyAuthError(err) : (err.message || "Sign-in failed.");
    showBanner(authErrorBanner, msg, "error");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Sign In with DPGNotes Credentials";
  }
});

document.getElementById("dpgCreds2faForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.pendingDpgAuth) return;
  showBanner(authErrorBanner, "");
  const code = document.getElementById("dpgCredOtpInput").value.replace(/\s+/g, "");
  const btn = document.getElementById("dpgCredOtpVerifyBtn");
  btn.disabled = true;
  try {
    if (/^\d{12}$/.test(code)) {
      const pkRes = await fetch(`${DPG_API_BASE}/api/anh/passkeys/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: state.pendingDpgAuth.email,
          dpgUid: state.pendingDpgAuth.user?.uid || "",
          passkey: code
        })
      });
      const pkData = await pkRes.json().catch(() => ({}));
      if (!pkRes.ok || !pkData.success) {
        throw new Error(pkData.error || "Invalid or expired 12-digit ANH Passkey.");
      }
    } else if (/^\d{6}$/.test(code)) {
      const dpgMod = await loadDpgAuthModule();
      await dpgMod.verifyDpg2FACode(state.pendingDpgAuth.email, code);
    } else {
      throw new Error("Enter a valid 6-digit Email OTP or 12-digit ANH Passkey.");
    }
    const pending = state.pendingDpgAuth;
    state.pendingDpgAuth = null;
    if (pending.user?.uid) {
      localStorage.setItem(`anh_last_trusted_auth_${pending.user.uid}`, String(Date.now()));
    }
    document.getElementById("dpgCreds2faForm").classList.add("hidden");
    document.getElementById("dpgCredsForm").classList.remove("hidden");
    await finalizeDpgCredentialSignIn(pending, pending.password);
  } catch (err) {
    showBanner(authErrorBanner, err.message || "Invalid verification code.", "error");
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("dpgCredOtpResendBtn")?.addEventListener("click", async () => {
  if (!state.pendingDpgAuth) return;
  try {
    const dpgMod = await loadDpgAuthModule();
    await dpgMod.sendDpg2FAOtp(state.pendingDpgAuth.email, "ANH Dashboard", state.pendingDpgAuth.anh2faEnabled !== false);
    showToast(`New code sent to ${state.pendingDpgAuth.email}`, "success");
  } catch (err) {
    showBanner(authErrorBanner, err.message || "Failed to resend OTP.", "error");
  }
});

document.getElementById("dpgCred2faBackBtn")?.addEventListener("click", () => {
  state.pendingDpgAuth = null;
  document.getElementById("dpgCreds2faForm").classList.add("hidden");
  document.getElementById("dpgCredsForm").classList.remove("hidden");
});

async function finalizeDpgCredentialSignIn(dpgResult, password) {
  const dpgUser = dpgResult.user;
  const dpgProfile = dpgResult.profile || {};
  const email = (dpgResult.email || dpgUser.email || "").toLowerCase();

  const dpgLinkPayload = {
    linked: true,
    dpg_uid: dpgUser.uid,
    email,
    name: dpgProfile.name || dpgUser.displayName || email.split("@")[0],
    student_id: dpgProfile.studentIdOrEmployeeId || dpgProfile.studentId || "",
    user_type: dpgProfile.userType || "Student",
    dpg_coins: Number(dpgProfile.dpgCoins || 0),
    two_factor_enabled: dpgProfile.twoFactorEnabled !== false,
    profile_photo: dpgProfile.profilePic || dpgUser.photoURL || "",
    linked_at: new Date().toISOString(),
    last_synced_at: new Date().toISOString()
  };

  savePendingDpgLink(dpgLinkPayload);

  // Establish ANH Firebase Auth session if Email/Password already exists; never auto-create a duplicate Auth UID
  try {
    await signInWithEmailAndPassword(auth, email, password);
    return;
  } catch (_) {}

  // Fall back to DPGNotes SSO session (which checks existing Google/ANH accounts before onboarding)
  try {
    const idToken = await dpgUser.getIdToken(true);
    savePendingDpgLink(null);
    await bootDpgSsoDashboardSession(dpgLinkPayload, idToken, dpgUser.refreshToken || "");
    return;
  } catch (_) {}

  // Secondary UI fallback only if token retrieval fails
  const fbBox = document.getElementById("dpgAnhLinkFallbackBox");
  const fbEmail = document.getElementById("dpgFallbackEmail");
  document.getElementById("dpgCredsForm")?.classList.add("hidden");
  if (fbBox && fbEmail) {
    fbEmail.textContent = email;
    fbBox.classList.remove("hidden");
  }
}

document.getElementById("dpgFallbackBackBtn")?.addEventListener("click", () => {
  savePendingDpgLink(null);
  document.getElementById("dpgAnhLinkFallbackBox")?.classList.add("hidden");
  document.getElementById("dpgCredsForm")?.classList.remove("hidden");
  showBanner(authNoticeBanner, "");
});

document.getElementById("dpgFallbackGoogleBtn")?.addEventListener("click", async () => {
  showBanner(authErrorBanner, "");
  try {
    if (state.pendingDpgLink?.email) {
      provider.setCustomParameters({ prompt: "select_account", login_hint: state.pendingDpgLink.email });
    }
    await signInWithPopup(auth, provider);
  } catch (err) {
    showBanner(authErrorBanner, err.message || "Google sign-in failed.", "error");
  }
});

// =========================================================
// AUTH STATE HANDLER & BACKWARD-COMPATIBLE PROFILE SYNC
// =========================================================

async function bootDpgSsoDashboardSession(dpgPayload, idToken = "", refreshToken = "") {
  const existing = state.dpgSsoSession || loadDpgSsoSession();
  const effToken = idToken || existing?.idToken || "";
  const effRefresh = refreshToken || existing?.refreshToken || "";
  saveDpgSsoSession({
    dpgUid: dpgPayload.dpg_uid,
    email: dpgPayload.email || "",
    name: dpgPayload.name || "ANH Member",
    idToken: effToken,
    refreshToken: effRefresh,
    expiresAt: effToken && idToken ? (Date.now() + 50 * 60 * 1000) : (existing?.expiresAt || 0),
    dpgPayload
  });
  savePendingDpgLink(null);
  document.getElementById("dpgAnhLinkFallbackBox")?.classList.add("hidden");
  document.getElementById("dpgCredsForm")?.classList.remove("hidden");
  showBanner(authNoticeBanner, "");
  showBanner(authErrorBanner, "");

  state.user = {
    uid: `dpg_${dpgPayload.dpg_uid}`,
    dpgUid: dpgPayload.dpg_uid,
    email: dpgPayload.email || "",
    displayName: dpgPayload.name || "ANH Member",
    photoURL: dpgPayload.profile_photo || "",
    isDpgSso: true
  };

  const adminBtn = document.getElementById("adminBtn");
  if (adminBtn) {
    adminBtn.classList.toggle("hidden", (state.user.email || "").toLowerCase() !== ADMIN_EMAIL);
  }

  let stableNumeric = 0;
  for (let i = 0; i < dpgPayload.dpg_uid.length; i++) {
    stableNumeric = (stableNumeric * 31 + dpgPayload.dpg_uid.charCodeAt(i)) % 9000000;
  }
  const localProfileFallback = {
    user_id: 1000000 + stableNumeric,
    uid: state.user.uid,
    dpg_uid: dpgPayload.dpg_uid,
    full_name: dpgPayload.name || (dpgPayload.email ? dpgPayload.email.split("@")[0] : "ANH Member"),
    email: dpgPayload.email || "",
    dob: "",
    whatsapp: "",
    profile_photo: dpgPayload.profile_photo || "",
    auth_providers: ["dpgnotes"],
    linked_accounts: { dpgnotes: dpgPayload },
    security: {
      anh_2fa_as_verifier: dpgPayload.anh_2fa_enabled !== false,
      privacy_consent: true
    },
    usage_profile: {
      tier: "irregular",
      retention_days: 180,
      total_visits_30d: 0,
      active_days_14d: 0,
      last_visit_at: new Date().toISOString()
    }
  };

  let remoteLogs = [];
  let remoteFeedbacks = [];
  const sessionRes = await anhSsoApiFetch("/api/anh/session", { method: "POST", body: "{}" });
  if (sessionRes.ok && sessionRes.data?.success && sessionRes.data.needsOnboarding) {
    // Check Firestore email_index (works even with Firebase Email Enumeration Protection enabled)
    const emailToCheck = (dpgPayload.email || "").toLowerCase();
    if (emailToCheck) {
      try {
        const idxSnap = await getDoc(doc(db, "email_index", emailToCheck)).catch(() => null);
        if (idxSnap && idxSnap.exists()) {
          saveDpgSsoSession(null);
          savePendingDpgLink(dpgPayload);
          state.user = null;
          const fbBox = document.getElementById("dpgAnhLinkFallbackBox");
          const fbEmail = document.getElementById("dpgFallbackEmail");
          document.getElementById("dpgCredsForm")?.classList.add("hidden");
          if (fbBox && fbEmail) {
            fbEmail.textContent = emailToCheck;
            fbBox.classList.remove("hidden");
          }
          showView("auth");
          showBanner(
            authNoticeBanner,
            `An existing ANH account was found for ${emailToCheck}. Sign in with Google once below to link & access your existing account (no duplicate will be created).`,
            "info"
          );
          return;
        }
      } catch (_) {}
    }
    prefillOnboardingForm(state.user, dpgPayload);
    showView("profile");
    return;
  }
  if (sessionRes.ok && sessionRes.data?.success && sessionRes.data.profile) {
    state.profile = sessionRes.data.profile;
    remoteLogs = Array.isArray(sessionRes.data.visitLogs) ? sessionRes.data.visitLogs : [];
    remoteFeedbacks = Array.isArray(sessionRes.data.feedbacks) ? sessionRes.data.feedbacks : [];
  } else {
    state.profile = localProfileFallback;
  }

  if (PAGE_MODE === "injector") {
    const safeTarget = getSafeInjectorRedirect(INJECTOR_REDIRECT);
    if (safeTarget) {
      window.location.replace(safeTarget);
      return;
    }
  }

  if (PAGE_MODE === "2fa-verify" && TFA_PARAMS.challengeId) {
    render2faVerificationView();
    showView("tfa");
    return;
  }

  renderShellHeaderAndProfile();
  showView("app");

  if (PAGE_MODE === "link-dpgnotes") {
    switchTab("profileTab");
  }

  await loadDashboardData({ prefetchedLogs: remoteLogs, prefetchedFeedbacks: remoteFeedbacks });
  startInboxPolling();
}

onAuthStateChanged(auth, async (user) => {
  state.firebaseUser = user || null;
  if (!user) {
    const savedSso = loadDpgSsoSession();
    if (savedSso && savedSso.dpgPayload && (savedSso.idToken || savedSso.refreshToken)) {
      try {
        await bootDpgSsoDashboardSession(savedSso.dpgPayload, "", savedSso.refreshToken || "");
        return;
      } catch (ssoErr) {
        console.warn("Saved DPGNotes SSO restore warning:", ssoErr);
      }
    }
    state.user = null;
    stopInboxPolling();
    showView("auth");
    return;
  }

  state.user = user;
  saveDpgSsoSession(null);

  // Admin button visibility
  const adminBtn = document.getElementById("adminBtn");
  if (adminBtn) {
    adminBtn.classList.toggle("hidden", (user.email || "").toLowerCase() !== ADMIN_EMAIL);
  }

  try {
    const userRef = doc(db, "users", user.uid);
    const snap = await getDoc(userRef);

    if (!snap.exists()) {
      const cleanEmail = (user.email || "").toLowerCase();
      if (cleanEmail) {
        const dupSnap = await getDocs(query(collection(db, "users"), where("email", "==", cleanEmail))).catch(() => null);
        if (dupSnap && !dupSnap.empty) {
          const existingDoc = dupSnap.docs[0].data();
          const mergedProviders = Array.from(new Set([...(existingDoc.auth_providers || []), "google"]));
          const mergedProfile = { ...existingDoc, auth_providers: mergedProviders, updated_at: new Date().toISOString() };
          await setDoc(userRef, mergedProfile, { merge: true });
          state.profile = mergedProfile;
          renderShellHeaderAndProfile();
          showView("app");
          await loadDashboardData();
          startInboxPolling();
          return;
        }
      }
      prefillOnboardingForm(user, state.pendingDpgLink);
      showView("profile");
      return;
    }

    let profileData = snap.data();

    // Ensure backward-compatible upgrade of existing users without overwriting existing fields
    const patch = {};
    if (!Array.isArray(profileData.auth_providers)) {
      patch.auth_providers = ["google"];
    }
    if (!profileData.security) {
      patch.security = { anh_2fa_as_verifier: true, privacy_consent: true };
    }
    if (!profileData.linked_accounts) {
      patch.linked_accounts = {};
    }
    if (Object.keys(patch).length > 0) {
      patch.updated_at = new Date().toISOString();
      await setDoc(userRef, patch, { merge: true });
      profileData = { ...profileData, ...patch };
    }

    state.profile = profileData;
    const activeEmail = (user.email || profileData.email || "").toLowerCase();
    if (activeEmail) {
      setDoc(doc(db, "email_index", activeEmail), {
        email: activeEmail,
        uid: user.uid,
        providers: profileData.auth_providers || ["google"],
        updated_at: new Date().toISOString()
      }, { merge: true }).catch(() => {});
    }

    if (state.pendingDpgLink) {
      await persistDpgLinkToCurrentUser(state.pendingDpgLink);
      savePendingDpgLink(null);
    }

    // Handle Injector Redirect Mode (?mode=injector&redirect=...)
    if (PAGE_MODE === "injector") {
      const safeTarget = getSafeInjectorRedirect(INJECTOR_REDIRECT);
      if (safeTarget) {
        window.location.replace(safeTarget);
        return;
      }
    }

    // Handle 2FA Verification Site Mode (?mode=2fa-verify)
    if (PAGE_MODE === "2fa-verify" && TFA_PARAMS.challengeId) {
      render2faVerificationView();
      showView("tfa");
      return;
    }

    renderShellHeaderAndProfile();
    showView("app");

    if (PAGE_MODE === "link-dpgnotes") {
      switchTab("profileTab");
    }

    await loadDashboardData();
    startInboxPolling();
  } catch (err) {
    console.error("Auth state initialization error:", err);
    showToast("Failed to load profile data: " + (err.message || err), "error");
  }
});

function prefillOnboardingForm(user, dpgLink) {
  document.getElementById("fullName").value = user.displayName || dpgLink?.name || "";
  document.getElementById("email").value = user.email || dpgLink?.email || "";
  const defaultPhoto = user.photoURL || dpgLink?.profile_photo || "https://akshat-881236.github.io/TrackerJS/Assets/AKNH/icon-192.png";
  document.getElementById("profileURL").value = defaultPhoto;
  const preview = document.getElementById("profilePreview");
  preview.src = defaultPhoto;
  preview.onerror = () => { preview.src = FALLBACK_AVATAR; };
}

document.getElementById("profileURL")?.addEventListener("input", (e) => {
  const preview = document.getElementById("profilePreview");
  const safe = sanitizeUrl(e.target.value);
  preview.src = safe !== "#" ? safe : FALLBACK_AVATAR;
});

document.getElementById("onboardingForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const user = auth.currentUser;
  if (!user) return;

  const fullName = document.getElementById("fullName").value.trim();
  const email = document.getElementById("email").value.trim().toLowerCase();
  const dob = document.getElementById("dob").value;
  const whatsapp = document.getElementById("whatsapp").value.trim();
  const profileURL = document.getElementById("profileURL").value.trim();
  const statusEl = document.getElementById("profileStatus");

  if (!fullName || !email || !dob || !whatsapp || !profileURL) {
    showBanner(statusEl, "All fields are required.", "error");
    return;
  }
  if (/^(\d)\1+$/.test(whatsapp) || whatsapp.replace(/\D/g, "").length < 10 || whatsapp.replace(/\D/g, "").length > 13) {
    showBanner(statusEl, "Enter a valid 10-13 digit WhatsApp number.", "error");
    return;
  }
  if (sanitizeUrl(profileURL) === "#") {
    showBanner(statusEl, "Enter a valid https:// or http:// profile photo URL.", "error");
    return;
  }

  const btn = document.getElementById("saveProfileBtn");
  btn.disabled = true;
  try {
    if (state.user.isDpgSso && !state.firebaseUser) {
      const obRes = await anhSsoApiFetch("/api/anh/onboarding", {
        method: "POST",
        body: JSON.stringify({ full_name: fullName, email, dob, whatsapp, profile_photo: profileURL })
      });
      if (!obRes.ok || !obRes.data?.success) {
        throw new Error(obRes.data?.error || "Failed to save DPGNotes SSO profile.");
      }
      state.profile = obRes.data.profile;
      savePendingDpgLink(null);
      showBanner(statusEl, "Profile saved successfully!", "success");
      if (PAGE_MODE === "injector") {
        const safeTarget = getSafeInjectorRedirect(INJECTOR_REDIRECT);
        if (safeTarget) {
          window.location.replace(safeTarget);
          return;
        }
      }
      renderShellHeaderAndProfile();
      showView("app");
      await loadDashboardData();
      startInboxPolling();
      return;
    }
    const generatedUserId = Math.floor(1000000 + Math.random() * 9000000);
    const providers = ["google"];
    const linkedAccounts = {};
    if (state.pendingDpgLink) {
      providers.push("dpgnotes");
      linkedAccounts.dpgnotes = state.pendingDpgLink;
    }

    const newUserDoc = {
      user_id: generatedUserId,
      uid: user.uid,
      full_name: fullName,
      email,
      dob,
      profile_photo: profileURL,
      whatsapp,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      auth_providers: providers,
      linked_accounts: linkedAccounts,
      security: {
        anh_2fa_as_verifier: true,
        privacy_consent: true
      },
      usage_profile: {
        tier: "irregular",
        retention_days: 180,
        total_visits_30d: 0,
        active_days_14d: 0,
        last_visit_at: new Date().toISOString()
      }
    };

    await setDoc(doc(db, "users", user.uid), newUserDoc);
    state.profile = newUserDoc;
    savePendingDpgLink(null);
    showBanner(statusEl, "Profile saved successfully!", "success");

    if (PAGE_MODE === "injector") {
      const safeTarget = getSafeInjectorRedirect(INJECTOR_REDIRECT);
      if (safeTarget) {
        window.location.replace(safeTarget);
        return;
      }
    }
    window.location.reload();
  } catch (err) {
    showBanner(statusEl, err.message || "Failed to save profile.", "error");
  } finally {
    btn.disabled = false;
  }
});

// =========================================================
// LINK / SYNC DPGNOTES ACCOUNT
// =========================================================

async function persistDpgLinkToCurrentUser(dpgPayload) {
  if (!state.user) return;
  const userRef = doc(db, "users", state.user.uid);
  const existingProviders = Array.isArray(state.profile?.auth_providers) ? state.profile.auth_providers : ["google"];
  const nextProviders = Array.from(new Set([...existingProviders, "dpgnotes"]));
  const nextLinked = {
    ...(state.profile?.linked_accounts || {}),
    dpgnotes: dpgPayload
  };
  const nextSecurity = {
    anh_2fa_as_verifier: true,
    privacy_consent: true,
    ...(state.profile?.security || {})
  };

  await setDoc(
    userRef,
    {
      auth_providers: nextProviders,
      linked_accounts: nextLinked,
      security: nextSecurity,
      updated_at: new Date().toISOString()
    },
    { merge: true }
  );

  state.profile = {
    ...(state.profile || {}),
    auth_providers: nextProviders,
    linked_accounts: nextLinked,
    security: nextSecurity
  };

  // Best-effort sync back into DPGNotes user doc if DPGNotes auth is active
  try {
    const dpgMod = await loadDpgAuthModule();
    if (dpgMod?.dpgAuth?.currentUser && dpgMod.dpgAuth.currentUser.uid === dpgPayload.dpg_uid) {
      const { doc: dpgDoc, setDoc: dpgSetDoc } = await import("https://www.gstatic.com/firebasejs/12.13.0/firebase-firestore.js");
      await dpgSetDoc(
        dpgDoc(dpgMod.dpgDb, "users", dpgPayload.dpg_uid),
        {
          linkedAnhUid: state.user.uid,
          linkedAnhEmail: state.user.email || state.profile?.email || "",
          anh2faEnabled: nextSecurity.anh_2fa_as_verifier !== false
        },
        { merge: true }
      );
    }
  } catch (_) {}

  renderShellHeaderAndProfile();
}

document.getElementById("unlinkDpgBtn")?.addEventListener("click", async () => {
  if (!state.user || !state.profile) return;
  if (state.user.isDpgSso && !state.firebaseUser) {
    if (await CustomModal.confirm("Unlink DPGNotes SSO", "You are signed in via DPGNotes SSO. Unlinking will sign you out of this session. Continue?")) {
      await handleLogout();
    }
    return;
  }
  const nextLinked = { ...(state.profile.linked_accounts || {}) };
  delete nextLinked.dpgnotes;
  const nextProviders = (state.profile.auth_providers || ["google"]).filter((p) => p !== "dpgnotes");
  await updateDoc(doc(db, "users", state.user.uid), {
    linked_accounts: nextLinked,
    auth_providers: nextProviders,
    updated_at: new Date().toISOString()
  });
  state.profile.linked_accounts = nextLinked;
  state.profile.auth_providers = nextProviders;
  renderShellHeaderAndProfile();
  showToast("DPGNotes account unlinked.", "info");
});

// =========================================================
// RENDER HEADER, PROFILE & LINKED STATUS
// =========================================================

function renderShellHeaderAndProfile() {
  const user = state.user;
  const data = state.profile || {};
  const photo = sanitizeUrl(data.profile_photo || user.photoURL || "");
  const imgEl = document.getElementById("userPhoto");
  imgEl.src = photo !== "#" ? photo : FALLBACK_AVATAR;
  imgEl.onerror = () => { imgEl.src = FALLBACK_AVATAR; };

  document.getElementById("userName").textContent = data.full_name || user.displayName || "ANH Member";
  document.getElementById("userEmail").textContent = data.email || user.email || "";
  document.getElementById("userID").textContent = `User ID: ${data.user_id || "-"}`;

  const dpgLink = data.linked_accounts?.dpgnotes;
  const isLinked = Boolean(dpgLink && dpgLink.linked);
  const anh2fa = data.security?.anh_2fa_as_verifier !== false;

  document.getElementById("headerDpgBadge")?.classList.toggle("hidden", !isLinked);
  document.getElementById("header2faBadge")?.classList.toggle("hidden", !(isLinked && anh2fa));

  const syncStat = document.getElementById("statSyncStatus");
  const syncHint = document.getElementById("statSyncHint");
  if (syncStat && syncHint) {
    syncStat.textContent = isLinked ? "DPGNotes Synced" : "Google Only";
    syncHint.textContent = isLinked
      ? `${dpgLink.email || dpgLink.name} (${Number(dpgLink.dpg_coins || 0).toLocaleString()} Coins)`
      : "Link DPGNotes in Profile";
  }

  // Profile tab details
  const profileDetails = document.getElementById("profileDetails");
  if (profileDetails) {
    profileDetails.innerHTML = `
      <p><strong>Full Name:</strong> ${escapeHtml(data.full_name || "-")}</p>
      <p><strong>Email:</strong> ${escapeHtml(data.email || user.email || "-")}</p>
      <p><strong>ANH User ID:</strong> ${escapeHtml(String(data.user_id || "-"))}</p>
      <p><strong>Date of Birth:</strong> ${escapeHtml(data.dob || "-")}</p>
      <p><strong>WhatsApp:</strong> ${escapeHtml(data.whatsapp || "-")}</p>
      <p><strong>Providers:</strong> ${escapeHtml((data.auth_providers || ["google"]).join(", "))}</p>
    `;
  }

  document.getElementById("editFullName").value = data.full_name || "";
  document.getElementById("editDob").value = data.dob || "";
  document.getElementById("editWhatsapp").value = data.whatsapp || "";
  document.getElementById("editPhotoUrl").value = data.profile_photo || "";

  // Linked account details
  const badge = document.getElementById("dpgLinkBadge");
  const detailsBox = document.getElementById("linkedAccountDetails");
  const unlinkBtn = document.getElementById("unlinkDpgBtn");
  if (isLinked) {
    badge.className = "badge badge-success";
    badge.textContent = "Linked & Synced";
    detailsBox.innerHTML = `
      <p><strong>DPGNotes Name:</strong> ${escapeHtml(dpgLink.name || "-")}</p>
      <p><strong>DPGNotes Email:</strong> ${escapeHtml(dpgLink.email || "-")}</p>
      <p><strong>Student / Employee ID:</strong> ${escapeHtml(dpgLink.student_id || "Not set")}</p>
      <p><strong>Role:</strong> ${escapeHtml(dpgLink.user_type || "Student")}</p>
      <p><strong>DPGCoins Balance:</strong> ${Number(dpgLink.dpg_coins || 0).toLocaleString()}</p>
      <p><strong>DPGNotes 2FA Enabled:</strong> ${dpgLink.two_factor_enabled !== false ? "Yes" : "No"}</p>
    `;
    unlinkBtn?.classList.remove("hidden");
  } else {
    badge.className = "badge badge-warning";
    badge.textContent = "Not Linked";
    detailsBox.innerHTML = `<p class="card-subtitle">No DPGNotes account linked yet. Click below to link and enable cross-app 2FA verification.</p>`;
    unlinkBtn?.classList.add("hidden");
  }

  const tfaToggle = document.getElementById("toggleAnhAs2fa");
  if (tfaToggle) {
    tfaToggle.checked = anh2fa;
  }
}

document.getElementById("editProfileForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.user) return;
  const fullName = document.getElementById("editFullName").value.trim();
  const dob = document.getElementById("editDob").value;
  const whatsapp = document.getElementById("editWhatsapp").value.trim();
  const photo = document.getElementById("editPhotoUrl").value.trim();
  const statusEl = document.getElementById("editProfileStatus");

  if (!fullName) {
    showBanner(statusEl, "Full name cannot be empty.", "error");
    return;
  }
  if (photo && sanitizeUrl(photo) === "#") {
    showBanner(statusEl, "Profile photo URL must start with https:// or http://.", "error");
    return;
  }

  const updatePayload = {
    full_name: fullName,
    updated_at: new Date().toISOString()
  };
  if (dob) updatePayload.dob = dob;
  if (whatsapp) updatePayload.whatsapp = whatsapp;
  if (photo) updatePayload.profile_photo = photo;

  try {
    if (state.user.isDpgSso && !state.firebaseUser) {
      const apiRes = await anhSsoApiFetch("/api/anh/profile", {
        method: "PATCH",
        body: JSON.stringify(updatePayload)
      });
      if (!apiRes.ok || !apiRes.data?.success) {
        throw new Error(apiRes.data?.error || "Failed to update DPGNotes-linked profile.");
      }
    } else {
      await updateDoc(doc(db, "users", state.user.uid), updatePayload);
    }
    state.profile = { ...state.profile, ...updatePayload };
    renderShellHeaderAndProfile();
    showBanner(statusEl, "Profile updated.", "success");
    showToast("Profile updated successfully!", "success");
  } catch (err) {
    showBanner(statusEl, err.message || "Update failed.", "error");
  }
});

// =========================================================
// 2FA VERIFICATION SITE LOGIC (Standalone & Inbox)
// =========================================================

function canCurrentUserResolveChallenge(challengeEmail, challengeDpgUid) {
  const userEmail = (state.user?.email || state.profile?.email || "").toLowerCase();
  const linkedEmail = (state.profile?.linked_accounts?.dpgnotes?.email || "").toLowerCase();
  const linkedUid = state.profile?.linked_accounts?.dpgnotes?.dpg_uid || "";
  const allowAnh2fa = state.profile?.security?.anh_2fa_as_verifier !== false;
  if (!allowAnh2fa) return { ok: false, reason: "ANH Dashboard 2FA verification is disabled in your Security settings." };

  const emailMatch = challengeEmail && (userEmail === challengeEmail || linkedEmail === challengeEmail);
  const uidMatch = challengeDpgUid && linkedUid === challengeDpgUid;
  if (!emailMatch && !uidMatch) {
    return {
      ok: false,
      reason: `Signed-in account (${userEmail}) does not match the 2FA request (${challengeEmail}). Link your DPGNotes account or sign in with the matching email.`
    };
  }
  return { ok: true, linkedVerified: Boolean(uidMatch || linkedEmail === challengeEmail) };
}

async function resolveChallengeOnServer({ challengeId, challengeSecret, decision, email, dpgUid }) {
  const check = canCurrentUserResolveChallenge(email, dpgUid);
  if (!check.ok) {
    throw new Error(check.reason);
  }
  const res = await fetch(`${DPG_API_BASE}/api/auth/2fa/resolve-challenge`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challengeId,
      challengeSecret,
      decision,
      anhUid: state.user.uid,
      anhEmail: state.user.email || state.profile?.email || "",
      linkedVerified: check.linkedVerified
    })
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.success) {
    throw new Error(data.error || "Could not resolve 2FA challenge.");
  }

  // Record 2FA verification timestamp on ANH user profile
  if (decision === "approved") {
    if (state.user.isDpgSso && !state.firebaseUser) {
      await anhSsoApiFetch("/api/anh/profile", {
        method: "PATCH",
        body: JSON.stringify({
          security: {
            ...(state.profile?.security || {}),
            last_2fa_verified_at: new Date().toISOString()
          }
        })
      }).catch(() => {});
    } else {
      await updateDoc(doc(db, "users", state.user.uid), {
        "security.last_2fa_verified_at": new Date().toISOString(),
        updated_at: new Date().toISOString()
      }).catch(() => {});
    }
  }
  return data;
}

function render2faVerificationView() {
  document.getElementById("tfaReqApp").textContent = TFA_PARAMS.appName || "DPGNotes";
  document.getElementById("tfaReqEmail").textContent = TFA_PARAMS.email || "-";
  document.getElementById("tfaReqChallengeId").textContent = TFA_PARAMS.challengeId || "-";
}

async function handleStandalone2faDecision(decision) {
  const statusEl = document.getElementById("tfaVerifyStatus");
  const approveBtn = document.getElementById("tfaApproveBtn");
  const denyBtn = document.getElementById("tfaDenyBtn");
  approveBtn.disabled = true;
  denyBtn.disabled = true;
  try {
    await resolveChallengeOnServer({
      challengeId: TFA_PARAMS.challengeId,
      challengeSecret: TFA_PARAMS.challengeSecret,
      decision,
      email: TFA_PARAMS.email,
      dpgUid: TFA_PARAMS.dpgUid
    });
    if (window.opener && !window.opener.closed) {
      const targetOrigin = getSafeSsoOrigin(TFA_PARAMS.origin) || "*";
      window.opener.postMessage(
        {
          type: "ANH_2FA_DECISION",
          decision,
          challengeId: TFA_PARAMS.challengeId,
          challengeSecret: TFA_PARAMS.challengeSecret
        },
        targetOrigin
      );
    }
    showBanner(
      statusEl,
      decision === "approved"
        ? "Sign-in approved! You can close this window now."
        : "Sign-in request denied.",
      decision === "approved" ? "success" : "error"
    );
    if (window.opener && !window.opener.closed) {
      setTimeout(() => window.close(), 1100);
    }
  } catch (err) {
    showBanner(statusEl, err.message || "2FA verification failed.", "error");
  } finally {
    approveBtn.disabled = false;
    denyBtn.disabled = false;
  }
}

document.getElementById("tfaApproveBtn")?.addEventListener("click", () => handleStandalone2faDecision("approved"));
document.getElementById("tfaDenyBtn")?.addEventListener("click", () => handleStandalone2faDecision("denied"));
document.getElementById("tfaOpenDashboardBtn")?.addEventListener("click", () => {
  window.location.href = "./index.html";
});

document.getElementById("toggleAnhAs2fa")?.addEventListener("change", async (e) => {
  if (!state.user) return;
  const enabled = e.target.checked;
  const nextSecurity = { ...(state.profile?.security || {}), anh_2fa_as_verifier: enabled };
  if (state.user.isDpgSso && !state.firebaseUser) {
    await anhSsoApiFetch("/api/anh/profile", {
      method: "PATCH",
      body: JSON.stringify({ security: nextSecurity })
    });
  } else {
    await updateDoc(doc(db, "users", state.user.uid), {
      "security.anh_2fa_as_verifier": enabled,
      updated_at: new Date().toISOString()
    });
  }
  state.profile.security = nextSecurity;
  renderShellHeaderAndProfile();
  showToast(enabled ? "ANH Dashboard 2FA verifier enabled." : "ANH Dashboard 2FA verifier disabled.", "info");
});

async function refreshPending2faInbox() {
  const container = document.getElementById("pending2faInbox");
  if (!container || !state.user) return;
  const linkedEmail = state.profile?.linked_accounts?.dpgnotes?.email || state.user.email || "";
  if (!linkedEmail) return;

  try {
    const headers = {};
    const freshTok = await getFreshDpgIdToken();
    if (freshTok) {
      headers.Authorization = `Bearer ${freshTok}`;
    } else {
      try {
        const dpgMod = await loadDpgAuthModule();
        if (dpgMod?.dpgAuth?.currentUser) {
          headers.Authorization = `Bearer ${await dpgMod.dpgAuth.currentUser.getIdToken()}`;
        }
      } catch (_) {}
    }

    const res = await fetch(`${DPG_API_BASE}/api/auth/2fa/pending?email=${encodeURIComponent(linkedEmail)}`, { headers });
    if (!res.ok) return;
    const data = await res.json();
    const list = Array.isArray(data.challenges) ? data.challenges : [];
    if (list.length === 0) {
      container.innerHTML = `<p class="card-subtitle">No pending 2FA sign-in requests.</p>`;
      return;
    }

    container.innerHTML = "";
    for (const ch of list) {
      const box = document.createElement("div");
      box.className = "diag-box";
      box.style.marginBottom = "10px";
      box.innerHTML = `
        <p><strong>App:</strong> ${escapeHtml(ch.appName || "DPGNotes")}</p>
        <p><strong>Email:</strong> ${escapeHtml(ch.email)}</p>
        <p><strong>Device:</strong> ${escapeHtml(ch.deviceInfo || "Web Browser")}</p>
        <div style="display:flex; gap:8px; margin-top:10px;">
          <button type="button" class="btn btn-success btn-sm" data-action="approve">Approve</button>
          <button type="button" class="btn btn-danger btn-sm" data-action="deny">Deny</button>
        </div>
      `;
      box.querySelector('[data-action="approve"]').addEventListener("click", async () => {
        try {
          await resolveChallengeOnServer({
            challengeId: ch.challengeId,
            challengeSecret: ch.challengeSecret,
            decision: "approved",
            email: ch.email,
            dpgUid: state.profile?.linked_accounts?.dpgnotes?.dpg_uid || ""
          });
          showToast(`Approved ${ch.appName} sign-in!`, "success");
          refreshPending2faInbox();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
      box.querySelector('[data-action="deny"]').addEventListener("click", async () => {
        try {
          await resolveChallengeOnServer({
            challengeId: ch.challengeId,
            challengeSecret: ch.challengeSecret,
            decision: "denied",
            email: ch.email,
            dpgUid: state.profile?.linked_accounts?.dpgnotes?.dpg_uid || ""
          });
          showToast(`Denied ${ch.appName} sign-in.`, "info");
          refreshPending2faInbox();
        } catch (err) {
          showToast(err.message, "error");
        }
      });
      container.appendChild(box);
    }
  } catch (_) {}
}

document.getElementById("refresh2faInboxBtn")?.addEventListener("click", refreshPending2faInbox);

async function refreshAnhPasskeysList() {
  const listEl = document.getElementById("activePasskeysList");
  if (!listEl || !state.user) return;
  try {
    const res = await anhSsoApiFetch("/api/anh/passkeys", { method: "GET" });
    if (!res.ok || !res.data?.success) {
      listEl.textContent = "Sign in with DPGNotes SSO/Credentials to manage 12-digit ANH Passkeys.";
      return;
    }
    const keys = Array.isArray(res.data.passkeys) ? res.data.passkeys : [];
    if (keys.length === 0) {
      listEl.textContent = "No active 12-digit passkeys. Click 'Generate 3 Passkeys' to create backup keys.";
      return;
    }
    listEl.innerHTML = keys
      .map((k) => `<div style="padding:4px 0;"><code>${escapeHtml(k.masked)}</code> &bull; Expires ${escapeHtml(new Date(k.expiresAt).toLocaleDateString())}</div>`)
      .join("");
  } catch (_) {
    listEl.textContent = "Could not load passkeys.";
  }
}

document.getElementById("generatePasskeysBtn")?.addEventListener("click", async () => {
  const btn = document.getElementById("generatePasskeysBtn");
  const box = document.getElementById("generatedPasskeysBox");
  btn.disabled = true;
  try {
    const res = await anhSsoApiFetch("/api/anh/passkeys/generate", { method: "POST", body: "{}" });
    if (!res.ok || !res.data?.success || !Array.isArray(res.data.keys)) {
      throw new Error(res.data?.error || "Could not generate 12-digit passkeys. Ensure DPGNotes account is linked.");
    }
    if (box) {
      box.classList.remove("hidden");
      box.innerHTML = `
        <p style="margin-bottom:8px;"><strong>Save these 3 single-use 12-digit ANH Passkeys safely</strong> (valid 15 days, auto-purged on expiry):</p>
        ${res.data.keys.map((k) => `<div style="font-family:monospace; font-size:1.05rem; letter-spacing:2px; padding:4px 0; color:#38bdf8;">${escapeHtml(k)}</div>`).join("")}
      `;
    }
    showToast("3 single-use 12-digit passkeys generated!", "success");
    await refreshAnhPasskeysList();
  } catch (err) {
    await CustomModal.alert("Passkey Generation Failed", err.message || "Could not generate passkeys.");
  } finally {
    btn.disabled = false;
  }
});

function startInboxPolling() {
  stopInboxPolling();
  refreshPending2faInbox();
  refreshAnhPasskeysList();
  state.inboxPollTimer = setInterval(refreshPending2faInbox, 15000);
}

function stopInboxPolling() {
  if (state.inboxPollTimer) {
    clearInterval(state.inboxPollTimer);
    state.inboxPollTimer = null;
  }
}

// =========================================================
// SINGLE-FETCH DATA PIPELINE, ADAPTIVE PURGE & FEEDBACK POOL
// =========================================================

async function runAdaptiveLogPurge(logs, classification) {
  if (!state.user || !logs.length) return { purgedCount: 0, remaining: logs };
  const nowMs = Date.now();
  const expired = logs.filter((log) => isLogExpired(log, classification, nowMs));
  const remaining = logs.filter((log) => !isLogExpired(log, classification, nowMs));
  const nextUsageProfile = {
    tier: classification.tier,
    retention_days: classification.retentionDays,
    total_visits_30d: classification.visits30d,
    active_days_14d: classification.activeDays14d,
    last_visit_at: remaining[0]?.timestamp || state.profile?.usage_profile?.last_visit_at || new Date().toISOString(),
    last_purge_at: new Date().toISOString()
  };

  if (state.user.isDpgSso && !state.firebaseUser) {
    if (expired.length > 0) {
      await anhSsoApiFetch("/api/anh/visit-logs/purge", {
        method: "POST",
        body: JSON.stringify({ ids: expired.map((item) => item.id), usage_profile: nextUsageProfile })
      }).catch(() => {});
    }
    return { purgedCount: expired.length, remaining };
  }

  if (expired.length > 0) {
    for (let i = 0; i < expired.length; i += 400) {
      const batch = writeBatch(db);
      expired.slice(i, i + 400).forEach((item) => {
        batch.delete(doc(db, "visit_logs", item.id));
      });
      await batch.commit();
    }
  }

  await updateDoc(doc(db, "users", state.user.uid), {
    usage_profile: nextUsageProfile,
    updated_at: new Date().toISOString()
  }).catch(() => {});

  return { purgedCount: expired.length, remaining };
}

async function loadDashboardData(options = {}) {
  if (!state.user) return;
  try {
    let rawLogs = [];
    let feedbacks = [];
    if (state.user.isDpgSso && !state.firebaseUser) {
      if (Array.isArray(options.prefetchedLogs) || Array.isArray(options.prefetchedFeedbacks)) {
        rawLogs = options.prefetchedLogs || [];
        feedbacks = options.prefetchedFeedbacks || [];
      } else {
        const sRes = await anhSsoApiFetch("/api/anh/session", { method: "POST", body: "{}" });
        if (sRes.ok && sRes.data?.success) {
          rawLogs = Array.isArray(sRes.data.visitLogs) ? sRes.data.visitLogs : [];
          feedbacks = Array.isArray(sRes.data.feedbacks) ? sRes.data.feedbacks : [];
        }
      }
    } else {
      const [visitSnap, fbSnap] = await Promise.all([
        getDocs(query(collection(db, "visit_logs"), where("uid", "==", state.user.uid))),
        getDocs(query(collection(db, "feedbacks"), where("uid", "==", state.user.uid)))
      ]);
      visitSnap.forEach((d) => rawLogs.push({ id: d.id, ...d.data() }));
      fbSnap.forEach((d) => feedbacks.push({ id: d.id, ...d.data() }));
    }

    const normalized = rawLogs.map((row) => normalizeVisitLog(row.id, row));
    normalized.sort((a, b) => (b.timestampMs || 0) - (a.timestampMs || 0));

    const classification = classifyUsagePattern(normalized);
    const { purgedCount, remaining } = await runAdaptiveLogPurge(normalized, classification);

    state.logs = remaining;
    state.filteredLogs = remaining;
    state.classification = classification;
    state.feedbackPool = buildUniqueFeedbackPool(remaining);

    feedbacks.sort((a, b) => Date.parse(b.timestamp || 0) - Date.parse(a.timestamp || 0));
    state.feedbacks = feedbacks;

    renderMetricsAndRetention(purgedCount);
    populateProjectFilter();
    renderVisitHistory();
    renderFeedbackPool();
    renderMyFeedbacks();
  } catch (err) {
    console.error("Dashboard data error:", err);
    showToast("Could not fetch visit logs or feedback.", "error");
  }
}

function renderMetricsAndRetention(purgedCount = 0) {
  const c = state.classification || classifyUsagePattern([]);
  document.getElementById("statTotalVisits").textContent = String(state.logs.length);
  document.getElementById("statUniqueSites").textContent = String(state.feedbackPool.length);
  document.getElementById("statRetentionTier").textContent = c.label;
  document.getElementById("statRetentionHint").textContent = `Auto-purge after ${c.retentionDays} days`;
  document.getElementById("visitRetentionSub").textContent =
    `${c.label} (${c.retentionDays}-day retention) • ${c.visits30d} visits in last 30d` +
    (purgedCount > 0 ? ` • ${purgedCount} expired logs purged` : "");

  const summaryBox = document.getElementById("retentionSummaryBox");
  if (summaryBox) {
    summaryBox.innerHTML = `
      <p><strong>Detected Usage Case:</strong> ${escapeHtml(c.label)}</p>
      <p><strong>Server Purge Window:</strong> ${c.retentionDays} Days</p>
      <p><strong>30-Day Visits / Active Days:</strong> ${c.visits30d} visits across ${c.activeDays30d} days</p>
      <p><strong>14-Day Routine Check:</strong> ${c.activeDays14d} active days (avg gap ${c.avgGapDays}d)</p>
      <p><strong>Algorithm Reason:</strong> ${escapeHtml(c.reason)}</p>
    `;
  }
}

function populateProjectFilter() {
  const filter = document.getElementById("visitProjectFilter");
  if (!filter) return;
  const projects = Array.from(new Set(state.logs.map((l) => l.project).filter(Boolean))).sort();
  filter.innerHTML = `<option value="">All ANH Projects</option>`;
  projects.forEach((p) => {
    const opt = document.createElement("option");
    opt.value = p;
    opt.textContent = p;
    filter.appendChild(opt);
  });
}

function applyVisitFilters() {
  const q = (document.getElementById("visitSearchInput")?.value || "").trim().toLowerCase();
  const proj = document.getElementById("visitProjectFilter")?.value || "";
  state.filteredLogs = state.logs.filter((log) => {
    if (proj && log.project !== proj) return false;
    if (!q) return true;
    return (
      (log.current.title || "").toLowerCase().includes(q) ||
      (log.current.url || "").toLowerCase().includes(q) ||
      (log.current.log_id || "").toLowerCase().includes(q) ||
      (log.project || "").toLowerCase().includes(q)
    );
  });
  renderVisitHistory();
}

document.getElementById("visitSearchInput")?.addEventListener("input", applyVisitFilters);
document.getElementById("visitProjectFilter")?.addEventListener("change", applyVisitFilters);
document.getElementById("refreshVisitsBtn")?.addEventListener("click", loadDashboardData);

function renderVisitHistory() {
  const tbody = document.getElementById("visitTable");
  if (!tbody) return;
  tbody.innerHTML = "";

  if (state.filteredLogs.length === 0) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; color:var(--text-muted);">No Visit History Found</td></tr>`;
    return;
  }

  const frag = document.createDocumentFragment();
  for (const log of state.filteredLogs.slice(0, 200)) {
    const tr = document.createElement("tr");
    const prevUrl = sanitizeUrl(log.previous.url || "");
    const nextUrl = sanitizeUrl(log.next.url || "");
    const curUrl = sanitizeUrl(log.current.url || "");
    const visitedStr = log.timestampMs ? new Date(log.timestampMs).toLocaleString() : "-";

    tr.innerHTML = `
      <td data-label="Log ID"><code>${escapeHtml(log.current.log_id || "-")}</code></td>
      <td data-label="Project / Title">
        <span class="badge badge-blue" style="margin-bottom:4px;">${escapeHtml(log.project)}</span><br />
        <a href="${escapeHtml(curUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.current.title)}</a>
      </td>
      <td data-label="Device">${escapeHtml(log.diagnostics.device || "-")}</td>
      <td data-label="Previous">${prevUrl !== "#" ? `<a href="${escapeHtml(prevUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.previous.title || "Previous")}</a>` : "-"}</td>
      <td data-label="Next">${nextUrl !== "#" ? `<a href="${escapeHtml(nextUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.next.title || "Next")}</a>` : "-"}</td>
      <td data-label="Visited">${escapeHtml(visitedStr)}</td>
      <td data-label="Diagnostic"><button type="button" class="btn btn-secondary btn-sm diag-open-btn">Diagnostic</button></td>
    `;
    tr.querySelector(".diag-open-btn").addEventListener("click", () => openDiagnosticModal(log));
    frag.appendChild(tr);
  }
  tbody.appendChild(frag);
}

// =========================================================
// DEDUPLICATED SMART FEEDBACK POOL (1 ENTRY PER SITE)
// =========================================================

function renderFeedbackPool() {
  const select = document.getElementById("visitedPagesSelect");
  const countBadge = document.getElementById("feedbackPoolCount");
  if (!select) return;

  select.innerHTML = `<option value="">Select Visited Site</option>`;
  if (countBadge) {
    countBadge.textContent = `${state.feedbackPool.length} Unique Site${state.feedbackPool.length === 1 ? "" : "s"}`;
  }

  for (const entry of state.feedbackPool) {
    const opt = document.createElement("option");
    opt.value = entry.siteKey;
    const visitsLabel = entry.visitCount > 1 ? ` (${entry.visitCount} visits)` : "";
    opt.textContent = `${entry.project} — ${entry.title}${visitsLabel}`;
    select.appendChild(opt);
  }
}

document.getElementById("visitedPagesSelect")?.addEventListener("change", (e) => {
  const entry = state.feedbackPool.find((item) => item.siteKey === e.target.value);
  document.getElementById("feedbackTitle").value = entry ? entry.title : "";
  document.getElementById("feedbackDescription").value = entry ? entry.description : "";
});

document.getElementById("feedbackForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.user) return;
  const siteKey = document.getElementById("visitedPagesSelect").value;
  const entry = state.feedbackPool.find((item) => item.siteKey === siteKey);
  const message = document.getElementById("feedbackMessage").value.trim();
  const category = document.getElementById("feedbackCategory").value;
  const rating = Number(document.getElementById("feedbackRating").value || 5);
  const statusEl = document.getElementById("feedbackStatus");

  if (!entry) {
    showBanner(statusEl, "Please select a visited site.", "error");
    return;
  }
  if (!message) {
    showBanner(statusEl, "Please enter your feedback.", "error");
    return;
  }

  const btn = document.getElementById("submitFeedbackBtn");
  btn.disabled = true;
  try {
    const feedbackID = "FB_" + Math.floor(100000 + Math.random() * 900000);
    const payload = {
      feedback_id: feedbackID,
      uid: state.user.uid,
      email: state.user.email || state.profile?.email || "",
      log_id: entry.latestLogId,
      related_log_ids: entry.relatedLogIds,
      visit_count: entry.visitCount,
      site_key: entry.siteKey,
      project: entry.project,
      url: entry.url,
      title: entry.title,
      description: entry.description,
      feedback: message,
      category,
      rating,
      timestamp: new Date().toISOString()
    };
    if (state.user.isDpgSso && !state.firebaseUser) {
      const fRes = await anhSsoApiFetch("/api/anh/feedbacks", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      if (!fRes.ok || !fRes.data?.success) {
        throw new Error(fRes.data?.error || "Failed to submit feedback.");
      }
    } else {
      await addDoc(collection(db, "feedbacks"), payload);
    }
    state.feedbacks.unshift(payload);
    renderMyFeedbacks();
    document.getElementById("feedbackMessage").value = "";
    showBanner(statusEl, "Feedback submitted successfully!", "success");
    showToast("Feedback submitted!", "success");
  } catch (err) {
    showBanner(statusEl, err.message || "Failed to submit feedback.", "error");
  } finally {
    btn.disabled = false;
  }
});

function renderMyFeedbacks() {
  const list = document.getElementById("myFeedbackList");
  if (!list) return;
  if (state.feedbacks.length === 0) {
    list.innerHTML = `<p class="card-subtitle">No feedback submitted yet.</p>`;
    return;
  }
  list.innerHTML = "";
  const frag = document.createDocumentFragment();
  for (const fb of state.feedbacks.slice(0, 25)) {
    const box = document.createElement("div");
    box.className = "diag-box";
    box.innerHTML = `
      <div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; margin-bottom:6px;">
        <span class="badge badge-blue">${escapeHtml(fb.project || fb.category || "Site")}</span>
        <span class="badge badge-cyan">${escapeHtml(String(fb.rating || 5))}/5 &bull; ${escapeHtml(fb.category || "General")}</span>
      </div>
      <p><strong>${escapeHtml(fb.title || "-")}</strong></p>
      <p style="margin:6px 0; color:var(--text-secondary);">${escapeHtml(fb.feedback || "")}</p>
      <small class="card-subtitle">${fb.timestamp ? escapeHtml(new Date(fb.timestamp).toLocaleString()) : ""}</small>
    `;
    frag.appendChild(box);
  }
  list.appendChild(frag);
}

// =========================================================
// PRIVACY & MANUAL PURGE CONTROLS
// =========================================================

document.getElementById("runAdaptivePurgeBtn")?.addEventListener("click", async () => {
  if (!state.user || !state.classification) return;
  const statusEl = document.getElementById("privacyActionStatus");
  try {
    const { purgedCount } = await runAdaptiveLogPurge(state.logs, state.classification);
    await loadDashboardData();
    showBanner(
      statusEl,
      `Adaptive retention purge complete (${state.classification.retentionDays}-day window). ${purgedCount} expired log(s) removed.`,
      "success"
    );
  } catch (err) {
    showBanner(statusEl, err.message || "Purge failed.", "error");
  }
});

document.getElementById("clearMyVisitLogsBtn")?.addEventListener("click", async () => {
  if (!state.user || state.logs.length === 0) return;
  const confirmed = await CustomModal.confirm("Delete Visit History", `Permanently delete all ${state.logs.length} visit history logs from your account?`);
  if (!confirmed) return;
  const statusEl = document.getElementById("privacyActionStatus");
  try {
    if (state.user.isDpgSso && !state.firebaseUser) {
      await anhSsoApiFetch("/api/anh/visit-logs/purge", {
        method: "POST",
        body: JSON.stringify({ clearAll: true })
      });
    } else {
      for (let i = 0; i < state.logs.length; i += 400) {
        const batch = writeBatch(db);
        state.logs.slice(i, i + 400).forEach((item) => {
          batch.delete(doc(db, "visit_logs", item.id));
        });
        await batch.commit();
      }
    }
    await loadDashboardData();
    showBanner(statusEl, "All visit history deleted.", "success");
    showToast("Visit history cleared.", "info");
  } catch (err) {
    showBanner(statusEl, err.message || "Failed to clear visit logs.", "error");
  }
});

// =========================================================
// DIAGNOSTIC MODAL + LAZY-LOADED PDF / IMAGE EXPORT
// =========================================================

const diagOverlay = document.getElementById("diagnosticOverlay");

function openDiagnosticModal(log) {
  state.activeDiagnosticLog = log;
  const body = document.getElementById("diagnosticBody");
  const curUrl = sanitizeUrl(log.current.url || "");
  const prevUrl = sanitizeUrl(log.previous.url || "");
  const nextUrl = sanitizeUrl(log.next.url || "");

  body.innerHTML = `
    <div class="diag-box">
      <h3>Current Page</h3>
      <p><strong>Log ID:</strong> ${escapeHtml(log.current.log_id)}</p>
      <p><strong>Project:</strong> ${escapeHtml(log.project)}</p>
      <p><strong>Title:</strong> ${escapeHtml(log.current.title)}</p>
      <p><strong>URL:</strong> <a href="${escapeHtml(curUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.current.url)}</a></p>
      <p><strong>Description:</strong> ${escapeHtml(log.current.description)}</p>
    </div>
    <div class="diag-box">
      <h3>Navigation Chain</h3>
      <p><strong>Previous:</strong> ${prevUrl !== "#" ? `<a href="${escapeHtml(prevUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.previous.title || prevUrl)}</a>` : "-"}</p>
      <p><strong>Next:</strong> ${nextUrl !== "#" ? `<a href="${escapeHtml(nextUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.next.title || nextUrl)}</a>` : "-"}</p>
      <p><strong>Timestamp:</strong> ${escapeHtml(new Date(log.timestampMs).toLocaleString())}</p>
    </div>
    <div class="diag-box">
      <h3>Device &amp; Environment</h3>
      <p><strong>Device:</strong> ${escapeHtml(log.diagnostics.device)}</p>
      <p><strong>Platform:</strong> ${escapeHtml(log.diagnostics.platform)}</p>
      <p><strong>Viewport:</strong> ${escapeHtml(log.diagnostics.viewport)}</p>
      <p><strong>Language:</strong> ${escapeHtml(log.diagnostics.language)}</p>
      <p><strong>User Agent:</strong> ${escapeHtml(log.diagnostics.user_agent)}</p>
    </div>
    <div class="diag-box">
      <h3>Network &amp; Console</h3>
      <p><strong>Online:</strong> ${escapeHtml(String(log.diagnostics.online))}</p>
      <p><strong>Load Time:</strong> ${log.diagnostics.load_time !== null ? `${Number(log.diagnostics.load_time).toFixed(1)} ms` : "-"}</p>
      <p><strong>Referrer:</strong> ${escapeHtml(log.diagnostics.referrer || "-")}</p>
      <p><strong>Console Errors:</strong></p>
      <pre style="white-space:pre-wrap; color:#fca5a5; font-size:0.78rem; margin-top:4px;">${escapeHtml(JSON.stringify(log.diagnostics.console_errors || [], null, 2))}</pre>
    </div>
  `;
  diagOverlay.classList.remove("hidden");
}

function closeDiagnosticModal() {
  diagOverlay.classList.add("hidden");
  state.activeDiagnosticLog = null;
}

document.getElementById("closeDiagnosticBtn")?.addEventListener("click", closeDiagnosticModal);
document.getElementById("closeDiagnosticIcon")?.addEventListener("click", closeDiagnosticModal);
diagOverlay?.addEventListener("click", (e) => {
  if (e.target === diagOverlay) closeDiagnosticModal();
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !diagOverlay.classList.contains("hidden")) {
    closeDiagnosticModal();
  }
});

function loadExternalScript(src) {
  return new Promise((resolve, reject) => {
    if (document.querySelector(`script[src="${src}"]`)) return resolve();
    const s = document.createElement("script");
    s.src = src;
    s.onload = resolve;
    s.onerror = () => reject(new Error(`Failed to load ${src}`));
    document.body.appendChild(s);
  });
}

async function captureDiagnosticCanvas() {
  await loadExternalScript("https://cdnjs.cloudflare.com/ajax/libs/html2canvas/1.4.1/html2canvas.min.js");
  const card = document.getElementById("diagnosticCard");
  const prevMaxH = card.style.maxHeight;
  const prevOver = card.style.overflow;
  card.style.maxHeight = "none";
  card.style.overflow = "visible";
  try {
    return await window.html2canvas(card, {
      scale: 2,
      useCORS: true,
      windowWidth: card.scrollWidth,
      windowHeight: card.scrollHeight
    });
  } finally {
    card.style.maxHeight = prevMaxH;
    card.style.overflow = prevOver;
  }
}

document.getElementById("saveImageBtn")?.addEventListener("click", async () => {
  try {
    const canvas = await captureDiagnosticCanvas();
    const link = document.createElement("a");
    link.download = `${state.activeDiagnosticLog?.current?.log_id || "anh"}_diagnostic.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  } catch (err) {
    showToast("Could not export PNG: " + err.message, "error");
  }
});

document.getElementById("downloadPDFBtn")?.addEventListener("click", async () => {
  try {
    await loadExternalScript("https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js");
    const canvas = await captureDiagnosticCanvas();
    const imageData = canvas.toDataURL("image/png");
    const pdf = new window.jspdf.jsPDF("p", "mm", "a4");
    const pdfWidth = 190;
    const pdfHeight = (canvas.height * pdfWidth) / canvas.width;
    let heightLeft = pdfHeight;
    let position = 10;
    pdf.addImage(imageData, "PNG", 10, position, pdfWidth, pdfHeight);
    heightLeft -= 277;
    while (heightLeft > 0) {
      position = heightLeft - pdfHeight + 10;
      pdf.addPage();
      pdf.addImage(imageData, "PNG", 10, position, pdfWidth, pdfHeight);
      heightLeft -= 277;
    }
    pdf.save(`${state.activeDiagnosticLog?.current?.log_id || "anh"}_diagnostic.pdf`);
  } catch (err) {
    showToast("Could not export PDF: " + err.message, "error");
  }
});

// =========================================================
// LOGOUT
// =========================================================

async function handleLogout() {
  stopInboxPolling();
  savePendingDpgLink(null);
  saveDpgSsoSession(null);
  state.user = null;
  try {
    const dpgMod = state.dpgMod;
    if (dpgMod?.signOutDpg) {
      await dpgMod.signOutDpg().catch(() => {});
    }
  } catch (_) {}
  if (state.firebaseUser) {
    await signOut(auth).catch(() => {});
  }
  window.location.href = "https://akshat-881236.github.io/AkshatNetworkHub/";
}

document.getElementById("anhPasswordManagerForm")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("pmStatusBanner");
  const newPass = document.getElementById("pmNewPassword")?.value || "";
  const confirmPass = document.getElementById("pmConfirmPassword")?.value || "";
  if (newPass.length < 6) {
    showBanner(statusEl, "Password must be at least 6 characters.", "error");
    return;
  }
  if (newPass !== confirmPass) {
    showBanner(statusEl, "Passwords do not match.", "error");
    return;
  }
  const btn = document.getElementById("pmSaveBtn");
  btn.disabled = true;
  try {
    await runConcurrentAuthSecurityChecks("password_update");
    let anhUpdated = false;
    let dpgUpdated = false;
    if (state.firebaseUser) {
      const { updatePassword, reauthenticateWithPopup } = await import("https://www.gstatic.com/firebasejs/12.13.0/firebase-auth.js");
      try {
        await updatePassword(state.firebaseUser, newPass);
      } catch (pwErr) {
        if (pwErr && pwErr.code === "auth/requires-recent-login") {
          showBanner(statusEl, "Re-verifying your Google session...", "info");
          await reauthenticateWithPopup(state.firebaseUser, provider);
          await updatePassword(state.firebaseUser, newPass);
        } else {
          throw pwErr;
        }
      }
      anhUpdated = true;
    }
    const dpgLink = state.profile?.linked_accounts?.dpgnotes;
    if ((dpgLink && dpgLink.linked && dpgLink.dpg_uid) || state.user?.isDpgSso) {
      const dpgRes = await anhSsoApiFetch("/api/anh/update-password", {
        method: "POST",
        body: JSON.stringify({
          newPassword: newPass,
          dpgUid: dpgLink?.dpg_uid || state.user?.dpgUid || "",
          anhEmail: state.user?.email || state.profile?.email || ""
        })
      });
      if (!dpgRes.ok || !dpgRes.data?.success) {
        throw new Error(dpgRes.data?.error || "ANH password updated, but failed to sync DPGNotes password.");
      }
      dpgUpdated = true;
    }
    if (anhUpdated && dpgUpdated) {
      showBanner(statusEl, "Password updated on both ANH Dashboard and linked DPGNotes!", "success");
    } else if (dpgUpdated) {
      showBanner(statusEl, "DPGNotes password updated successfully!", "success");
    } else if (anhUpdated) {
      showBanner(statusEl, "ANH account password updated successfully!", "success");
    }
    showToast("Password updated!", "success");
    document.getElementById("anhPasswordManagerForm").reset();
  } catch (err) {
    showBanner(statusEl, err.message || "Could not update password.", "error");
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("logoutBtn")?.addEventListener("click", handleLogout);
document.getElementById("onboardingLogoutBtn")?.addEventListener("click", async () => {
  saveDpgSsoSession(null);
  state.user = null;
  await signOut(auth).catch(() => {});
  showView("auth");
});
