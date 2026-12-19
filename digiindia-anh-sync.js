import { auth, db } from "./firebase-init.js";
import { onAuthStateChanged } from "https://www.gstatic.com/firebasejs/12.13.0/firebase-auth.js";
import { doc, getDoc, updateDoc } from "https://www.gstatic.com/firebasejs/12.13.0/firebase-firestore.js";

const DIGIINDIA_WEB_BASE = "https://digiindia-studentcollaboration.web.app";
const DIGIINDIA_API_BASES = [
  "https://digiindia-student-innovation-platform-2.onrender.com/api/v1",
  "https://digiindia-student-platform.onrender.com/api/v1"
];
const DPG_PROJECT_ID = "dpgnotes";
const DIGI_TOKEN_STORAGE_KEY = "anh_digiindia_token_v1";

async function digiApiFetch(path, options = {}) {
  let lastErr = null;
  for (const base of DIGIINDIA_API_BASES) {
    try {
      const res = await fetch(`${base}${path}`, options);
      const data = await res.json().catch(() => ({}));
      if (res.ok) return data;
      if (res.status === 404 || res.status >= 500) {
        lastErr = new Error(data.detail || `Status ${res.status}`);
        continue;
      }
      throw new Error(data.detail || `Request failed (${res.status})`);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr || new Error("DigiIndia API unreachable.");
}

function norm(val) {
  return String(val || "").trim().replace(/\s+/g, " ").toLowerCase();
}

function setBanner(msg, type = "info") {
  const el = document.getElementById("linkDigiIndiaStatus");
  if (!el) return;
  el.textContent = msg;
  el.className = `status-banner ${type}`;
  el.classList.remove("hidden");
}

function renderDigiIndiaCard(profile) {
  const badge = document.getElementById("digiIndiaLinkBadge");
  const details = document.getElementById("digiIndiaLinkedDetails");
  const linkBtn = document.getElementById("linkDigiIndiaSsoBtn");
  const unlinkBtn = document.getElementById("unlinkDigiIndiaBtn");
  if (!badge || !details || !linkBtn || !unlinkBtn) return;

  const digi = profile?.linked_accounts?.digiindia;
  if (digi && digi.linked) {
    badge.textContent = "Linked";
    badge.className = "badge badge-success";
    details.innerHTML = `<p><strong>${digi.full_name || "Student"}</strong> (${digi.email || ""})<br>SPN: <code>${digi.spn || "-"}</code> | UID: <code>${digi.digi_uid}</code></p>`;
    linkBtn.classList.add("hidden");
    unlinkBtn.classList.remove("hidden");
  } else {
    badge.textContent = "Not Linked";
    badge.className = "badge badge-warning";
    details.innerHTML = `<p>No DigiIndia account linked yet.</p>`;
    linkBtn.classList.remove("hidden");
    unlinkBtn.classList.add("hidden");
  }
}

// Handle outbound SSO handoff when opened by DigiIndia (?sso_app=digiindia&sso_origin=...)
async function handleOutboundDigiIndiaSso(user, profile) {
  const params = new URLSearchParams(window.location.search);
  const ssoApp = (params.get("sso_app") || "").trim();
  const ssoOrigin = (params.get("sso_origin") || "").trim();
  const allowed = [
    "https://digiindia-studentcollaboration.web.app",
    "https://digiindia-studentcollaboration.firebaseapp.com",
    "http://localhost:5000",
    "http://127.0.0.1:5000",
    "http://localhost:8000",
    "http://127.0.0.1:8000"
  ];
  if (ssoApp !== "digiindia" || !allowed.includes(ssoOrigin) || !user) return;
  if (!window.opener || window.opener.closed) return;

  const idToken = await user.getIdToken(true);
  window.opener.postMessage({
    type: "ANH_SSO_TOKEN",
    ssoApp: "digiindia",
    idToken,
    refreshToken: user.refreshToken || "",
    uid: user.uid,
    user_id: profile?.user_id || "",
    email: profile?.email || user.email || "",
    full_name: profile?.full_name || user.displayName || "",
    linked_accounts: profile?.linked_accounts || {}
  }, ssoOrigin);
  setTimeout(() => window.close(), 450);
}

function openDigiIndiaSsoPopup() {
  return new Promise((resolve, reject) => {
    const url = `${DIGIINDIA_WEB_BASE}/sso-bridge.html?sso_app=anh-dashboard&sso_origin=${encodeURIComponent(window.location.origin)}`;
    const popup = window.open(url, "anh_digiindia_sso", "width=480,height=640,resizable=yes,scrollbars=yes");
    if (!popup) {
      reject(new Error("Popup blocked. Allow popups for DigiIndia SSO."));
      return;
    }
    let settled = false;
    const allowed = [
      "https://digiindia-studentcollaboration.web.app",
      "https://digiindia-studentcollaboration.firebaseapp.com",
      "http://localhost:5000",
      "http://127.0.0.1:5000",
      "http://localhost:8000",
      "http://127.0.0.1:8000"
    ];
    const cleanup = () => {
      window.removeEventListener("message", onMsg);
      clearInterval(timer);
    };
    const onMsg = (ev) => {
      if (!allowed.includes(ev.origin)) return;
      if (ev.data?.type !== "DIGIINDIA_SSO_TOKEN") return;
      settled = true;
      cleanup();
      try { popup.close(); } catch {}
      resolve(ev.data);
    };
    window.addEventListener("message", onMsg);
    const timer = setInterval(() => {
      if (popup.closed && !settled) {
        cleanup();
        reject(new Error("DigiIndia SSO window was closed."));
      }
    }, 500);
  });
}

async function fetchPublicDpgUser(dpgUid) {
  if (!dpgUid) return null;
  const url = `https://firestore.googleapis.com/v1/projects/${DPG_PROJECT_ID}/databases/(default)/documents/users/${encodeURIComponent(dpgUid)}`;
  const res = await fetch(url);
  if (!res.ok) return null;
  const raw = await res.json();
  const fields = raw.fields || {};
  const decode = (v) => {
    if (!v) return null;
    if ("stringValue" in v) return v.stringValue;
    if ("booleanValue" in v) return v.booleanValue;
    if ("integerValue" in v) return Number(v.integerValue);
    if ("doubleValue" in v) return Number(v.doubleValue);
    return null;
  };
  const out = { uid: dpgUid, dpgUid };
  for (const [k, v] of Object.entries(fields)) out[k] = decode(v);
  return out;
}

async function linkDigiIndiaFromAnh() {
  const user = auth.currentUser;
  if (!user) {
    setBanner("Sign in to ANH Dashboard first.", "error");
    return;
  }
  try {
    const userRef = doc(db, "users", user.uid);
    const snap = await getDoc(userRef);
    if (!snap.exists()) throw new Error("ANH profile not found.");
    const profile = snap.data();

    const existingDigi = profile.linked_accounts?.digiindia;
    if (existingDigi?.linked) {
      throw new Error("This ANH Dashboard account is already linked to a DigiIndia account.");
    }

    const digi = await openDigiIndiaSsoPopup();
    if (norm(digi.verificationStatus) !== "verified") {
      throw new Error("Only Verified DigiIndia Student accounts can link.");
    }
    if (norm(digi.email) !== norm(profile.email || user.email)) {
      throw new Error(`Email mismatch: DigiIndia (${digi.email}) must match ANH Dashboard (${profile.email || user.email}).`);
    }
    const digiExistingAnh = digi.linkedAccounts?.anh;
    if (digiExistingAnh?.linked && digiExistingAnh.anhUid && digiExistingAnh.anhUid !== user.uid) {
      throw new Error("This DigiIndia account is already linked to another ANH Dashboard account.");
    }

    // If ANH itself is linked with DPGNotes, pass DPG payload so DigiIndia auto-connects strictly
    let dpgAutoPayload = null;
    const anhDpg = profile.linked_accounts?.dpgnotes;
    if (anhDpg && anhDpg.linked && anhDpg.dpg_uid) {
      dpgAutoPayload = await fetchPublicDpgUser(anhDpg.dpg_uid).catch(() => null);
    }

    const apiData = await digiApiFetch("/students/ecosystem-links/anh", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Authorization": `Bearer ${digi.token}`
      },
      body: JSON.stringify({
        anhUid: user.uid,
        user_id: profile.user_id || "",
        email: profile.email || user.email,
        full_name: profile.full_name || user.displayName || "",
        dpgPayload: dpgAutoPayload
      })
    });

    localStorage.setItem(DIGI_TOKEN_STORAGE_KEY, digi.token);
    const nextLinked = {
      ...(profile.linked_accounts || {}),
      digiindia: {
        linked: true,
        digi_uid: digi.uid,
        spn: digi.spn || "",
        email: digi.email,
        full_name: digi.profile?.fullName || "",
        linked_at: new Date().toISOString()
      }
    };
    const providers = Array.isArray(profile.auth_providers) ? [...profile.auth_providers] : [];
    if (!providers.includes("digiindia")) providers.push("digiindia");

    await updateDoc(userRef, {
      linked_accounts: nextLinked,
      auth_providers: providers,
      updated_at: new Date().toISOString()
    });

    renderDigiIndiaCard({ ...profile, linked_accounts: nextLinked });
    if (apiData.dpgAutoLink?.attempted && apiData.dpgAutoLink?.linked) {
      setBanner("DigiIndia linked & DPGNotes Student account auto-connected!", "success");
    } else if (apiData.dpgAutoLink?.attempted && !apiData.dpgAutoLink?.linked) {
      setBanner(`DigiIndia linked! DPGNotes skipped: ${apiData.dpgAutoLink.reason}`, "warning");
    } else {
      setBanner("DigiIndia account linked successfully!", "success");
    }
  } catch (err) {
    setBanner(err.message || "Failed to link DigiIndia.", "error");
  }
}

async function unlinkDigiIndiaFromAnh() {
  const user = auth.currentUser;
  if (!user) return;
  try {
    let digiToken = localStorage.getItem(DIGI_TOKEN_STORAGE_KEY) || "";
    if (!digiToken) {
      try {
        const digi = await openDigiIndiaSsoPopup();
        digiToken = digi?.token || "";
      } catch {}
    }
    if (digiToken) {
      await digiApiFetch("/students/ecosystem-links/anh", {
        method: "DELETE",
        headers: { "Authorization": `Bearer ${digiToken}` }
      }).catch(() => {});
    }
    const userRef = doc(db, "users", user.uid);
    const snap = await getDoc(userRef);
    const profile = snap.exists() ? snap.data() : {};
    const nextLinked = { ...(profile.linked_accounts || {}) };
    delete nextLinked.digiindia;
    const providers = (profile.auth_providers || []).filter(p => p !== "digiindia");
    await updateDoc(userRef, {
      linked_accounts: nextLinked,
      auth_providers: providers,
      updated_at: new Date().toISOString()
    });
    localStorage.removeItem(DIGI_TOKEN_STORAGE_KEY);
    renderDigiIndiaCard({ ...profile, linked_accounts: nextLinked });
    setBanner("DigiIndia account unlinked.", "info");
  } catch (err) {
    setBanner(err.message || "Failed to unlink DigiIndia.", "error");
  }
}

onAuthStateChanged(auth, async (user) => {
  if (!user) return;
  try {
    const snap = await getDoc(doc(db, "users", user.uid));
    const profile = snap.exists() ? snap.data() : {};
    renderDigiIndiaCard(profile);
    await handleOutboundDigiIndiaSso(user, profile);
  } catch {}
});

document.getElementById("linkDigiIndiaSsoBtn")?.addEventListener("click", linkDigiIndiaFromAnh);
document.getElementById("unlinkDigiIndiaBtn")?.addEventListener("click", unlinkDigiIndiaFromAnh);
