import { auth, provider, db } from "./firebase-init.js";
import {
  signInWithPopup,
  onAuthStateChanged,
  signOut
} from "https://www.gstatic.com/firebasejs/12.13.0/firebase-auth.js";
import {
  collection,
  getDocs,
  doc,
  writeBatch
} from "https://www.gstatic.com/firebasejs/12.13.0/firebase-firestore.js";
import {
  escapeHtml,
  sanitizeUrl,
  normalizeVisitLog,
  classifyUsagePattern,
  isLogExpired
} from "./retention-engine.js";

const ADMIN_EMAIL = "its.akshatnetworkhub23@gmail.com";
const FALLBACK_AVATAR =
  "data:image/svg+xml;utf8," +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120"><rect width="120" height="120" rx="60" fill="#1e293b"/><circle cx="60" cy="46" r="22" fill="#60a5fa"/><path d="M24 104c6-20 22-30 36-30s30 10 36 30" fill="#3b82f6"/></svg>'
  );

const loginSection = document.getElementById("loginSection");
const dashboardSection = document.getElementById("dashboardSection");
const loginStatus = document.getElementById("loginStatus");

const state = {
  users: [],
  logs: [],
  feedbacks: []
};

function showLoginStatus(msg, type = "error") {
  loginStatus.className = `status-banner ${type}`;
  loginStatus.textContent = msg;
  loginStatus.classList.remove("hidden");
}

// Drawer & Tabs
const adminSidebar = document.getElementById("adminSidebar");
const adminBackdrop = document.getElementById("adminSidebarBackdrop");
const adminToggle = document.getElementById("adminMenuToggle");

function closeDrawer() {
  adminSidebar?.classList.remove("open");
  adminBackdrop?.classList.remove("open");
  adminToggle?.setAttribute("aria-expanded", "false");
}

adminToggle?.addEventListener("click", () => {
  const open = adminSidebar?.classList.toggle("open");
  adminBackdrop?.classList.toggle("open", open);
  adminToggle.setAttribute("aria-expanded", String(Boolean(open)));
});
adminBackdrop?.addEventListener("click", closeDrawer);

document.querySelectorAll("#adminSidebar .sidebar-nav-btn[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-section").forEach((s) => s.classList.toggle("active", s.id === btn.dataset.tab));
    document.querySelectorAll("#adminSidebar .sidebar-nav-btn").forEach((b) => b.classList.toggle("active", b === btn));
    closeDrawer();
  });
});

document.getElementById("googleLoginBtn")?.addEventListener("click", async () => {
  try {
    provider.setCustomParameters({ prompt: "select_account", login_hint: ADMIN_EMAIL });
    await signInWithPopup(auth, provider);
  } catch (err) {
    showLoginStatus(err.message || "Google sign-in failed.");
  }
});

onAuthStateChanged(auth, async (user) => {
  if (!user) {
    loginSection.classList.remove("hidden");
    dashboardSection.classList.add("hidden");
    return;
  }

  const email = (user.email || "").toLowerCase();
  if (email !== ADMIN_EMAIL || !user.emailVerified) {
    showLoginStatus("Unauthorized account. Verified admin Google account required.");
    loginSection.classList.remove("hidden");
    dashboardSection.classList.add("hidden");
    return;
  }

  const photo = sanitizeUrl(user.photoURL || "");
  const photoEl = document.getElementById("adminPhoto");
  photoEl.src = photo !== "#" ? photo : FALLBACK_AVATAR;
  photoEl.onerror = () => { photoEl.src = FALLBACK_AVATAR; };
  document.getElementById("adminName").textContent = user.displayName || "Admin";
  document.getElementById("adminEmail").textContent = user.email || "";

  loginSection.classList.add("hidden");
  dashboardSection.classList.remove("hidden");

  await loadAllAdminData();
});

async function loadAllAdminData() {
  try {
    const [usersSnap, logsSnap, fbSnap] = await Promise.all([
      getDocs(collection(db, "users")),
      getDocs(collection(db, "visit_logs")),
      getDocs(collection(db, "feedbacks"))
    ]);

    const users = [];
    usersSnap.forEach((d) => users.push({ id: d.id, ...d.data() }));
    state.users = users;

    const logs = [];
    logsSnap.forEach((d) => logs.push(normalizeVisitLog(d.id, d.data())));
    logs.sort((a, b) => (b.timestampMs || 0) - (a.timestampMs || 0));
    state.logs = logs;

    const feedbacks = [];
    fbSnap.forEach((d) => feedbacks.push({ id: d.id, ...d.data() }));
    feedbacks.sort((a, b) => Date.parse(b.timestamp || 0) - Date.parse(a.timestamp || 0));
    state.feedbacks = feedbacks;

    const purgedCount = await autoCleanupLogs();
    renderStats(purgedCount);
    renderUsers();
    renderAnalytics();
    renderFeedbacks();
  } catch (err) {
    console.error("Admin load error:", err);
  }
}

/**
 * Per-user Adaptive Cleanup Engine:
 * Groups logs by uid, classifies each user's cadence (90d heavy/regular vs 180d irregular),
 * and batch-deletes expired logs cleanly.
 */
async function autoCleanupLogs() {
  const user = auth.currentUser;
  if (!user || (user.email || "").toLowerCase() !== ADMIN_EMAIL) return 0;

  const byUser = new Map();
  for (const log of state.logs) {
    if (!log.uid) continue;
    if (!byUser.has(log.uid)) byUser.set(log.uid, []);
    byUser.get(log.uid).push(log);
  }

  const expiredIds = [];
  const remaining = [];
  const nowMs = Date.now();

  for (const [, userLogs] of byUser.entries()) {
    const classification = classifyUsagePattern(userLogs, nowMs);
    for (const log of userLogs) {
      if (isLogExpired(log, classification, nowMs)) {
        expiredIds.push(log.id);
      } else {
        remaining.push(log);
      }
    }
  }

  if (expiredIds.length > 0) {
    for (let i = 0; i < expiredIds.length; i += 400) {
      const batch = writeBatch(db);
      expiredIds.slice(i, i + 400).forEach((id) => {
        batch.delete(doc(db, "visit_logs", id));
      });
      await batch.commit();
    }
    remaining.sort((a, b) => (b.timestampMs || 0) - (a.timestampMs || 0));
    state.logs = remaining;
  }

  return expiredIds.length;
}

document.getElementById("runGlobalPurgeBtn")?.addEventListener("click", async () => {
  await loadAllAdminData();
});

function renderStats(purgedCount = 0) {
  const linkedCount = state.users.filter((u) => u.linked_accounts?.dpgnotes?.linked).length;
  document.getElementById("adminStatUsers").textContent = String(state.users.length);
  document.getElementById("adminStatLinked").textContent = String(linkedCount);
  document.getElementById("adminStatLogs").textContent = String(state.logs.length);
  document.getElementById("adminStatFeedbacks").textContent = String(state.feedbacks.length);
  if (purgedCount > 0) {
    document.getElementById("adminStatPurged").textContent = `Purged ${purgedCount} expired log(s)`;
  }
}

function renderUsers() {
  const tbody = document.getElementById("usersTable");
  tbody.innerHTML = "";
  const frag = document.createDocumentFragment();
  for (const u of state.users) {
    const tr = document.createElement("tr");
    const dpg = u.linked_accounts?.dpgnotes;
    const tier = u.usage_profile?.tier === "regular_heavy" ? "Heavy/Regular (90d)" : "Irregular (180d)";
    tr.innerHTML = `
      <td data-label="User ID"><code>${escapeHtml(String(u.user_id || "-"))}</code></td>
      <td data-label="Name">${escapeHtml(u.full_name || "-")}</td>
      <td data-label="Email">${escapeHtml(u.email || "-")}</td>
      <td data-label="WhatsApp">${escapeHtml(u.whatsapp || "-")}</td>
      <td data-label="DPGNotes Sync">${dpg?.linked ? `<span class="badge badge-success">${escapeHtml(dpg.email || "Linked")}</span>` : `<span class="badge badge-warning">No</span>`}</td>
      <td data-label="Usage Tier">${escapeHtml(tier)}</td>
    `;
    frag.appendChild(tr);
  }
  tbody.appendChild(frag);
}

function renderAnalytics() {
  const tbody = document.getElementById("analyticsTable");
  const filterQ = (document.getElementById("adminLogSearch")?.value || "").trim().toLowerCase();
  const rows = state.logs.filter((l) => {
    if (!filterQ) return true;
    return (
      (l.email || "").toLowerCase().includes(filterQ) ||
      (l.current.title || "").toLowerCase().includes(filterQ) ||
      (l.current.log_id || "").toLowerCase().includes(filterQ) ||
      (l.project || "").toLowerCase().includes(filterQ)
    );
  });

  tbody.innerHTML = "";
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="10" style="text-align:center; color:var(--text-muted);">No Analytics Found</td></tr>`;
    return;
  }

  const frag = document.createDocumentFragment();
  for (const log of rows.slice(0, 300)) {
    const tr = document.createElement("tr");
    const curUrl = sanitizeUrl(log.current.url || "");
    const prevUrl = sanitizeUrl(log.previous.url || "");
    const nextUrl = sanitizeUrl(log.next.url || "");
    const errCount = (log.diagnostics.console_errors || []).length;
    tr.innerHTML = `
      <td data-label="User"><strong>${escapeHtml(log.email || log.uid || "Unknown")}</strong><br><small style="color:var(--text-muted);">${escapeHtml(log.uid)}</small></td>
      <td data-label="Log ID"><code>${escapeHtml(log.current.log_id)}</code></td>
      <td data-label="Project / Page"><span class="badge badge-blue">${escapeHtml(log.project)}</span><br><a href="${escapeHtml(curUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.current.title)}</a></td>
      <td data-label="Device">${escapeHtml(log.diagnostics.device)}<br><small style="color:var(--text-muted);">${escapeHtml(log.diagnostics.platform)}</small></td>
      <td data-label="Previous">${prevUrl !== "#" ? `<a href="${escapeHtml(prevUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.previous.title || "Prev")}</a>` : "-"}</td>
      <td data-label="Next">${nextUrl !== "#" ? `<a href="${escapeHtml(nextUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(log.next.title || "Next")}</a>` : "-"}</td>
      <td data-label="Viewport">${escapeHtml(log.diagnostics.viewport)}</td>
      <td data-label="Load Time">${log.diagnostics.load_time !== null ? `${Number(log.diagnostics.load_time).toFixed(1)} ms` : "-"}</td>
      <td data-label="Errors">${errCount > 0 ? `<span class="badge badge-danger">${errCount}</span>` : `<span class="badge badge-success">Clean</span>`}</td>
      <td data-label="Timestamp">${escapeHtml(new Date(log.timestampMs).toLocaleString())}</td>
    `;
    frag.appendChild(tr);
  }
  tbody.appendChild(frag);
}

document.getElementById("adminLogSearch")?.addEventListener("input", renderAnalytics);

function renderFeedbacks() {
  const tbody = document.getElementById("feedbackTable");
  tbody.innerHTML = "";
  if (state.feedbacks.length === 0) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:var(--text-muted);">No Feedbacks Found</td></tr>`;
    return;
  }
  const frag = document.createDocumentFragment();
  for (const fb of state.feedbacks) {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td data-label="User">${escapeHtml(fb.email || fb.uid || "-")}</td>
      <td data-label="Project / Log ID"><span class="badge badge-blue">${escapeHtml(fb.project || "Site")}</span><br><code>${escapeHtml(fb.log_id || "-")}</code></td>
      <td data-label="Site Title">${escapeHtml(fb.title || "-")}</td>
      <td data-label="Category / Rating">${escapeHtml(fb.category || "General")} (${escapeHtml(String(fb.rating || "-"))}/5)</td>
      <td data-label="Feedback">${escapeHtml(fb.feedback || "-")}</td>
      <td data-label="Timestamp">${fb.timestamp ? escapeHtml(new Date(fb.timestamp).toLocaleString()) : "-"}</td>
    `;
    frag.appendChild(tr);
  }
  tbody.appendChild(frag);
}

document.getElementById("logoutBtn")?.addEventListener("click", async () => {
  await signOut(auth);
  window.location.reload();
});
