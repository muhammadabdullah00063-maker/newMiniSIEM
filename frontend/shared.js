"use strict";

const MiniSIEM = (() => {
  const RULE_INFO = {
    BRUTE_FORCE: {
      title: "Brute Force Guard",
      tagline: "Catches rapid wrong-password guessing",
      labels: ["Failed logins (n)", "Time window (sec)"],
      ranges: [{ min: 1, max: 15 }, { min: 10, max: 300 }],
      describe: (p1, p2) => `Alert if one IP fails <strong>${p1}</strong> login(s) within <strong>${p2}s</strong>.`,
      plain: "Someone or a bot is repeatedly guessing passwords against an account.",
      action: "Watch for follow-up logins or block the IP if attempts continue.",
    },
    TAKEOVER: {
      title: "Account Takeover",
      tagline: "Catches wrong guesses followed by a break-in",
      labels: ["Failed logins before success (n)", "Time window (sec)"],
      ranges: [{ min: 1, max: 15 }, { min: 10, max: 300 }],
      describe: (p1, p2) => `Alert if <strong>${p1}</strong> failed login(s) are followed by a success within <strong>${p2}s</strong>.`,
      plain: "Password guessing actually succeeded — strong sign an account was compromised.",
      action: "Reset the user's password immediately and verify the IP is blocked.",
    },
    PORT_SCAN: {
      title: "Port Scan Radar",
      tagline: "Catches attackers knocking on many ports",
      labels: ["Distinct ports (n)", "Time window (sec)"],
      ranges: [{ min: 2, max: 20 }, { min: 5, max: 120 }],
      describe: (p1, p2) => `Alert if one IP connects to <strong>${p1}</strong> different ports within <strong>${p2}s</strong>.`,
      plain: "An IP is probing multiple ports rapidly to map running services.",
      action: "Monitor this IP for follow-up login attempts or block scanning traffic.",
    },
    OFF_HOURS: {
      title: "Night Watch (Off-Hours)",
      tagline: "Flags logins during late-night hours",
      labels: ["Start hour (0-23)", "End hour (0-24)"],
      ranges: [{ min: 0, max: 23 }, { min: 0, max: 24 }],
      describe: (p1, p2) => `Alert on a successful login between <strong>${String(p1).padStart(2, "0")}:00</strong> and <strong>${String(p2).padStart(2, "0")}:00</strong>.`,
      plain: "Someone signed in during quiet night hours when normal staff are usually offline.",
      action: "Confirm whether this was scheduled maintenance or an automated service account.",
    },
  };

  const EVENT_LABELS = {
    LOGIN_FAIL: "Failed Login",
    LOGIN_OK: "Sign-In OK",
    CONN: "Port Connect",
    PRIV_ESC: "Admin Action",
  };

  const SEVERITY_POINTS = {
    CRITICAL: 10,
    HIGH: 5,
    MEDIUM: 3,
    LOW: 1,
  };

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function applyTheme(theme) {
    const isDark = theme === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    const btn = document.getElementById("btn-theme");
    if (btn) {
      btn.textContent = isDark ? "Switch to Light" : "Switch to Dark";
    }
    try {
      localStorage.setItem("minisiem_theme", theme);
    } catch {
      // Ignore storage error
    }
  }

  function initTheme() {
    let saved = "light";
    try {
      saved = localStorage.getItem("minisiem_theme") || "light";
    } catch {
      saved = "light";
    }
    applyTheme(saved);
  }

  function mountShell(activePage) {
    const navItems = [
      { id: "overview", href: "/index.html", label: "Overview", badgeId: null, icon: '<path d="M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-6 0a1 1 0 001-1v-4a1 1 0 011-1h2a1 1 0 011 1v4a1 1 0 001 1m-6 0h6"/>' },
      { id: "threats", href: "/threats.html", label: "Threats & IPs", badgeId: "nav-alerts-count", icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>' },
      { id: "logs", href: "/logs.html", label: "Log Explorer", badgeId: "nav-events-count", icon: '<path d="M4 6h16M4 12h16M4 18h10"/>' },
      { id: "rules", href: "/rules.html", label: "Rules Studio", badgeId: "nav-rules-count", icon: '<path d="M12 6V4m0 2a2 2 0 100 4m0-4a2 2 0 110 4m-6 8a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4m6 6v10m6-2a2 2 0 100-4m0 4a2 2 0 110-4m0 4v2m0-6V4"/>' },
      { id: "report", href: "/report.html", label: "Report & CLI", badgeId: null, icon: '<path d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z"/>' },
    ];

    const sidebar = document.getElementById("app-sidebar");
    if (!sidebar) return;

    sidebar.innerHTML = `
      <div>
        <a href="/index.html" class="brand">
          <div class="brand-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <path d="M9 12l2 2 4-4"/>
            </svg>
          </div>
          <div>
            <span class="brand-name">Mini SIEM</span>
            <span class="brand-tag">Security Log Studio</span>
          </div>
        </a>

        <nav class="nav-list" aria-label="Pages">
          <div class="nav-label">Workspace</div>
          ${navItems
            .map((item) => `
              <a class="nav-link ${item.id === activePage ? "active" : ""}" href="${item.href}">
                <span class="nav-link-left">
                  <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${item.icon}</svg>
                  <span>${item.label}</span>
                </span>
                ${item.badgeId ? `<span class="nav-count" id="${item.badgeId}">-</span>` : ""}
              </a>
            `)
            .join("")}
        </nav>
      </div>

      <div class="sidebar-foot">
        <div class="engine-status" id="engine-status">
          <span class="pulse-dot"></span>
          <span id="engine-status-text">C++ Engine Ready</span>
        </div>
        <button id="btn-theme" class="btn btn-sm" type="button">Switch to Dark</button>
      </div>
    `;

    initTheme();
    document.getElementById("btn-theme").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme") || "light";
      applyTheme(cur === "dark" ? "light" : "dark");
    });
  }

  function updateNavCounts(data) {
    if (!data) return;
    const al = document.getElementById("nav-alerts-count");
    const ev = document.getElementById("nav-events-count");
    const ru = document.getElementById("nav-rules-count");
    const alertCount = (data.alerts || []).length;
    if (al) {
      al.textContent = alertCount;
      al.classList.toggle("alert-num", alertCount > 0);
    }
    if (ev) ev.textContent = data.load_events ? data.load_events.loaded : 0;
    if (ru) ru.textContent = data.load_rules ? data.load_rules.loaded : 0;
  }

  function setBusy(busy, label = "Running C++ Engine...") {
    const box = document.getElementById("engine-status");
    const txt = document.getElementById("engine-status-text");
    if (box) box.classList.toggle("busy", busy);
    if (txt) txt.textContent = busy ? label : "C++ Engine Ready";
  }

  let toastTimer = null;
  function showToast(msg, kind = "info") {
    const el = document.getElementById("toast");
    if (!el) return;
    el.innerHTML = `<span>${escapeHtml(msg)}</span>`;
    el.className = `toast ${kind === "error" ? "error" : ""}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  async function apiGet(url) {
    setBusy(true, "Syncing...");
    try {
      const res = await fetch(url);
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      updateNavCounts(json);
      return json;
    } finally {
      setBusy(false);
    }
  }

  async function apiPost(url, body = {}) {
    setBusy(true, "Scanning...");
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      updateNavCounts(json);
      return json;
    } finally {
      setBusy(false);
    }
  }

  function animateNumber(el, target) {
    if (!el) return;
    const end = Number(target) || 0;
    const start = Number(el.dataset.val || 0);
    el.dataset.val = String(end);
    if (start === end) {
      el.textContent = String(end);
      return;
    }
    const duration = 360;
    const t0 = performance.now();
    function tick(now) {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      el.textContent = String(Math.round(start + (end - start) * eased));
      if (p < 1) requestAnimationFrame(tick);
    }
    requestAnimationFrame(tick);
  }

  return {
    RULE_INFO,
    EVENT_LABELS,
    SEVERITY_POINTS,
    escapeHtml,
    mountShell,
    updateNavCounts,
    showToast,
    apiGet,
    apiPost,
    animateNumber,
  };
})();

// ---- Live mode: auto-refresh the dashboard every 5 seconds (toggle button, bottom-right) ----
(() => {
  if (MiniSIEM.IS_STATIC_DEMO) return;
  const q = new URLSearchParams(location.search).get("live");
  try { if (q !== null) localStorage.setItem("minisiem_live", q === "1" ? "1" : "0"); } catch {}
  if (q !== null) history.replaceState(null, "", location.pathname);
  const isOn = () => { try { return localStorage.getItem("minisiem_live") === "1"; } catch { return false; } };

  window.addEventListener("DOMContentLoaded", () => {
    const btn = document.createElement("button");
    btn.className = "btn btn-sm";
    btn.type = "button";
    btn.style.cssText = "position:fixed;right:16px;bottom:16px;z-index:50";
    const paint = () => { btn.textContent = isOn() ? "\u25CF Live: ON (5s)" : "\u25CB Live: OFF"; };
    btn.addEventListener("click", () => {
      try { localStorage.setItem("minisiem_live", isOn() ? "0" : "1"); } catch {}
      paint();
    });
    paint();
    document.body.appendChild(btn);
  });

  setInterval(() => {
    if (!isOn() || document.hidden) return;
    const el = document.activeElement;
    if (el && /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)) return;
    location.reload();
  }, 5000);
})();
