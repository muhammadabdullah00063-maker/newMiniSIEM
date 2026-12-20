"use strict";

(() => {
  const { escapeHtml, mountShell, showToast, apiGet, apiPost, RULE_INFO, EVENT_LABELS, SEVERITY_POINTS } = MiniSIEM;

  const state = {
    data: null,
    sevFilter: "ALL",
    selectedIp: null,
  };

  function renderSevPills(alerts) {
    const counts = { ALL: alerts.length, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
    for (const a of alerts) {
      if (counts[a.severity] !== undefined) counts[a.severity]++;
    }
    document.querySelectorAll("#sev-pills .pill").forEach((pill) => {
      const s = pill.dataset.sev;
      const label = s === "ALL" ? "All" : s[0] + s.slice(1).toLowerCase();
      pill.textContent = `${label} (${counts[s] ?? 0})`;
      pill.classList.toggle("active", state.sevFilter === s);
    });
  }

  function renderAlerts(data) {
    const listEl = document.getElementById("alerts-list");
    const all = data.alerts || [];
    renderSevPills(all);

    const filtered = state.sevFilter === "ALL" ? all : all.filter((a) => a.severity === state.sevFilter);
    if (all.length === 0) {
      listEl.innerHTML = '<div class="empty">No threats detected for the active log and rules.</div>';
      return;
    }
    if (filtered.length === 0) {
      listEl.innerHTML = `<div class="empty">No ${escapeHtml(state.sevFilter)} alerts found.</div>`;
      return;
    }

    listEl.innerHTML = filtered
      .map((a) => {
        const info = RULE_INFO[a.rule] || { title: a.rule, plain: "" };
        const isSel = state.selectedIp === a.ip;
        return `
          <button class="alert-card sev-${escapeHtml(a.severity)} ${isSel ? "selected" : ""}" data-pick-ip="${escapeHtml(a.ip)}" type="button">
            <div class="alert-row">
              <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                <span class="sev-pill ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
                <strong style="font-size:0.92rem;">${escapeHtml(info.title)}</strong>
                <span class="mono" style="font-size:0.74rem; color:var(--muted);">${escapeHtml(a.time)}</span>
              </div>
              <span class="ip-chip">${escapeHtml(a.ip)}</span>
            </div>
            <div style="font-size:0.84rem; font-weight:600;">${escapeHtml(a.reason)} <span class="hint">· user: <strong>${escapeHtml(a.user)}</strong></span></div>
            <div class="hint" style="margin-top:3px;">${escapeHtml(info.plain)}</div>
          </button>
        `;
      })
      .join("");
  }

  function renderRisk(data) {
    const tbody = document.getElementById("risk-tbody");
    const rows = (data.risk && data.risk.rows) || [];
    if (rows.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty">No suspect IPs flagged.</td></tr>';
    } else {
      tbody.innerHTML = rows
        .map((r) => {
          const pct = Math.min(100, Math.round((r.score / 15) * 100));
          const isSel = state.selectedIp === r.ip;
          return `
            <tr class="clickable" data-pick-ip="${escapeHtml(r.ip)}" style="${isSel ? "background:var(--surface-hover);" : ""}">
              <td><span class="ip-chip">${escapeHtml(r.ip)}</span></td>
              <td>${r.alerts}</td>
              <td>
                <div style="display:flex; align-items:center; gap:8px;">
                  <strong>${r.score}</strong>
                  <div class="meter" title="${r.score} pts (10+ blocks)">
                    <div class="meter-fill ${r.blocked ? "blocked" : ""}" style="width:${pct}%"></div>
                  </div>
                </div>
              </td>
              <td>
                <span class="status-badge ${r.blocked ? "blocked" : "monitored"}">
                  ${r.blocked ? '<span class="dot-alert" style="background:currentColor;"></span> BLOCKED' : "Monitoring"}
                </span>
              </td>
            </tr>
          `;
        })
        .join("");
    }

    document.getElementById("blocklist-note").textContent = (data.risk && data.risk.message) || "";
    const chips = document.getElementById("blocklist-chips");
    const bl = data.blocklist || [];
    chips.innerHTML = bl.length
      ? bl.map((ip) => `<button class="ip-chip is-blocked" data-pick-ip="${escapeHtml(ip)}" type="button">${escapeHtml(ip)}</button>`).join("")
      : '<span class="hint">Blocklist is currently empty.</span>';
  }

  function renderDossier(data) {
    const ip = state.selectedIp;
    const ipEl = document.getElementById("dossier-ip");
    const subEl = document.getElementById("dossier-sub");
    const statusEl = document.getElementById("dossier-status");
    const bodyEl = document.getElementById("dossier-body");

    if (!ip) {
      ipEl.textContent = "Select an IP";
      subEl.textContent = "Click any alert or IP row to inspect its timeline and score breakdown.";
      statusEl.classList.add("hidden");
      bodyEl.innerHTML = '<div class="empty">No IP selected yet.</div>';
      return;
    }

    const alerts = (data.alerts || []).filter((a) => a.ip === ip);
    const events = (data.events || []).filter((e) => e.ip === ip);
    const riskRow = ((data.risk && data.risk.rows) || []).find((r) => r.ip === ip);
    const isBlocked = Boolean(riskRow ? riskRow.blocked : (data.blocklist || []).includes(ip));
    const score = riskRow ? riskRow.score : 0;

    ipEl.textContent = ip;
    subEl.textContent = `${events.length} logged event(s) · ${alerts.length} alert(s) · ${score} risk pt(s)`;
    statusEl.classList.remove("hidden");
    statusEl.className = `status-badge ${isBlocked ? "blocked" : "monitored"}`;
    statusEl.textContent = isBlocked ? "BLOCKED" : (riskRow ? "Monitoring" : "Clean");

    const math = alerts.map((a) => `${a.rule} (+${SEVERITY_POINTS[a.severity] || 0})`).join(" + ");
    const topRule = alerts[0] ? RULE_INFO[alerts[0].rule] : null;
    const advice = isBlocked
      ? "Blocked automatically (score ≥ 10). Review affected users and reset credentials if needed."
      : (topRule ? topRule.action : "No threats triggered for this IP.");

    bodyEl.innerHTML = `
      <div class="dossier-box" style="margin-top:4px;">
        <div style="font-size:0.84rem;">
          <strong>Why it was flagged:</strong> ${escapeHtml(advice)}
        </div>
        ${math ? `<div class="hint mono" style="margin-top:5px;">Score math: ${escapeHtml(math)} = ${score} pts</div>` : ""}

        <div class="timeline-mini">
          ${events.length
            ? events.map((e) => `
              <div class="tl-item">
                <span class="mono">${escapeHtml(e.time)}</span>
                <strong>${escapeHtml(EVENT_LABELS[e.type] || e.type)}</strong>
                <span>user: ${escapeHtml(e.user)}</span>
                <span class="mono hint">port/detail ${escapeHtml(e.detail)}</span>
              </div>
            `).join("")
            : '<div class="hint">No events found for this IP.</div>'}
        </div>

        <div style="margin-top:12px; display:flex; justify-content:flex-end;">
          <a href="/logs.html?q=${encodeURIComponent(ip)}" class="btn btn-sm">Open in Log Explorer &rarr;</a>
        </div>
      </div>
    `;
  }

  function renderAll(data) {
    state.data = data;
    if (!state.selectedIp) {
      const rows = (data.risk && data.risk.rows) || [];
      if (rows.length > 0) state.selectedIp = rows[0].ip;
      else if ((data.alerts || []).length > 0) state.selectedIp = data.alerts[0].ip;
    }
    renderAlerts(data);
    renderRisk(data);
    renderDossier(data);
  }

  async function init() {
    mountShell("threats");
    const params = new URLSearchParams(window.location.search);
    if (params.get("ip")) {
      state.selectedIp = params.get("ip");
    }
    try {
      const data = await apiGet("/api/state");
      renderAll(data);
    } catch (err) {
      showToast(`Backend error: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    init();

    document.getElementById("btn-rescan").addEventListener("click", async () => {
      try {
        const data = await apiPost("/api/run");
        renderAll(data);
        showToast("Re-scanned logs cleanly.");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("sev-pills").addEventListener("click", (e) => {
      const btn = e.target.closest(".pill");
      if (!btn || !state.data) return;
      state.sevFilter = btn.dataset.sev;
      renderAlerts(state.data);
    });

    document.body.addEventListener("click", (e) => {
      const target = e.target.closest("[data-pick-ip]");
      if (!target || !state.data) return;
      state.selectedIp = target.dataset.pickIp;
      renderAlerts(state.data);
      renderRisk(state.data);
      renderDossier(state.data);
    });
  });
})();
