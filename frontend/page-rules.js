"use strict";

(() => {
  const { escapeHtml, mountShell, showToast, apiGet, apiPost, RULE_INFO, SEVERITY_POINTS } = MiniSIEM;

  const PRESETS = {
    balanced: [
      { name: "BRUTE_FORCE", p1: 3, p2: 60, severity: "HIGH" },
      { name: "TAKEOVER", p1: 3, p2: 60, severity: "CRITICAL" },
      { name: "PORT_SCAN", p1: 5, p2: 10, severity: "MEDIUM" },
      { name: "OFF_HOURS", p1: 0, p2: 5, severity: "LOW" },
    ],
    strict: [
      { name: "BRUTE_FORCE", p1: 2, p2: 120, severity: "HIGH" },
      { name: "TAKEOVER", p1: 2, p2: 120, severity: "CRITICAL" },
      { name: "PORT_SCAN", p1: 3, p2: 30, severity: "HIGH" },
      { name: "OFF_HOURS", p1: 0, p2: 6, severity: "MEDIUM" },
    ],
    relaxed: [
      { name: "BRUTE_FORCE", p1: 5, p2: 45, severity: "MEDIUM" },
      { name: "TAKEOVER", p1: 4, p2: 60, severity: "CRITICAL" },
      { name: "PORT_SCAN", p1: 6, p2: 10, severity: "LOW" },
      { name: "OFF_HOURS", p1: 1, p2: 4, severity: "LOW" },
    ],
  };

  const state = {
    data: null,
    draftRules: [],
    dirty: false,
  };

  function updateResultPill() {
    const el = document.getElementById("rules-result-pill");
    if (!state.data) return;
    const alerts = (state.data.alerts || []).length;
    const blocked = (state.data.blocklist || []).length;
    if (state.dirty) {
      el.innerHTML = '<strong>Unsaved changes</strong> · Click "Save &amp; Re-Scan" to see new alerts';
    } else {
      el.innerHTML = `Active file: <strong>${escapeHtml(state.data.rules_file || "rules.txt")}</strong> · ${alerts} alert(s), ${blocked} blocked`;
    }
  }

  function renderRules() {
    const grid = document.getElementById("rules-grid");
    updateResultPill();

    if (state.draftRules.length === 0) {
      grid.innerHTML = '<div class="card empty" style="grid-column:1/-1;">No rules yet. Click "+ Add Rule" or pick a preset above.</div>';
      return;
    }

    grid.innerHTML = state.draftRules
      .map((r, idx) => {
        const info = RULE_INFO[r.name] || {
          title: r.name,
          tagline: "Custom rule",
          labels: ["Param 1", "Param 2"],
          ranges: [{ min: 0, max: 100 }, { min: 0, max: 300 }],
          describe: (a, b) => `Parameters: ${a}, ${b}`,
        };
        const r1 = info.ranges[0];
        const r2 = info.ranges[1];
        const pts = SEVERITY_POINTS[r.severity] || 0;

        return `
          <div class="rule-card" data-idx="${idx}">
            <div class="rule-card-head">
              <div>
                <h2 class="rule-title">${escapeHtml(info.title)}</h2>
                <div class="hint">${escapeHtml(info.tagline)}</div>
              </div>
              <div style="display:flex; align-items:center; gap:6px;">
                <span class="sev-pill ${escapeHtml(r.severity)}">${escapeHtml(r.severity)} (+${pts})</span>
                <button class="btn btn-xs btn-ghost btn-del" type="button" title="Remove rule">&times;</button>
              </div>
            </div>

            <div class="rule-sentence">${info.describe(r.p1, r.p2)}</div>

            <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
              <div class="field-group">
                <label>Rule Type</label>
                <select class="r-input" data-field="name">
                  ${["BRUTE_FORCE", "TAKEOVER", "PORT_SCAN", "OFF_HOURS"]
                    .map((n) => `<option value="${n}" ${r.name === n ? "selected" : ""}>${n}</option>`)
                    .join("")}
                </select>
              </div>
              <div class="field-group">
                <label>Severity</label>
                <select class="r-input" data-field="severity">
                  ${["LOW", "MEDIUM", "HIGH", "CRITICAL"]
                    .map((s) => `<option value="${s}" ${r.severity === s ? "selected" : ""}>${s} (+${SEVERITY_POINTS[s]} pts)</option>`)
                    .join("")}
                </select>
              </div>
            </div>

            <div class="field-group">
              <label>${escapeHtml(info.labels[0])}</label>
              <div class="slider-row">
                <input class="r-slider" data-field="p1" type="range" min="${r1.min}" max="${r1.max}" value="${Number(r.p1)}" />
                <input class="r-input mono" data-field="p1" type="number" min="0" value="${Number(r.p1)}" />
              </div>
            </div>

            <div class="field-group">
              <label>${escapeHtml(info.labels[1])}</label>
              <div class="slider-row">
                <input class="r-slider" data-field="p2" type="range" min="${r2.min}" max="${r2.max}" value="${Number(r.p2)}" />
                <input class="r-input mono" data-field="p2" type="number" min="0" value="${Number(r.p2)}" />
              </div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function applyData(data) {
    state.data = data;
    state.draftRules = (data.rules || [])
      .filter((r) => r.valid)
      .map((r) => ({ name: r.name, p1: r.p1, p2: r.p2, severity: r.severity }));
    state.dirty = false;
    renderRules();
  }

  async function init() {
    mountShell("rules");
    try {
      const data = await apiGet("/api/state");
      applyData(data);
    } catch (err) {
      showToast(`Backend error: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    init();

    document.querySelectorAll("[data-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const list = PRESETS[btn.dataset.preset];
        if (!list) return;
        state.draftRules = list.map((r) => ({ ...r }));
        state.dirty = true;
        renderRules();
        showToast(`Loaded "${btn.textContent}" preset — click Save & Re-Scan to apply.`);
      });
    });

    document.getElementById("btn-add-rule").addEventListener("click", () => {
      state.draftRules.push({ name: "BRUTE_FORCE", p1: 3, p2: 60, severity: "HIGH" });
      state.dirty = true;
      renderRules();
    });

    document.getElementById("rules-grid").addEventListener("input", (e) => {
      const card = e.target.closest(".rule-card");
      if (!card) return;
      const idx = Number(card.dataset.idx);
      const field = e.target.dataset.field;
      if (!field || !state.draftRules[idx]) return;

      const val = field === "p1" || field === "p2" ? Number(e.target.value) : e.target.value;
      state.draftRules[idx][field] = val;
      state.dirty = true;

      if (field === "name" || field === "severity") {
        renderRules();
      } else {
        // Keep slider and number input synced smoothly without losing drag focus
        card.querySelectorAll(`[data-field="${field}"]`).forEach((inp) => {
          if (inp !== e.target) inp.value = val;
        });
        const r = state.draftRules[idx];
        const info = RULE_INFO[r.name];
        const sentenceEl = card.querySelector(".rule-sentence");
        if (info && sentenceEl) sentenceEl.innerHTML = info.describe(r.p1, r.p2);
        updateResultPill();
      }
    });

    document.getElementById("rules-grid").addEventListener("click", (e) => {
      const del = e.target.closest(".btn-del");
      if (!del) return;
      const idx = Number(del.closest(".rule-card").dataset.idx);
      state.draftRules.splice(idx, 1);
      state.dirty = true;
      renderRules();
    });

    document.getElementById("btn-save-rules").addEventListener("click", async () => {
      try {
        const data = await apiPost("/api/rules/save", {
          rules_file: state.data ? state.data.rules_file : "rules.txt",
          rules: state.draftRules,
        });
        applyData(data);
        const alerts = (data.alerts || []).length;
        const blocked = (data.blocklist || []).length;
        showToast(`Rules saved! Found ${alerts} alert(s) and ${blocked} blocked IP(s).`);
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
})();
