"use strict";

(() => {
  const { escapeHtml, mountShell, showToast, apiGet, apiPost, EVENT_LABELS } = MiniSIEM;

  const state = {
    data: null,
    typeFilter: "ALL",
    searchText: "",
    heatCell: null, // { type, bucketIdx, label }
    cppResult: null,
  };

  function renderHeatmap(data) {
    const wrap = document.getElementById("heatmap-wrap");
    const clearBtn = document.getElementById("btn-clear-heat");
    const hm = data.heatmap;

    clearBtn.classList.toggle("hidden", !state.heatCell);
    if (!hm || !hm.rows || hm.rows.length === 0) {
      wrap.innerHTML = '<div class="empty">Load an events CSV to view the 24-hour activity grid.</div>';
      return;
    }

    let maxVal = 1;
    for (const r of hm.rows) {
      for (const c of r.counts) if (c > maxVal) maxVal = c;
    }

    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    const heads = hm.buckets.map((b) => `<th>${escapeHtml(b)}</th>`).join("");
    const rows = hm.rows
      .map((r) => {
        const total = r.counts.reduce((a, b) => a + b, 0);
        const cells = r.counts
          .map((cnt, idx) => {
            const ratio = cnt === 0 ? 0 : cnt / maxVal;
            const alpha = cnt === 0 ? 0 : (0.10 + 0.72 * ratio).toFixed(2);
            const bg = cnt === 0
              ? "var(--surface-2)"
              : (isDark ? `rgba(148, 163, 184, ${alpha})` : `rgba(51, 65, 85, ${alpha})`);
            const fg = ratio > 0.48
              ? (isDark ? "#0f172a" : "#ffffff")
              : "var(--ink)";
            const sel = state.heatCell && state.heatCell.type === r.type && state.heatCell.bucketIdx === idx;
            return `
              <td>
                <button
                  class="heat-btn ${sel ? "selected" : ""}"
                  style="background:${bg}; color:${fg};"
                  data-h-type="${escapeHtml(r.type)}"
                  data-h-bucket="${idx}"
                  data-h-label="${escapeHtml(hm.buckets[idx])}"
                  type="button"
                  title="${cnt} ${r.type} event(s) during ${hm.buckets[idx]}"
                >${cnt}</button>
              </td>
            `;
          })
          .join("");
        return `<tr><th class="row-name">${escapeHtml(EVENT_LABELS[r.type] || r.type)}</th>${cells}<td class="mono hint" style="text-align:center; font-weight:700;">${total}</td></tr>`;
      })
      .join("");

    wrap.innerHTML = `
      <table class="heat-table">
        <thead><tr><th class="row-name">Event</th>${heads}<th>Total</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  }

  function renderTypePills(events) {
    const counts = { ALL: events.length, LOGIN_FAIL: 0, LOGIN_OK: 0, CONN: 0, PRIV_ESC: 0 };
    for (const e of events) if (e.valid && counts[e.type] !== undefined) counts[e.type]++;

    document.querySelectorAll("#type-pills .pill").forEach((pill) => {
      const t = pill.dataset.type;
      const label = t === "ALL" ? "All" : (EVENT_LABELS[t] || t);
      pill.textContent = `${label} (${counts[t] ?? 0})`;
      pill.classList.toggle("active", state.typeFilter === t);
    });
  }

  function renderTable(data) {
    const tbody = document.getElementById("events-tbody");
    const banner = document.getElementById("search-banner");
    const resetBtn = document.getElementById("btn-reset-filters");
    const showing = document.getElementById("showing-label");

    const all = data.events || [];
    renderTypePills(all);

    let list = all;
    const q = state.searchText.trim().toLowerCase();

    if (state.cppResult !== null) {
      banner.classList.remove("hidden");
      banner.textContent = `C++ CLI Exact Search: ${state.cppResult.summary}`;
      resetBtn.classList.remove("hidden");
      list = state.cppResult.matches.map((m, i) => ({ line: i + 1, valid: true, ...m }));
      showing.textContent = `Showing ${list.length} exact match(es)`;
    } else {
      if (state.heatCell) {
        const startH = state.heatCell.bucketIdx * 4;
        const endH = startH + 3;
        list = list.filter((e) => {
          if (!e.valid || e.type !== state.heatCell.type) return false;
          const h = parseInt(e.time.slice(0, 2), 10);
          return h >= startH && h <= endH;
        });
        banner.classList.remove("hidden");
        banner.textContent = `Grid filter active: ${EVENT_LABELS[state.heatCell.type] || state.heatCell.type} during ${state.heatCell.label}`;
      } else {
        banner.classList.add("hidden");
      }

      if (state.typeFilter !== "ALL") {
        list = list.filter((e) => e.type === state.typeFilter);
      }
      if (q) {
        list = list.filter((e) =>
          [e.time, e.ip, e.user, e.type, e.detail, e.raw || ""].some((v) => String(v).toLowerCase().includes(q))
        );
      }

      const hasAny = Boolean(q || state.typeFilter !== "ALL" || state.heatCell);
      resetBtn.classList.toggle("hidden", !hasAny);
      showing.textContent = `Showing ${list.length} of ${all.length} events`;
    }

    if (list.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty">No matching events found.</td></tr>';
      return;
    }

    tbody.innerHTML = list
      .map((e) => `
        <tr>
          <td class="mono hint">${e.line}</td>
          <td class="mono">${escapeHtml(e.time || "—")}</td>
          <td>${e.ip ? `<a href="/threats.html?ip=${encodeURIComponent(e.ip)}" class="ip-chip" style="text-decoration:none;">${escapeHtml(e.ip)}</a>` : "—"}</td>
          <td>${escapeHtml(e.user || "—")}</td>
          <td>
            <span class="sev-pill ${e.type === "PRIV_ESC" ? "CRITICAL" : e.type === "LOGIN_FAIL" ? "HIGH" : e.type === "CONN" ? "MEDIUM" : "LOW"}">
              ${escapeHtml(e.valid ? (EVENT_LABELS[e.type] || e.type) : "SKIPPED")}
            </span>
            <span class="mono hint" style="font-size:0.72rem; margin-left:4px;">${escapeHtml(e.valid ? e.type : "")}</span>
          </td>
          <td class="mono">${escapeHtml(e.valid ? e.detail : e.raw)}</td>
        </tr>
      `)
      .join("");
  }

  function applyData(data) {
    state.data = data;
    renderHeatmap(data);
    renderTable(data);
  }

  async function init() {
    mountShell("logs");
    const params = new URLSearchParams(window.location.search);
    if (params.get("q")) {
      state.searchText = params.get("q");
      document.getElementById("search-input").value = state.searchText;
    }
    try {
      const data = await apiGet("/api/state");
      applyData(data);
    } catch (err) {
      showToast(`Backend error: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    init();

    // Re-render heatmap shades if user toggles dark/light theme
    const themeBtn = document.getElementById("btn-theme");
    if (themeBtn) {
      themeBtn.addEventListener("click", () => {
        if (state.data) setTimeout(() => renderHeatmap(state.data), 20);
      });
    }

    document.getElementById("heatmap-wrap").addEventListener("click", (e) => {
      const btn = e.target.closest(".heat-btn");
      if (!btn || !state.data) return;
      state.cppResult = null;
      const next = {
        type: btn.dataset.hType,
        bucketIdx: Number(btn.dataset.hBucket),
        label: btn.dataset.hLabel,
      };
      const same = state.heatCell && state.heatCell.type === next.type && state.heatCell.bucketIdx === next.bucketIdx;
      state.heatCell = same ? null : next;
      renderHeatmap(state.data);
      renderTable(state.data);
    });

    document.getElementById("btn-clear-heat").addEventListener("click", () => {
      state.heatCell = null;
      if (state.data) {
        renderHeatmap(state.data);
        renderTable(state.data);
      }
    });

    document.getElementById("type-pills").addEventListener("click", (e) => {
      const btn = e.target.closest(".pill");
      if (!btn || !state.data) return;
      state.cppResult = null;
      state.typeFilter = btn.dataset.type;
      renderTable(state.data);
    });

    document.getElementById("search-input").addEventListener("input", (e) => {
      state.cppResult = null;
      state.searchText = e.target.value;
      if (state.data) renderTable(state.data);
    });

    document.getElementById("btn-cpp-search").addEventListener("click", async () => {
      const q = document.getElementById("search-input").value.trim();
      if (!q) {
        showToast("Enter an exact IP or username first.");
        return;
      }
      try {
        state.cppResult = await apiPost("/api/search", { query: q });
        if (state.data) renderTable(state.data);
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("btn-reset-filters").addEventListener("click", () => {
      state.cppResult = null;
      state.heatCell = null;
      state.typeFilter = "ALL";
      state.searchText = "";
      document.getElementById("search-input").value = "";
      if (state.data) applyData(state.data);
    });

    document.getElementById("btn-toggle-sim").addEventListener("click", () => {
      document.getElementById("sim-box").classList.toggle("hidden");
    });

    document.querySelectorAll("[data-sim-preset]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const k = btn.dataset.simPreset;
        if (k === "fail") {
          document.getElementById("ev-time").value = "23:56:10";
          document.getElementById("ev-ip").value = "203.0.113.55";
          document.getElementById("ev-user").value = "admin";
          document.getElementById("ev-type").value = "LOGIN_FAIL";
          document.getElementById("ev-detail").value = "22";
        } else if (k === "conn") {
          document.getElementById("ev-time").value = "23:56:20";
          document.getElementById("ev-ip").value = "198.51.100.4";
          document.getElementById("ev-user").value = "-";
          document.getElementById("ev-type").value = "CONN";
          document.getElementById("ev-detail").value = "8080";
        } else if (k === "priv") {
          document.getElementById("ev-time").value = "23:56:30";
          document.getElementById("ev-ip").value = "10.0.0.15";
          document.getElementById("ev-user").value = "tariq";
          document.getElementById("ev-type").value = "PRIV_ESC";
          document.getElementById("ev-detail").value = "0";
        } else if (k === "ok") {
          document.getElementById("ev-time").value = "23:56:40";
          document.getElementById("ev-ip").value = "10.0.0.5";
          document.getElementById("ev-user").value = "sara";
          document.getElementById("ev-type").value = "LOGIN_OK";
          document.getElementById("ev-detail").value = "443";
        }
      });
    });

    document.getElementById("sim-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const event = {
          time: document.getElementById("ev-time").value.trim(),
          ip: document.getElementById("ev-ip").value.trim(),
          user: document.getElementById("ev-user").value.trim() || "-",
          type: document.getElementById("ev-type").value,
          detail: document.getElementById("ev-detail").value.trim() || "0",
        };
        const data = await apiPost("/api/events/add", { event });
        state.cppResult = null;
        applyData(data);
        showToast("Event added & re-scanned via C++ engine.");
      } catch (err) {
        showToast(err.message, "error");
      }
    });
  });
})();
