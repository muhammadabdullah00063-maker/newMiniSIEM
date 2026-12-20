"use strict";

(() => {
  const { escapeHtml, mountShell, showToast, apiGet, apiPost, animateNumber, RULE_INFO, EVENT_LABELS } = MiniSIEM;

  const state = {
    data: null,
    replayItems: [],
    replayIdx: 0,
    playTimer: null,
  };

  function renderPulse(data) {
    const alerts = data.alerts || [];
    const blocked = data.blocklist || [];
    const evLoaded = data.load_events ? data.load_events.loaded : 0;
    const ruLoaded = data.load_rules ? data.load_rules.loaded : 0;

    animateNumber(document.getElementById("pulse-gauge-num"), alerts.length);
    const arc = document.getElementById("pulse-gauge-arc");
    const maxRef = Math.max(12, alerts.length);
    const ratio = Math.min(1, alerts.length / maxRef);
    arc.style.strokeDashoffset = String(Math.round(289 * (1 - ratio)));

    const dot = document.getElementById("pulse-dot");
    const tag = document.getElementById("pulse-tag");
    const tagText = document.getElementById("pulse-tag-text");
    const title = document.getElementById("pulse-title");
    const desc = document.getElementById("pulse-desc");

    if (alerts.length === 0) {
      arc.classList.add("is-safe");
      if (tag) tag.classList.remove("is-alert");
      dot.className = "dot-ok";
      tagText.textContent = "All Clear";
      title.textContent = "No threats detected";
      desc.textContent = `Scanned ${evLoaded} events with ${ruLoaded} active rules. Everything looks normal.`;
    } else if (blocked.length > 0) {
      arc.classList.remove("is-safe");
      if (tag) tag.classList.add("is-alert");
      dot.className = "dot-alert";
      tagText.textContent = "Action Recommended";
      title.textContent = `${blocked.length} IP${blocked.length > 1 ? "s" : ""} auto-blocked · ${alerts.length} alert${alerts.length > 1 ? "s" : ""}`;
      desc.textContent = `High-risk activity pushed ${blocked.join(", ")} past the 10-point block threshold.`;
    } else {
      arc.classList.remove("is-safe");
      if (tag) tag.classList.add("is-alert");
      dot.className = "dot-alert";
      tagText.textContent = "Monitoring";
      title.textContent = `${alerts.length} alert${alerts.length > 1 ? "s" : ""} under review`;
      desc.textContent = "No IP has reached 10+ risk points yet, but suspicious activity was flagged.";
    }
  }

  function renderSources(data) {
    const evSelect = document.getElementById("select-events");
    const ruSelect = document.getElementById("select-rules");

    evSelect.innerHTML = data.files.event_files
      .map((f) => `<option value="${escapeHtml(f)}" ${f === data.events_file ? "selected" : ""}>${escapeHtml(f)}</option>`)
      .join("") || '<option value="">No .csv files</option>';

    ruSelect.innerHTML = data.files.rule_files
      .map((f) => `<option value="${escapeHtml(f)}" ${f === data.rules_file ? "selected" : ""}>${escapeHtml(f)}</option>`)
      .join("") || '<option value="">No .txt files</option>';

    document.getElementById("events-hint").textContent = data.load_events
      ? data.load_events.message
      : "Pick a CSV log file.";
    document.getElementById("rules-hint").textContent = data.load_rules
      ? data.load_rules.message.split("\n").pop()
      : "Pick a rules file.";
  }

  function renderStoryboard(data) {
    const evLoaded = data.load_events ? data.load_events.loaded : 0;
    const alerts = data.alerts || [];
    const blocked = data.blocklist || [];

    animateNumber(document.getElementById("story-events"), evLoaded);
    animateNumber(document.getElementById("story-alerts"), alerts.length);
    animateNumber(document.getElementById("story-blocked"), blocked.length);

    const crit = alerts.filter((a) => a.severity === "CRITICAL").length;
    const high = alerts.filter((a) => a.severity === "HIGH").length;
    const med = alerts.filter((a) => a.severity === "MEDIUM").length;
    const low = alerts.filter((a) => a.severity === "LOW").length;

    const parts = [];
    if (crit) parts.push(`${crit} Critical`);
    if (high) parts.push(`${high} High`);
    if (med) parts.push(`${med} Medium`);
    if (low) parts.push(`${low} Low`);

    document.getElementById("story-events-sub").textContent = `From ${data.events_file || "none"} (${data.load_events ? data.load_events.skipped : 0} skipped).`;
    document.getElementById("story-alerts-sub").textContent = parts.length ? parts.join(" · ") : "No rule matches yet.";
    document.getElementById("story-blocked-sub").textContent = blocked.length ? blocked.join(", ") : "No IPs reached 10+ risk points.";
  }

  function explainEvent(ev, ipAlerts) {
    const matchingAlert = ipAlerts.find((a) => a.time === ev.time);
    if (ev.type === "LOGIN_FAIL") {
      return "Failed login attempt — wrong password or invalid credential.";
    }
    if (ev.type === "LOGIN_OK") {
      if (matchingAlert) {
        const info = RULE_INFO[matchingAlert.rule];
        return `Successful login! Triggered ${info ? info.title : matchingAlert.rule} (${matchingAlert.severity}).`;
      }
      return `User "${ev.user}" signed in successfully on port ${ev.detail}.`;
    }
    if (ev.type === "PRIV_ESC") {
      return `User "${ev.user}" elevated to admin/root privileges right after logging in!`;
    }
    if (ev.type === "CONN") {
      return `Network connection probe to port ${ev.detail}.`;
    }
    return "Logged security event.";
  }

  function buildReplay(data) {
    const riskRows = (data.risk && data.risk.rows) || [];
    const alerts = data.alerts || [];
    const events = (data.events || []).filter((e) => e.valid);

    let focusIp = "";
    if (riskRows.length > 0) {
      const sorted = [...riskRows].sort((a, b) => b.score - a.score);
      focusIp = sorted[0].ip;
    } else if (alerts.length > 0) {
      focusIp = alerts[0].ip;
    } else if (events.length > 0) {
      focusIp = events[0].ip;
    }

    const titleEl = document.getElementById("replay-title");
    const subEl = document.getElementById("replay-sub");

    if (!focusIp) {
      state.replayItems = [];
      titleEl.textContent = "Attack Story Replay";
      subEl.textContent = "Load an event log to step through incidents.";
      renderReplayStep();
      return;
    }

    const ipEvents = events.filter((e) => e.ip === focusIp).slice(0, 6);
    const ipAlerts = alerts.filter((a) => a.ip === focusIp);
    const riskRow = riskRows.find((r) => r.ip === focusIp);

    titleEl.textContent = `Incident Replay: ${focusIp}`;
    subEl.textContent = riskRow
      ? `Following the top suspect IP (${riskRow.score} risk pts · ${riskRow.blocked ? "BLOCKED" : "monitored"}). Click any card or press Next.`
      : `Stepping through recent events for ${focusIp}.`;

    state.replayItems = ipEvents.map((ev, i) => ({
      step: i + 1,
      ev,
      story: explainEvent(ev, ipAlerts),
      label: EVENT_LABELS[ev.type] || ev.type,
    }));
    state.replayIdx = 0;
    renderReplayStep();
  }

  function renderReplayStep() {
    const grid = document.getElementById("replay-steps");
    const spot = document.getElementById("replay-spotlight");

    if (state.replayItems.length === 0) {
      grid.innerHTML = '<div class="empty">No events available to replay.</div>';
      spot.innerHTML = "";
      return;
    }

    grid.innerHTML = state.replayItems
      .map((item, idx) => `
        <button class="replay-step ${idx === state.replayIdx ? "active" : ""}" data-step-idx="${idx}" type="button">
          <div class="replay-step-top">
            <span>STEP ${item.step}</span>
            <span>${escapeHtml(item.ev.time)}</span>
          </div>
          <div class="replay-step-title">${escapeHtml(item.label)} · Port ${escapeHtml(item.ev.detail)}</div>
          <div class="replay-step-desc">user: <strong>${escapeHtml(item.ev.user)}</strong></div>
        </button>
      `)
      .join("");

    const active = state.replayItems[state.replayIdx];
    spot.innerHTML = `
      <div>
        <span class="mono" style="font-size:0.78rem; color:var(--muted);">[${escapeHtml(active.ev.time)}] ${escapeHtml(active.ev.type)}</span>
        <div style="font-weight:700; margin-top:2px;">${escapeHtml(active.story)}</div>
      </div>
      <a href="/threats.html?ip=${encodeURIComponent(active.ev.ip)}" class="btn btn-sm">Open Full IP Dossier &rarr;</a>
    `;
  }

  function stopAutoPlay() {
    if (state.playTimer) {
      clearInterval(state.playTimer);
      state.playTimer = null;
      document.getElementById("btn-replay-play").textContent = "Auto-Play";
    }
  }

  function applyData(data) {
    state.data = data;
    renderPulse(data);
    renderSources(data);
    renderStoryboard(data);
    buildReplay(data);
  }

  async function loadInitial() {
    try {
      const data = await apiGet("/api/state");
      applyData(data);
    } catch (err) {
      showToast(`Backend error: ${err.message}`, "error");
    }
  }

  async function handleUpload(kind, file) {
    if (!file) return;
    const content = await file.text();
    const data = await apiPost("/api/upload", { kind, filename: file.name, content });
    applyData(data);
    showToast(`Loaded ${file.name} and re-scanned.`);
  }

  document.addEventListener("DOMContentLoaded", () => {
    mountShell("overview");
    loadInitial();

    document.getElementById("btn-scan-now").addEventListener("click", async () => {
      try {
        const data = await apiPost("/api/run");
        applyData(data);
        const cnt = data.detection ? data.detection.alert_count : 0;
        showToast(`Scan complete — ${cnt} alert(s) found.`);
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("select-events").addEventListener("change", async (e) => {
      try {
        stopAutoPlay();
        const data = await apiPost("/api/select", { events_file: e.target.value });
        applyData(data);
        showToast(`Switched log to ${e.target.value}.`);
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("select-rules").addEventListener("change", async (e) => {
      try {
        stopAutoPlay();
        const data = await apiPost("/api/select", { rules_file: e.target.value });
        applyData(data);
        showToast(`Switched rules to ${e.target.value}.`);
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("upload-events").addEventListener("change", async (e) => {
      try {
        await handleUpload("events", e.target.files[0]);
        e.target.value = "";
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("upload-rules").addEventListener("change", async (e) => {
      try {
        await handleUpload("rules", e.target.files[0]);
        e.target.value = "";
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("replay-steps").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-step-idx]");
      if (!btn) return;
      stopAutoPlay();
      state.replayIdx = Number(btn.dataset.stepIdx);
      renderReplayStep();
    });

    document.getElementById("btn-replay-prev").addEventListener("click", () => {
      if (!state.replayItems.length) return;
      stopAutoPlay();
      state.replayIdx = (state.replayIdx - 1 + state.replayItems.length) % state.replayItems.length;
      renderReplayStep();
    });

    document.getElementById("btn-replay-next").addEventListener("click", () => {
      if (!state.replayItems.length) return;
      stopAutoPlay();
      state.replayIdx = (state.replayIdx + 1) % state.replayItems.length;
      renderReplayStep();
    });

    document.getElementById("btn-replay-play").addEventListener("click", () => {
      if (!state.replayItems.length) return;
      if (state.playTimer) {
        stopAutoPlay();
        return;
      }
      document.getElementById("btn-replay-play").textContent = "Pause";
      state.playTimer = setInterval(() => {
        state.replayIdx = (state.replayIdx + 1) % state.replayItems.length;
        renderReplayStep();
      }, 1800);
    });
  });
})();
