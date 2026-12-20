"use strict";

(() => {
  const { mountShell, showToast, apiGet, apiPost } = MiniSIEM;

  function render(data) {
    const rep = document.getElementById("report-pre");
    const cli = document.getElementById("cli-pre");
    const qInput = document.getElementById("cli-search-input");

    rep.textContent = (data.report_text && data.report_text.trim())
      ? data.report_text
      : 'Click "Run Full CLI (1–9)" to export and preview incident_report.txt.';
    cli.textContent = data.cli_output || "(No CLI output yet)";
    if (qInput && !qInput.value && data.cli_search_query) {
      qInput.value = data.cli_search_query;
    }
  }

  async function runFullCli() {
    const qInput = document.getElementById("cli-search-input");
    const searchQuery = qInput ? qInput.value.trim() : "";
    try {
      const data = await apiPost("/api/export", { search_query: searchQuery });
      render(data);
      showToast("Executed C++ CLI options 1 through 9 and updated incident_report.txt.");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function init() {
    mountShell("report");
    try {
      const data = await apiGet("/api/state");
      render(data);
    } catch (err) {
      showToast(`Backend error: ${err.message}`, "error");
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    init();

    document.getElementById("btn-generate").addEventListener("click", runFullCli);
    document.getElementById("btn-run-cli").addEventListener("click", runFullCli);

    document.getElementById("btn-copy").addEventListener("click", async () => {
      const text = document.getElementById("report-pre").textContent || "";
      try {
        await navigator.clipboard.writeText(text);
        showToast("Report copied to clipboard.");
      } catch {
        showToast("Copy unavailable — use Download .txt instead.", "error");
      }
    });
  });
})();
