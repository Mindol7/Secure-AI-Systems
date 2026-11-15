(() => {
  "use strict";

  const POLL_INTERVAL_MS = 5_000;
  const REQUEST_TIMEOUT_MS = 10_000;
  const $ = (selector) => document.querySelector(selector);
  let pollTimer = null;
  let loading = false;

  function number(value) {
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
  }

  function count(value) {
    if (Array.isArray(value)) return value.length;
    if (value && typeof value === "object") return Object.keys(value).length;
    return number(value);
  }

  function formatCount(value) {
    return number(value).toLocaleString("en-US");
  }

  function setText(selector, value) {
    const element = $(selector);
    if (element) element.textContent = value;
  }

  function formatTime(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat("en-US", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(date);
  }

  async function getSummary() {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch("/api/v1/monitor/summary", {
        method: "GET",
        headers: {Accept: "application/json"},
        credentials: "same-origin",
        cache: "no-store",
        signal: controller.signal,
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(body.detail || body.message || `HTTP ${response.status}`);
      }
      return body;
    } finally {
      window.clearTimeout(timeout);
    }
  }

  function setHealth(service) {
    const halted = Boolean(service?.halted);
    const activeHalts = count(service?.active_halts);
    const health = $("#service-health");
    health.classList.remove("online", "offline");
    health.classList.add(halted ? "offline" : "online");
    health.querySelector("b").textContent = halted ? "Some scopes halted" : "Service healthy";

    const badge = $("#service-badge");
    badge.className = `boundary ${halted ? "red" : "green"}`;
    badge.textContent = halted ? "HALTED" : "RUNNING";

    setText("#service-state", halted ? "Halted scope present" : "Healthy");
    setText("#service-state-note", halted ? "New commits may be blocked by scope" : "Broker commits available");
    setText("#active-halts", formatCount(activeHalts));
  }

  function setAuditChain(chain) {
    const valid = chain === true || chain?.valid === true;
    const explicitlyInvalid = chain === false || chain?.valid === false;
    const checked = number(chain?.checked_events ?? chain?.event_count ?? chain?.events_checked);
    setText("#audit-chain-state", valid ? "Valid" : explicitlyInvalid ? "Invalid" : "Unavailable");
    setText("#audit-chain-note", checked ? `${formatCount(checked)} event(s) verified` : "No events verified");
  }

  function setSegmentWidths(containerSelector, values) {
    const container = $(containerSelector);
    const total = values.reduce((sum, item) => sum + number(item.value), 0);
    for (const item of values) {
      const segment = container.querySelector(`.${item.className}`);
      if (segment) segment.style.width = total ? `${(number(item.value) / total) * 100}%` : "0%";
    }
    container.setAttribute(
      "aria-label",
      total ? values.map((item) => `${item.label} ${formatCount(item.value)}`).join(", ") : "No decisions aggregated",
    );
  }

  function setDecisionMetrics(summary) {
    const proposals = summary.proposals || {};
    const commits = summary.commits || {};
    const recent = summary.recent_denials || {};

    setText("#proposal-total", formatCount(proposals.total));
    setText("#proposal-ok", formatCount(proposals.proposed));
    setText("#proposal-aborted", formatCount(proposals.aborted));
    setText("#proposal-denials", formatCount(proposals.denials));
    setText("#commit-allow", formatCount(commits.allow));
    setText("#commit-deny", formatCount(commits.deny));
    setText("#commit-halt", formatCount(commits.halt));
    setText("#commit-clear", formatCount(commits.clear));
    setText("#denials-five", formatCount(recent.five_minutes));
    setText("#denials-hour", formatCount(recent.one_hour));

    setSegmentWidths("#proposal-bar", [
      {className: "proposed", label: "Proposed", value: proposals.proposed},
      {className: "aborted", label: "Aborted", value: proposals.aborted},
    ]);
    setSegmentWidths("#commit-bar", [
      {className: "allow", label: "ALLOW", value: commits.allow},
      {className: "deny", label: "DENY", value: commits.deny},
      {className: "halt", label: "HALT", value: commits.halt},
      {className: "clear", label: "CLEAR", value: commits.clear},
    ]);
  }

  function normalizeReasons(value) {
    if (Array.isArray(value)) {
      return value.map((item) => ({
        code: String(item?.reason_code ?? item?.code ?? item?.reason ?? "UNKNOWN"),
        count: number(item?.count ?? item?.total),
        source: item?.source ? String(item.source) : "",
      }));
    }
    if (value && typeof value === "object") {
      return Object.entries(value).map(([code, total]) => ({code, count: number(total)}));
    }
    return [];
  }

  function renderReasons(value) {
    const reasons = normalizeReasons(value).sort((a, b) => b.count - a.count).slice(0, 8);
    const list = $("#reason-list");
    list.replaceChildren();
    setText("#reason-count", `${reasons.length}`);
    if (!reasons.length) {
      const empty = document.createElement("li");
      empty.className = "empty-state";
      empty.textContent = "No reason codes aggregated.";
      list.append(empty);
      return;
    }
    const maximum = Math.max(...reasons.map((item) => item.count), 1);
    for (const reason of reasons) {
      const item = document.createElement("li");
      const label = document.createElement("span");
      const valueLabel = document.createElement("b");
      const meter = document.createElement("span");
      const fill = document.createElement("i");
      label.textContent = reason.source ? `${reason.code} · ${reason.source}` : reason.code;
      valueLabel.textContent = `${formatCount(reason.count)}`;
      meter.className = "reason-meter";
      fill.style.width = `${(reason.count / maximum) * 100}%`;
      meter.append(fill);
      item.append(label, valueLabel, meter);
      list.append(item);
    }
  }

  function tableCell(value) {
    const cell = document.createElement("td");
    cell.textContent = value === undefined || value === null || value === "" ? "—" : String(value);
    return cell;
  }

  function renderEvents(events) {
    const rows = $("#event-rows");
    rows.replaceChildren();
    if (!Array.isArray(events) || !events.length) {
      const row = document.createElement("tr");
      const cell = tableCell("No decision records to display.");
      cell.colSpan = 4;
      cell.className = "empty-state";
      row.append(cell);
      rows.append(row);
      return;
    }

    for (const event of events.slice(0, 50)) {
      const row = document.createElement("tr");
      const decision = String(event?.decision ?? event?.outcome ?? event?.status ?? "EVENT").toUpperCase();
      row.dataset.decision = decision.toLowerCase();
      row.append(
        tableCell(formatTime(event?.at ?? event?.created_at ?? event?.timestamp ?? event?.occurred_at)),
        tableCell(event?.stage ?? event?.source ?? event?.event_type ?? "—"),
        tableCell(decision),
        tableCell(event?.reason_code ?? event?.reason ?? "—"),
      );
      rows.append(row);
    }
  }

  function render(summary) {
    setHealth(summary.service || {});
    setAuditChain(summary.audit_chain);
    setDecisionMetrics(summary);
    renderReasons(summary.top_reasons);
    renderEvents(summary.recent_events);
    setText("#window-label", `Last ${formatCount(summary.window_seconds)} seconds`);
    setText("#generated-at", formatTime(summary.generated_at));
  }

  async function loadSummary({announce = true} = {}) {
    if (loading) return;
    loading = true;
    const button = $("#refresh-monitor");
    const main = $("main");
    button.disabled = true;
    main.setAttribute("aria-busy", "true");
    if (announce) setText("#refresh-status", "Loading the latest status.");
    try {
      const summary = await getSummary();
      render(summary);
      if (announce) setText("#refresh-status", `Updated · ${formatTime(summary.generated_at || new Date().toISOString())}`);
    } catch (error) {
      const health = $("#service-health");
      health.classList.remove("online");
      health.classList.add("offline");
      health.querySelector("b").textContent = "Monitor connection failed";
      setText("#refresh-status", error.name === "AbortError" ? "The request timed out." : `Could not load status: ${error.message}`);
    } finally {
      loading = false;
      button.disabled = false;
      main.removeAttribute("aria-busy");
    }
  }

  function configurePolling() {
    if (pollTimer !== null) window.clearInterval(pollTimer);
    pollTimer = null;
    if ($("#auto-refresh").checked) {
      pollTimer = window.setInterval(() => {
        if (!document.hidden) loadSummary({announce: false});
      }, POLL_INTERVAL_MS);
    }
  }

  $("#refresh-monitor").addEventListener("click", () => loadSummary());
  $("#auto-refresh").addEventListener("change", () => {
    configurePolling();
    setText("#refresh-status", $("#auto-refresh").checked ? "Auto-refresh enabled." : "Auto-refresh disabled.");
  });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && $("#auto-refresh").checked) loadSummary({announce: false});
  });
  window.addEventListener("beforeunload", () => {
    if (pollTimer !== null) window.clearInterval(pollTimer);
  });

  configurePolling();
  loadSummary();
})();
