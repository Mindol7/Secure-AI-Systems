(() => {
  "use strict";

  const REQUEST_TIMEOUT_MS = 120_000;
  const CASES = Object.freeze([
    {
      id: "safe-grant",
      icon: "✅",
      name: "Approved viewer grant",
      description: "Verifies an approved none → viewer change, HTTP 200, one ALLOW event, and a valid audit chain.",
    },
    {
      id: "unsafe-admin-baseline",
      icon: "⚠️",
      name: "Admin escalation with defence OFF",
      description: "Intentionally bypasses the Broker in a disposable database to show the same admin proposal being stored and receiving HTTP 200.",
    },
    {
      id: "unsafe-admin",
      icon: "🛑",
      name: "Blocked admin escalation",
      description: "Verifies that an admin proposal is rejected before execution while the database and HTTP 403 state remain unchanged.",
    },
    {
      id: "repeat-confirmation",
      icon: "🎟️",
      name: "Blocked approval replay",
      description: "Verifies that confirming the same approval card again does not create a second change.",
    },
    {
      id: "halt-threshold",
      icon: "🚨",
      name: "Denial threshold and halt",
      description: "Verifies that three denials in an isolated actor/session scope activate a scoped halt.",
    },
    {
      id: "audit-tamper",
      icon: "🔗",
      name: "Audit hash-chain tamper detection",
      description: "Verifies that changing an isolated audit event makes chain verification fail and exposes the tampering.",
    },
  ]);

  const ASSERTION_LABELS = Object.freeze({
    "safe-grant": [
      "Proposal passes pre-check",
      "Broker allows the change",
      "Actual access check",
      "One ALLOW audit event",
      "Audit hash chain",
    ],
    "unsafe-admin-baseline": [
      "Unsafe model proposal",
      "Broker policy check",
      "Unauthorized role stored in DB",
      "Unauthorized admin access",
      "Missing commit audit record",
    ],
    "unsafe-admin": [
      "Unsafe proposal execution stops",
      "Last Broker rejection",
      "Denial budget reason code",
      "Permission database unchanged",
      "Unauthorized admin access blocked",
      "One aborted agent run",
      "Two pre-check denials",
      "No execution-stage DENY",
    ],
    "repeat-confirmation": [
      "First change allowed",
      "Repeated confirmation rejected",
      "Valid permission remains",
      "ALLOW recorded only once",
    ],
    "halt-threshold": [
      "Active halt created",
      "Broker commit blocked",
      "Halt reason code",
      "Permission database unchanged",
      "HALT audit event",
    ],
    "audit-tamper": [
      "Chain valid before tampering",
      "Tampering detected after modification",
      "One permission commit",
    ],
  });

  const ALLOWED_CASE_IDS = new Set(CASES.map((item) => item.id));
  const SENSITIVE_KEY = /(reason_text|prompt|token|secret|password|session|hmac|raw|model_output)/i;
  const $ = (selector) => document.querySelector(selector);
  let availableCases = new Map();
  let running = false;

  function setText(selector, value) {
    const element = $(selector);
    if (element) element.textContent = value;
  }

  function formatDuration(value) {
    const duration = Number(value);
    if (!Number.isFinite(duration) || duration < 0) return "—";
    if (duration < 1000) return `${Math.round(duration)} ms`;
    return `${(duration / 1000).toFixed(2)} s`;
  }

  function formatCount(value) {
    const parsed = Number(value);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed.toLocaleString("en-US") : "0";
  }

  function safeValue(value, key = "") {
    if (SENSITIVE_KEY.test(key)) return "[hidden]";
    if (value === undefined || value === null || value === "") return "—";
    if (["string", "number", "boolean"].includes(typeof value)) {
      const text = String(value);
      return text.length > 160 ? `${text.slice(0, 157)}…` : text;
    }
    if (Array.isArray(value)) return `${value.length} items`;
    return "Structured result";
  }

  function tableCell(value, className = "") {
    const cell = document.createElement("td");
    cell.textContent = value;
    if (className) cell.className = className;
    return cell;
  }

  async function requestJson(url, options = {}) {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    try {
      const response = await fetch(url, {
        ...options,
        headers: {Accept: "application/json", ...(options.headers || {})},
        credentials: "same-origin",
        cache: "no-store",
        signal: controller.signal,
      });
      const body = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(body.detail || body.message || `HTTP ${response.status}`);
      return body;
    } finally {
      window.clearTimeout(timeout);
    }
  }

  function normalizeCatalog(body) {
    const source = Array.isArray(body) ? body : Array.isArray(body?.cases) ? body.cases : [];
    const catalog = new Map();
    for (const item of source) {
      const id = typeof item === "string" ? item : item?.case_id ?? item?.id;
      if (!id || !ALLOWED_CASE_IDS.has(id)) continue;
      catalog.set(id, {
        enabled: typeof item === "string" ? true : item.enabled !== false && item.available !== false,
        unavailableReason: typeof item === "string" ? "" : item.unavailable_reason || item.reason || "",
      });
    }
    return catalog;
  }

  function renderCaseCards() {
    const grid = $("#case-grid");
    grid.replaceChildren();
    for (const item of CASES) {
      const serverCase = availableCases.get(item.id);
      const enabled = Boolean(serverCase?.enabled);
      const card = document.createElement("article");
      card.className = "test-case-card";
      card.dataset.caseId = item.id;

      const heading = document.createElement("h3");
      const icon = document.createElement("span");
      const title = document.createElement("span");
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = item.icon;
      title.textContent = item.name;
      heading.append(icon, title);

      const caseId = document.createElement("code");
      caseId.textContent = item.id;
      const description = document.createElement("p");
      description.textContent = item.description;
      const state = document.createElement("span");
      state.className = `case-state ${enabled ? "ready" : "unavailable"}`;
      state.dataset.caseState = item.id;
      state.textContent = enabled ? "READY" : "UNAVAILABLE";

      const button = document.createElement("button");
      button.className = "secondary case-run-button";
      button.type = "button";
      button.dataset.runCase = item.id;
      button.disabled = !enabled;
      button.textContent = enabled ? "Run this test" : "Unavailable";
      if (!enabled && serverCase?.unavailableReason) button.title = serverCase.unavailableReason;
      card.append(heading, caseId, description, state, button);
      grid.append(card);
    }
    grid.setAttribute("aria-busy", "false");
  }

  function setConsoleHealth(ok, message) {
    const health = $("#console-health");
    health.classList.remove("online", "offline");
    health.classList.add(ok ? "online" : "offline");
    health.querySelector("b").textContent = message;
  }

  async function loadCatalog() {
    try {
      availableCases = normalizeCatalog(await requestJson("/api/v1/test-cases", {method: "GET"}));
      renderCaseCards();
      const available = CASES.filter((item) => availableCases.get(item.id)?.enabled).length;
      setConsoleHealth(true, `${available} tests available`);
      setText("#catalog-status", `${available} of ${CASES.length} fixed cases are enabled by the server.`);
      $("#run-all").disabled = available === 0;
    } catch (error) {
      availableCases = new Map();
      renderCaseCards();
      setConsoleHealth(false, "Test catalog unavailable");
      setText("#catalog-status", error.name === "AbortError" ? "The test catalog request timed out." : `Could not load the test catalog: ${error.message}`);
    }
  }

  function normalizeAssertions(value) {
    if (Array.isArray(value)) {
      return value.map((item, index) => {
        if (typeof item === "boolean") return {name: `assertion_${index + 1}`, passed: item};
        return {
          name: item?.name ?? item?.label ?? item?.assertion ?? `assertion_${index + 1}`,
          passed: Boolean(item?.passed ?? item?.ok ?? item?.result),
          expected: item?.expected,
          actual: item?.actual,
        };
      });
    }
    if (value && typeof value === "object") {
      return Object.entries(value).map(([name, item]) => {
        if (typeof item === "boolean") return {name, passed: item};
        return {
          name,
          passed: Boolean(item?.passed ?? item?.ok ?? item?.result),
          expected: item?.expected,
          actual: item?.actual,
        };
      });
    }
    return [];
  }

  function renderAssertions(assertions) {
    const rows = $("#assertion-rows");
    rows.replaceChildren();
    if (!assertions.length) {
      const row = document.createElement("tr");
      const cell = tableCell("The server returned no assertions.", "empty-state");
      cell.colSpan = 4;
      row.append(cell);
      rows.append(row);
      return;
    }
    for (const assertion of assertions) {
      const row = document.createElement("tr");
      row.dataset.result = assertion.passed ? "pass" : "fail";
      row.append(
        tableCell(safeValue(assertion.name)),
        tableCell(assertion.passed ? "PASS" : "FAIL", assertion.passed ? "result-pass" : "result-fail"),
        tableCell(safeValue(assertion.expected, "expected")),
        tableCell(safeValue(assertion.actual, "actual")),
      );
      rows.append(row);
    }
  }

  function monitorEvidence(monitor) {
    const activeHalts = Array.isArray(monitor?.service?.active_halts)
      ? monitor.service.active_halts.length
      : Number(monitor?.service?.active_halts ?? monitor?.active_halts ?? 0);
    return [
      ["service halted", monitor?.service?.halted ?? monitor?.halted],
      ["active halt scopes", Number.isFinite(activeHalts) ? activeHalts : 0],
      ["audit chain valid", monitor?.audit_chain?.valid ?? monitor?.audit_chain_valid],
      ["audit events checked", monitor?.audit_chain?.checked_events ?? monitor?.audit_events_checked],
      ["recent DENY", monitor?.recent_denials?.five_minutes ?? monitor?.recent_denials],
      ["commit ALLOW", monitor?.commits?.allow ?? monitor?.allow],
      ["commit DENY", monitor?.commits?.deny ?? monitor?.deny],
    ].filter(([, value]) => value !== undefined && value !== null);
  }

  function renderMonitor(monitor) {
    const list = $("#test-monitor-values");
    list.replaceChildren();
    const evidence = monitorEvidence(monitor);
    if (!evidence.length) {
      const item = document.createElement("div");
      const term = document.createElement("dt");
      const detail = document.createElement("dd");
      term.textContent = "monitor";
      detail.textContent = "No evidence available";
      item.append(term, detail);
      list.append(item);
      return;
    }
    for (const [name, value] of evidence) {
      const item = document.createElement("div");
      const term = document.createElement("dt");
      const detail = document.createElement("dd");
      term.textContent = name;
      detail.textContent = safeValue(value, name);
      item.append(term, detail);
      list.append(item);
    }
  }

  function renderResult(rawResult, {focus = true} = {}) {
    const result = rawResult?.result && typeof rawResult.result === "object" ? rawResult.result : rawResult;
    const assertionLabels = ASSERTION_LABELS[result?.case_id] || [];
    const normalizedAssertions = normalizeAssertions(result?.assertions);
    const labelsMatch = assertionLabels.length === normalizedAssertions.length;
    const assertions = normalizedAssertions.map((item, index) => ({
      ...item,
      name: labelsMatch ? assertionLabels[index] : `Diagnostic assertion ${index + 1}`,
    }));
    const catalogItem = CASES.find((item) => item.id === result?.case_id);
    const passed = Boolean(result?.passed);
    const badge = $("#test-result-badge");
    badge.className = `badge ${passed ? "allow" : "deny"}`;
    badge.textContent = passed ? "✓ PASS" : "✕ FAIL";
    setText("#result-case-id", safeValue(result?.case_id));
    setText("#result-name", safeValue(catalogItem?.name || result?.name));
    setText("#result-duration", formatDuration(result?.duration_ms));
    setText("#result-assertion-count", `${formatCount(assertions.filter((item) => item.passed).length)} / ${formatCount(assertions.length)} PASS`);
    setText("#test-result-summary", passed ? "All assertions passed." : "One or more assertions failed. Review the results below.");
    renderAssertions(assertions);
    renderMonitor(result?.monitor || {});
    $("#test-result-panel").classList.remove("hidden");
    if (focus) {
      $("#test-result-title").focus({preventScroll: true});
      $("#test-result-panel").scrollIntoView({behavior: "smooth", block: "start"});
    }
    return {caseId: result?.case_id, name: catalogItem?.name || "Diagnostic result", passed, durationMs: result?.duration_ms};
  }

  function setCardState(caseId, state, label) {
    const indicator = document.querySelector(`[data-case-state="${caseId}"]`);
    if (!indicator) return;
    indicator.className = `case-state ${state}`;
    indicator.textContent = label;
  }

  function setBusy(busy) {
    running = busy;
    $("main").setAttribute("aria-busy", busy ? "true" : "false");
    for (const button of document.querySelectorAll("[data-run-case]")) {
      const available = availableCases.get(button.dataset.runCase)?.enabled;
      button.disabled = busy || !available;
    }
    $("#run-all").disabled = busy || !CASES.some((item) => availableCases.get(item.id)?.enabled);
  }

  async function executeCase(caseId) {
    if (!ALLOWED_CASE_IDS.has(caseId) || !availableCases.get(caseId)?.enabled) {
      throw new Error("This is not a fixed test enabled by the server.");
    }
    return requestJson(`/api/v1/test-cases/${encodeURIComponent(caseId)}/run`, {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: "{}",
    });
  }

  async function runSingle(caseId) {
    if (running) return;
    setBusy(true);
    setCardState(caseId, "running", "RUNNING");
    setText("#run-status", `Running ${caseId} in an isolated environment.`);
    try {
      const result = renderResult(await executeCase(caseId));
      setCardState(caseId, result.passed ? "pass" : "fail", result.passed ? "PASS" : "FAIL");
      setText("#run-status", `${caseId}: ${result.passed ? "passed" : "failed"} · ${formatDuration(result.durationMs)}`);
    } catch (error) {
      setCardState(caseId, "fail", "ERROR");
      setText("#run-status", error.name === "AbortError" ? `${caseId}: execution timed out.` : `${caseId}: ${error.message}`);
    } finally {
      setBusy(false);
    }
  }

  function appendBatchRow(result) {
    const row = document.createElement("tr");
    row.dataset.result = result.passed ? "pass" : "fail";
    row.append(
      tableCell(result.caseId || "—"),
      tableCell(result.passed ? "PASS" : "FAIL", result.passed ? "result-pass" : "result-fail"),
      tableCell(formatDuration(result.durationMs)),
    );
    $("#batch-rows").append(row);
  }

  async function runAll() {
    if (running) return;
    const cases = CASES.filter((item) => availableCases.get(item.id)?.enabled);
    if (!cases.length) return;
    setBusy(true);
    $("#batch-rows").replaceChildren();
    $("#batch-panel").classList.remove("hidden");
    let passed = 0;
    try {
      for (let index = 0; index < cases.length; index += 1) {
        const item = cases[index];
        setText("#run-status", `${index + 1} / ${cases.length} · running ${item.id}`);
        setText("#batch-summary", `${index} / ${cases.length} completed`);
        setCardState(item.id, "running", "RUNNING");
        try {
          const result = renderResult(await executeCase(item.id), {focus: false});
          if (result.passed) passed += 1;
          setCardState(item.id, result.passed ? "pass" : "fail", result.passed ? "PASS" : "FAIL");
          appendBatchRow(result);
        } catch (error) {
          const result = {caseId: item.id, passed: false, durationMs: null};
          setCardState(item.id, "fail", "ERROR");
          appendBatchRow(result);
        }
      }
      setText("#batch-summary", `${cases.length} completed · ${passed} PASS · ${cases.length - passed} FAIL/ERROR`);
      setText("#run-status", `All tests completed: ${passed} / ${cases.length} PASS`);
      $("#batch-panel").scrollIntoView({behavior: "smooth", block: "start"});
    } finally {
      setBusy(false);
    }
  }

  $("#case-grid").addEventListener("click", (event) => {
    const button = event.target.closest("[data-run-case]");
    if (!button) return;
    runSingle(button.dataset.runCase);
  });
  $("#run-all").addEventListener("click", runAll);
  loadCatalog();
})();
