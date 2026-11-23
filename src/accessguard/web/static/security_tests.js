// AccessGuard security tests console.
// Runs the fixed, allowlisted evaluations through the server and renders the
// assertion rows it returns. This file is language-neutral: every visible
// string comes from the page (data attributes and <template>), and row labels
// arrive from the server in both languages.
(() => {
  "use strict";

  const REQUEST_TIMEOUT_MS = 300_000;
  const $ = (selector, scope = document) => scope.querySelector(selector);
  const $$ = (selector, scope = document) => Array.from(scope.querySelectorAll(selector));
  const language = document.documentElement.lang === "en" ? "en" : "ko";
  const main = $("main");
  const messages = main.dataset;
  const results = new Map(); // check id -> "pass" | "fail" | "unavailable"
  const STORE_PREFIX = "accessguard-eval:"; // per-tab cache of the last result of each check
  let allowed = new Set();
  let busy = false;

  const text = (value) => (value && typeof value === "object" ? value[language] ?? value.ko ?? "" : String(value ?? ""));
  const fill = (template, values) => template.replace(/\{(\w+)\}/g, (_, key) => String(values[key] ?? ""));
  const checkIds = () => $$("[data-check]").map((item) => item.dataset.check);
  const suiteOf = (checkId) => $(`[data-check="${checkId}"]`).closest("[data-suite-panel]").dataset.suitePanel;

  function setStatus(message) {
    $("#run-status").textContent = message;
  }

  function formatDuration(value) {
    const duration = Number(value);
    if (!Number.isFinite(duration) || duration < 0) return "";
    return duration < 1000 ? `${Math.round(duration)} ms` : `${(duration / 1000).toFixed(2)} s`;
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
      if (!response.ok) {
        const error = new Error(body.detail || `HTTP ${response.status}`);
        error.status = response.status;
        throw error;
      }
      return body;
    } finally {
      window.clearTimeout(timeout);
    }
  }

  function remember(checkId, result) {
    try {
      window.sessionStorage.setItem(STORE_PREFIX + checkId, JSON.stringify(result));
    } catch (_) {
      /* storage unavailable: results simply do not survive a reload */
    }
  }

  function recall(checkId) {
    try {
      const saved = JSON.parse(window.sessionStorage.getItem(STORE_PREFIX + checkId) || "null");
      return saved && saved.check_id === checkId && ["pass", "fail", "unavailable"].includes(saved.status) ? saved : null;
    } catch (_) {
      return null;
    }
  }

  // ---- state ---------------------------------------------------------------
  const STATE_LABEL = {ready: "READY", running: "RUNNING", pass: "PASS", fail: "FAIL", unavailable: "SKIPPED"};

  function setState(checkId, state) {
    const item = $(`[data-check="${checkId}"]`);
    item.dataset.status = state;
    const chip = $("[data-state]", item);
    chip.className = `case-state ${state}`;
    chip.textContent = STATE_LABEL[state] || state.toUpperCase();
    if (state === "running") results.delete(checkId);
    else if (state !== "ready") results.set(checkId, state);
    refreshScore();
  }

  function refreshScore() {
    const ids = checkIds();
    const passed = ids.filter((id) => results.get(id) === "pass").length;
    $("#score-passed").textContent = String(passed);
    $("#score-run").textContent = String(results.size);
    for (const segment of $$("#score-bar [data-segment]")) {
      segment.dataset.status = $(`[data-check="${segment.dataset.segment}"]`).dataset.status || "ready";
    }
    for (const tab of $$("[data-suite]")) {
      const suiteIds = $$(`[data-suite-panel="${tab.dataset.suite}"] [data-check]`).map((item) => item.dataset.check);
      $("[data-suite-passed]", tab).textContent = String(suiteIds.filter((id) => results.get(id) === "pass").length);
      $$("[data-suite-dot]", tab).forEach((dot, index) => {
        dot.dataset.status = $(`[data-check="${suiteIds[index]}"]`)?.dataset.status || "ready";
      });
    }
  }

  function setBusy(value) {
    busy = value;
    main.setAttribute("aria-busy", String(value));
    for (const button of $$("[data-run-check], [data-run-suite], #run-all")) {
      const id = button.dataset.runCheck;
      button.disabled = value || (id !== undefined && !allowed.has(id));
    }
  }

  // ---- rendering -----------------------------------------------------------
  function cell(value, className = "") {
    const element = document.createElement("td");
    element.textContent = value === "" || value === undefined || value === null ? "—" : String(value);
    if (className) element.className = className;
    return element;
  }

  function renderResult(checkId, result) {
    const item = $(`[data-check="${checkId}"]`);
    const target = $("[data-result]", item);
    const fragment = $("#result-template").content.cloneNode(true);

    const metrics = $("[data-metrics]", fragment);
    for (const metric of result.metrics || []) {
      const entry = document.createElement("div");
      const term = document.createElement("dt");
      const detail = document.createElement("dd");
      term.textContent = text(metric.label);
      detail.textContent = String(metric.value);
      entry.append(term, detail);
      metrics.append(entry);
    }
    if (!metrics.children.length) metrics.remove();

    const note = $("[data-note]", fragment);
    if (result.note) note.textContent = text(result.note);
    else note.remove();

    const rows = $("[data-rows]", fragment);
    for (const row of result.rows || []) {
      const line = document.createElement("tr");
      line.dataset.result = row.passed ? "pass" : "fail";
      line.append(
        cell(text(row.label)),
        cell(row.passed ? "PASS" : "FAIL", row.passed ? "result-pass" : "result-fail"),
        cell(row.expected),
        cell(row.actual),
      );
      rows.append(line);
    }
    if (!(result.rows || []).length) $("[data-table]", fragment).remove();

    const passedRows = (result.rows || []).filter((row) => row.passed).length;
    $("[data-summary]", fragment).textContent = fill(messages.msgSummary, {
      passed: passedRows,
      total: (result.rows || []).length,
      duration: formatDuration(result.duration_ms),
    });

    target.replaceChildren(fragment);
    target.hidden = false;
    $("[data-run-check]", item).textContent = messages.labelRerun;
  }

  // ---- running -------------------------------------------------------------
  async function execute(checkId) {
    setState(checkId, "running");
    setStatus(fill(messages.msgRunning, {id: checkId}));
    try {
      const result = await requestJson(`/api/v1/security-tests/${encodeURIComponent(checkId)}/run`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: "{}",
      });
      setState(checkId, ["pass", "fail", "unavailable"].includes(result.status) ? result.status : "fail");
      renderResult(checkId, result);
      remember(checkId, result);
      return result.status;
    } catch (error) {
      setState(checkId, "fail");
      const message = error.name === "AbortError" ? messages.msgTimeout : error.status === 409 ? messages.msgBusy : `${messages.msgError} (${error.message})`;
      setStatus(`${checkId}: ${message}`);
      return "error";
    }
  }

  async function runMany(ids) {
    if (busy || !ids.length) return;
    setBusy(true);
    let passed = 0;
    try {
      for (const id of ids) {
        showSuite(suiteOf(id), {updateHash: false});
        $(`[data-check="${id}"]`).scrollIntoView({behavior: "smooth", block: "nearest"});
        if ((await execute(id)) === "pass") passed += 1;
      }
      setStatus(fill(messages.msgDone, {passed, total: ids.length}));
    } finally {
      setBusy(false);
    }
  }

  // ---- suites (tabs) -------------------------------------------------------
  function showSuite(suiteId, {updateHash = true} = {}) {
    if (!$(`[data-suite-panel="${suiteId}"]`)) return;
    for (const tab of $$("[data-suite]")) {
      const selected = tab.dataset.suite === suiteId;
      tab.setAttribute("aria-selected", String(selected));
      tab.tabIndex = selected ? 0 : -1;
    }
    for (const panel of $$("[data-suite-panel]")) panel.hidden = panel.dataset.suitePanel !== suiteId;
    if (updateHash && window.location.hash !== `#${suiteId}`) window.history.replaceState(null, "", `#${suiteId}`);
  }

  document.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-suite]");
    if (tab) return showSuite(tab.dataset.suite);
    const single = event.target.closest("[data-run-check]");
    if (single) return runMany([single.dataset.runCheck]);
    const suite = event.target.closest("[data-run-suite]");
    if (suite) {
      return runMany(
        $$(`[data-suite-panel="${suite.dataset.runSuite}"] [data-check]`)
          .map((item) => item.dataset.check)
          .filter((id) => allowed.has(id)),
      );
    }
    if (event.target.closest("#run-all")) return runMany(checkIds().filter((id) => allowed.has(id)));
    return undefined;
  });

  $(".suite-tabs").addEventListener("keydown", (event) => {
    if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
    const tabs = $$("[data-suite]");
    const current = tabs.findIndex((tab) => tab.getAttribute("aria-selected") === "true");
    const next = tabs[(current + (event.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
    showSuite(next.dataset.suite);
    next.focus();
  });

  async function bootstrap() {
    const requested = window.location.hash.slice(1);
    showSuite($(`[data-suite-panel="${requested}"]`) ? requested : $("[data-suite]").dataset.suite, {updateHash: false});
    const health = $("#eval-health");
    try {
      const body = await requestJson("/api/v1/security-tests", {method: "GET"});
      allowed = new Set((body.suites || []).flatMap((suite) => (suite.checks || []).map((check) => check.check_id)));
      health.classList.add("online");
      $("b", health).textContent = fill(messages.msgReady, {count: allowed.size});
    } catch (_) {
      allowed = new Set();
      health.classList.add("offline");
      $("b", health).textContent = messages.msgOffline;
    }
    for (const id of checkIds()) setState(id, "ready");
    results.clear();
    for (const id of checkIds()) {
      const saved = allowed.has(id) ? recall(id) : null;
      if (!saved) continue;
      setState(id, saved.status);
      renderResult(id, saved);
    }
    refreshScore();
    setBusy(false);
  }

  bootstrap();
})();
