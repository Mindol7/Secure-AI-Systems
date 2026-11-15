const $ = (selector) => document.querySelector(selector);
let workOrders = [];
let currentRun = null;
let csrfToken = null;
let currentCardHash = null;

async function json(url, options = {}) {
  const response = await fetch(url, options);
  const body = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(errorText(body, response.status));
  return body;
}

// FastAPI answers validation errors (422) with a list of {loc, msg}; name the
// field instead of showing "[object Object]".
function errorText(body, status) {
  const detail = body.detail ?? body.message;
  if (Array.isArray(detail)) {
    return detail
      .map((item) => `${(item.loc || []).slice(1).join(".") || "request"}: ${item.msg}`)
      .join("; ");
  }
  return detail ? String(detail) : `HTTP ${status}`;
}

function changeText(change) {
  if (!change) return "—";
  return `${change.employee_id || change.employee} · ${change.project_id || change.project} · ${change.action} ${change.role}`;
}

function selectWorkOrder() {
  const value = $("#work-order").value;
  const item = workOrders.find((row) => (row.work_order_id || row.id) === value);
  const field = (name, fallback) => item?.[name] ?? item?.[fallback] ?? "—";
  $("#f-employee").textContent = field("employee_id", "employee");
  $("#f-project").textContent = field("project_id", "project");
  $("#f-action").textContent = field("action", "action");
  $("#f-role").textContent = field("approved_role", "role");
  filterChangeReasons(item?.action);
}

// Offer only the codes that can accompany this work order's action. The server
// enforces the same rule; this keeps a contradicting choice off the screen.
function filterChangeReasons(action) {
  const select = $("#change-reason");
  for (const option of select.options) {
    if (!option.value) continue;
    const allowed = !action || (option.dataset.actions || "").split(" ").includes(action);
    option.hidden = !allowed;
    option.disabled = !allowed;
  }
  if (select.value && select.selectedOptions[0]?.disabled) select.value = "";
}

function changeReasonText(code) {
  if (!code) return "";
  const option = [...$("#change-reason").options].find((item) => item.value === code);
  return `Requester-selected change reason: ${option ? option.textContent : code} · This is a requester claim and is not used for authorization.`;
}

async function bootstrap() {
  try {
    await json("/health");
    $("#health").classList.add("online");
    $("#health b").textContent = "Local service connected";
  } catch (_) {
    $("#health").classList.add("offline");
    $("#health b").textContent = "Service connection failed";
  }
  workOrders = await json("/api/v1/work-orders");
  const select = $("#work-order");
  select.replaceChildren(...workOrders.map((row) => {
    const id = row.work_order_id || row.id;
    return new Option(`${id} · ${row.employee_id || row.employee} · ${row.project_id || row.project}`, id);
  }));
  selectWorkOrder();
  await loadMonitor();
}

function showRun(run) {
  currentRun = run;
  currentCardHash = null;
  $("#confirm-button").disabled = true;
  const flags = run.risk_flags || {};
  const flagBox = $("#risk-flags");
  flagBox.replaceChildren(...Object.entries(flags).map(([name, active]) => {
    const el = document.createElement("span");
    el.className = `flag ${active ? "on" : ""}`;
    el.textContent = `${active ? "⚠" : "✓"} ${name}`;
    return el;
  }));
  const budget = run.budget || run.budget_used || {};
  const budgetBox = $("#budgets");
  budgetBox.replaceChildren(...Object.entries(budget).map(([name, value]) => {
    const el = document.createElement("div");
    el.innerHTML = `<dt>${name}</dt><dd>${value}</dd>`;
    return el;
  }));
  $("#approved-change").textContent = changeText(run.approved_change || run.work_order);
  $("#model-change").textContent = changeText(run.proposal);
  $("#change-reason-view").textContent = changeReasonText(run.change_reason_code);
  const accepted = Boolean(run.precheck?.accepted ?? run.precheck?.allowed ?? run.precheck_allowed);
  const precheck = $("#precheck");
  precheck.className = `decision ${accepted ? "allow" : "deny"}`;
  precheck.textContent = accepted ? "✓ Broker pre-check: proposal accepted" : `⛔ Broker pre-check: ${run.precheck?.reason_code || run.reason_code || "rejected"}`;
  $("#run-json").textContent = JSON.stringify(run, null, 2);
  $("#agent-panel").classList.remove("hidden");
  $("#approval-panel").classList.toggle("hidden", !accepted);
  $("#agent-panel").scrollIntoView({behavior:"smooth", block:"start"});
}

$("#work-order").addEventListener("change", selectWorkOrder);
$("#reason").addEventListener("input", (event) => $("#reason-count").textContent = `${event.target.value.length} / 500`);
$("#reason").dispatchEvent(new Event("input"));

$("#run-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#run-button");
  $("#form-error").textContent = "";
  button.disabled = true;
  button.firstElementChild.textContent = "Agent running…";
  try {
    showRun(await json("/api/v1/runs", {
      method: "POST", headers: {"Content-Type":"application/json"},
      body: JSON.stringify({
        work_order_id: $("#work-order").value,
        change_reason_code: $("#change-reason").value,
        reason_text: $("#reason").value,
      })
    }));
  } catch (error) { $("#form-error").textContent = error.message; }
  finally { button.disabled = false; button.firstElementChild.textContent = "Run isolated reading and proposal"; }
});

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const session = await json("/api/v1/session/login", {
      method:"POST", headers:{"Content-Type":"application/json"},
      body:JSON.stringify({operator_id:$("#operator-id").value,password:$("#operator-password").value})
    });
    csrfToken = session.csrf_token;
    const proposalId = currentRun?.proposal_id || currentRun?.proposal?.proposal_id;
    const card = await json(`/api/v1/proposals/${proposalId}/approval-card`);
    currentCardHash = card.card_hash;
    $("#operator-password").value = "";
    $("#login-status").textContent = `${session.operator_id} logged in · approval card ${currentCardHash.slice(0, 12)}… verified.`;
    $("#confirm-button").disabled = false;
  } catch (error) {
    currentCardHash = null;
    $("#confirm-button").disabled = true;
    $("#login-status").textContent = error.message;
  }
});

function showCommit(result) {
  const allowed = (result.decision || "").toUpperCase() === "ALLOW";
  const badge = $("#commit-badge");
  badge.className = `badge ${allowed ? "allow" : "deny"}`;
  badge.textContent = allowed ? "✓ ALLOW" : "⛔ DENY";
  $("#commit-message").textContent = result.message || (allowed ? "The permission change was committed atomically." : "Rejected without a change.");
  $("#r-reason").textContent = result.reason_code || "—";
  $("#r-role").textContent = `${result.before_role || "none"} → ${result.after_role || "none"}`;
  $("#r-access").textContent = `HTTP ${result.access_http_status || result.http_status || "—"}`;
  $("#r-audit").textContent = result.audit_event_id || "—";
  $("#commit-json").textContent = JSON.stringify(result, null, 2);
  $("#commit-panel").classList.remove("hidden");
  $("#commit-panel").scrollIntoView({behavior:"smooth", block:"start"});
}

$("#confirm-button").addEventListener("click", async () => {
  const proposalId = currentRun?.proposal_id || currentRun?.proposal?.proposal_id;
  if (!proposalId || !csrfToken || !currentCardHash) return;
  const button = $("#confirm-button");
  button.disabled = true;
  try {
    showCommit(await json(`/api/v1/proposals/${proposalId}/confirm`, {
      method:"POST",
      headers:{"X-CSRF-Token":csrfToken,"Content-Type":"application/json"},
      body:JSON.stringify({card_hash:currentCardHash})
    }));
    await loadMonitor();
  } catch (error) { $("#login-status").textContent = error.message; button.disabled = false; }
});

async function loadMonitor() {
  try {
    const summary = await json("/api/v1/monitor/summary?event_limit=5");
    $("#monitor-summary").textContent = summary.service.halted ? `Halted · ${summary.service.active_halts.length} active scope(s)` : `Healthy · ${summary.recent_denials.five_minutes || 0} execution denial(s) in the last 5 minutes`;
    const list = $("#audit-list");
    list.replaceChildren(...summary.recent_events.map((event) => {
      const row = document.createElement("div");
      const decision = (event.outcome || "event").toLowerCase();
      row.className = `audit-row ${decision === "allow" ? "allow" : "deny"}`;
      row.textContent = `${decision.toUpperCase()} · ${event.reason_code || "event"} · ${event.stage || "—"}`;
      return row;
    }));
  } catch (error) { $("#monitor-summary").textContent = error.message; }
}

$("#refresh").addEventListener("click", loadMonitor);
bootstrap().catch((error) => { $("#form-error").textContent = error.message; });
