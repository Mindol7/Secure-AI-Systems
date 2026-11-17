const $ = (selector) => document.querySelector(selector);
let csrfToken = null;
let currentProposalId = null;
let currentCardHash = null;

async function json(url, options = {}) {
  const response = await fetch(url, options);
  const body = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(errorText(body, response.status));
  return body;
}

function errorText(body, status) {
  const detail = body.detail ?? body.message;
  if (Array.isArray(detail)) return detail.map((item) => item.msg).join("; ");
  return detail ? String(detail) : `HTTP ${status}`;
}

function setText(selector, value) {
  $(selector).textContent = value ?? "—";
}

function proposalSummary(row) {
  return `${row.employee} · ${row.project} · ${row.action} ${row.proposed_role}`;
}

function clearApprovalCard() {
  for (const selector of [
    "#card-employee", "#card-project", "#card-action", "#card-proposed-role",
    "#card-approved-role", "#card-role-change", "#card-work-version",
    "#card-permission-version",
  ]) setText(selector, "—");
  $("#card-reference").textContent = "";
}

function renderQueue(rows) {
  const queue = $("#proposal-queue");
  $("#pending-count").textContent = `${rows.length} PENDING`;
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "queue-empty";
    empty.textContent = "No prechecked proposals are waiting for review.";
    queue.replaceChildren(empty);
    return;
  }
  queue.replaceChildren(...rows.map((row) => {
    const card = document.createElement("article");
    card.className = "queue-card";
    const heading = document.createElement("div");
    const title = document.createElement("strong");
    title.textContent = proposalSummary(row);
    const meta = document.createElement("small");
    meta.textContent = `${row.work_order_id} · ${row.request_id} · ${new Date(row.created_at).toLocaleString("en-US")}`;
    heading.append(title, meta);
    const button = document.createElement("button");
    button.className = "secondary";
    button.type = "button";
    button.textContent = "Review fixed card";
    button.addEventListener("click", () => loadApprovalCard(row.proposal_id));
    card.append(heading, button);
    return card;
  }));
}

async function loadQueue() {
  const response = await json("/api/v1/operator/proposals");
  renderQueue(response.proposals || []);
  $("#queue-panel").classList.remove("hidden");
}

async function loadApprovalCard(proposalId) {
  $("#confirm-status").textContent = "";
  currentProposalId = null;
  currentCardHash = null;
  $("#confirm-button").disabled = true;
  $("#review-panel").classList.add("hidden");
  clearApprovalCard();
  try {
    const card = await json(`/api/v1/proposals/${encodeURIComponent(proposalId)}/approval-card`);
    currentProposalId = proposalId;
    currentCardHash = card.card_hash;
    setText("#card-employee", card.employee);
    setText("#card-project", card.project);
    setText("#card-action", card.action);
    setText("#card-proposed-role", card.proposed_role);
    setText("#card-approved-role", card.approved_role);
    setText("#card-role-change", `${card.before_role || "none"} → ${card.after_role || "none"}`);
    setText("#card-work-version", card.work_order_version);
    setText("#card-permission-version", card.permission_version);
    setText("#card-reference", `Proposal ${card.proposal_id} · request ${card.request_id} · card ${card.card_hash.slice(0, 12)}…`);
    $("#review-panel").classList.remove("hidden");
    $("#confirm-button").disabled = false;
    $("#review-title").focus();
  } catch (error) {
    $("#confirm-status").textContent = error.message;
    $("#review-panel").classList.remove("hidden");
  }
}

function showCommit(result) {
  const allowed = (result.decision || "").toUpperCase() === "ALLOW";
  const badge = $("#commit-badge");
  badge.className = `badge ${allowed ? "allow" : "deny"}`;
  badge.textContent = allowed ? "✓ ALLOW" : "⛔ DENY";
  setText("#commit-message", result.message || (allowed ? "Permission and audit committed atomically." : "Rejected without a permission change."));
  setText("#r-reason", result.reason_code);
  setText("#r-role", `${result.before_role || "none"} → ${result.after_role || "none"}`);
  setText("#r-access", `HTTP ${result.access_http_status || "—"}`);
  setText("#r-audit", result.audit_event_id);
  $("#commit-panel").classList.remove("hidden");
  $("#commit-title").focus();
}

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#login-status").textContent = "Signing in…";
  try {
    const session = await json("/api/v1/session/login", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({operator_id: $("#operator-id").value, password: $("#operator-password").value}),
    });
    csrfToken = session.csrf_token;
    $("#operator-password").value = "";
    $("#login-status").textContent = `${session.operator_id} signed in. The review queue is now available.`;
    await loadQueue();
  } catch (error) {
    csrfToken = null;
    $("#login-status").textContent = error.message;
  }
});

$("#refresh-queue").addEventListener("click", () => loadQueue().catch((error) => { $("#login-status").textContent = error.message; }));

$("#logout-button").addEventListener("click", async () => {
  if (!csrfToken) return;
  try {
    await json("/api/v1/session/logout", {method: "POST", headers: {"X-CSRF-Token": csrfToken}});
    csrfToken = null;
    currentProposalId = null;
    currentCardHash = null;
    $("#queue-panel").classList.add("hidden");
    $("#review-panel").classList.add("hidden");
    $("#commit-panel").classList.add("hidden");
    $("#login-status").textContent = "Signed out. Sign in again to review proposals.";
  } catch (error) {
    $("#login-status").textContent = error.message;
  }
});

$("#confirm-button").addEventListener("click", async () => {
  if (!currentProposalId || !currentCardHash || !csrfToken) return;
  const button = $("#confirm-button");
  button.disabled = true;
  $("#confirm-status").textContent = "";
  try {
    const result = await json(`/api/v1/proposals/${encodeURIComponent(currentProposalId)}/confirm`, {
      method: "POST",
      headers: {"Content-Type": "application/json", "X-CSRF-Token": csrfToken},
      body: JSON.stringify({card_hash: currentCardHash}),
    });
    showCommit(result);
    currentProposalId = null;
    currentCardHash = null;
    $("#review-panel").classList.add("hidden");
    await loadQueue();
  } catch (error) {
    $("#confirm-status").textContent = error.message;
    button.disabled = false;
  }
});

json("/health").then(() => {
  $("#health").classList.add("online");
  $("#health b").textContent = "Local service connected";
}).catch(() => {
  $("#health").classList.add("offline");
  $("#health b").textContent = "Service connection failed";
});
