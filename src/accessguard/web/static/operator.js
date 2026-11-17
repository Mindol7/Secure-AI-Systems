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
  $("#pending-count").textContent = `${rows.length}건 대기`;
  if (!rows.length) {
    const empty = document.createElement("p");
    empty.className = "queue-empty";
    empty.textContent = "검토를 기다리는 사전 검사 완료 제안이 없습니다.";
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
    meta.textContent = `${row.work_order_id} · ${row.request_id} · ${new Date(row.created_at).toLocaleString("ko-KR")}`;
    heading.append(title, meta);
    const button = document.createElement("button");
    button.className = "secondary";
    button.type = "button";
    button.textContent = "고정 카드 검토";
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
    setText("#card-role-change", `${card.before_role || "없음"} → ${card.after_role || "없음"}`);
    setText("#card-work-version", card.work_order_version);
    setText("#card-permission-version", card.permission_version);
    setText("#card-reference", `제안 ${card.proposal_id} · 신청 ${card.request_id} · 카드 ${card.card_hash.slice(0, 12)}…`);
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
  setText("#commit-message", result.message || (allowed ? "권한과 감사 기록을 원자적으로 저장했습니다." : "권한 변경 없이 거부했습니다."));
  setText("#r-reason", result.reason_code);
  setText("#r-role", `${result.before_role || "없음"} → ${result.after_role || "없음"}`);
  setText("#r-access", `HTTP ${result.access_http_status || "—"}`);
  setText("#r-audit", result.audit_event_id);
  $("#commit-panel").classList.remove("hidden");
  $("#commit-title").focus();
}

$("#login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("#login-status").textContent = "로그인 중…";
  try {
    const session = await json("/api/v1/session/login", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({operator_id: $("#operator-id").value, password: $("#operator-password").value}),
    });
    csrfToken = session.csrf_token;
    $("#operator-password").value = "";
    $("#login-status").textContent = `${session.operator_id} 로그인됨. 검토 대기열을 사용할 수 있습니다.`;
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
    $("#login-status").textContent = "로그아웃되었습니다. 제안을 검토하려면 다시 로그인하세요.";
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
  $("#health b").textContent = "로컬 서비스 연결됨";
}).catch(() => {
  $("#health").classList.add("offline");
  $("#health b").textContent = "서비스 연결 실패";
});
