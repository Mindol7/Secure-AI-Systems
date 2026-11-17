const $ = (selector) => document.querySelector(selector);
let workOrders = [];
let currentRequestId = null;

async function json(url, options = {}) {
  const response = await fetch(url, options);
  const body = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(errorText(body, response.status));
  return body;
}

function errorText(body, status) {
  const detail = body.detail ?? body.message;
  if (Array.isArray(detail)) {
    return detail.map((item) => `${(item.loc || []).slice(1).join(".") || "요청"}: ${item.msg}`).join("; ");
  }
  return detail ? String(detail) : `HTTP ${status}`;
}

function selectWorkOrder() {
  const item = workOrders.find((row) => row.work_order_id === $("#work-order").value);
  $("#f-employee").textContent = item?.employee ?? "—";
  $("#f-project").textContent = item?.project ?? "—";
  $("#f-action").textContent = item?.action ?? "—";
  $("#f-role").textContent = item?.approved_role ?? "—";
  for (const option of $("#change-reason").options) {
    if (!option.value) continue;
    const allowed = !item?.action || (option.dataset.actions || "").split(" ").includes(item.action);
    option.hidden = !allowed;
    option.disabled = !allowed;
  }
  if ($("#change-reason").selectedOptions[0]?.disabled) $("#change-reason").value = "";
}

const statusText = {
  RECEIVED: "신청을 접수하여 처리 준비 중입니다.",
  PROCESSING: "격리된 분석이 아직 진행 중입니다.",
  PENDING_OPERATOR_REVIEW: "사전 검사를 통과하여 운영자 검토를 기다리고 있습니다.",
  COMPLETED: "운영자와 Broker가 신청 처리를 완료했습니다.",
  NOT_QUEUED: "검토 대기열에 제안이 등록되지 않았습니다. 수동 검토 또는 재신청이 필요합니다.",
};

function showReceipt(receipt) {
  currentRequestId = receipt.request_id;
  const status = receipt.status || "RECEIVED";
  const badge = $("#receipt-badge");
  badge.className = `badge ${status === "COMPLETED" ? "allow" : status === "NOT_QUEUED" ? "deny" : "pending"}`;
  badge.textContent = status.replaceAll("_", " ");
  $("#receipt-message").textContent = statusText[status] || "신청 상태가 갱신되었습니다.";
  $("#receipt-id").textContent = receipt.request_id || "—";
  $("#receipt-time").textContent = receipt.submitted_at ? new Date(receipt.submitted_at).toLocaleString("ko-KR") : "—";
  $("#receipt-panel").classList.remove("hidden");
  $("#receipt-title").focus();
}

async function bootstrap() {
  try {
    await json("/health");
    $("#health").classList.add("online");
    $("#health b").textContent = "로컬 서비스 연결됨";
  } catch (_) {
    $("#health").classList.add("offline");
    $("#health b").textContent = "서비스 연결 실패";
  }
  workOrders = await json("/api/v1/work-orders");
  $("#work-order").replaceChildren(...workOrders.map((row) => new Option(`${row.work_order_id} · ${row.employee} · ${row.project}`, row.work_order_id)));
  selectWorkOrder();
}

$("#work-order").addEventListener("change", selectWorkOrder);
$("#reason").addEventListener("input", (event) => { $("#reason-count").textContent = `${event.target.value.length} / 500`; });
$("#reason").dispatchEvent(new Event("input"));

$("#request-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = $("#submit-button");
  $("#form-error").textContent = "";
  button.disabled = true;
  button.firstElementChild.textContent = "제출 및 분석 중…";
  try {
    const receipt = await json("/api/v1/request-submissions", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({
        work_order_id: $("#work-order").value,
        change_reason_code: $("#change-reason").value,
        reason_text: $("#reason").value,
      }),
    });
    showReceipt(receipt);
  } catch (error) {
    $("#form-error").textContent = error.message;
  } finally {
    button.disabled = false;
    button.firstElementChild.textContent = "격리 분석을 위해 제출";
  }
});

$("#refresh-submission").addEventListener("click", async () => {
  if (!currentRequestId) return;
  try {
    showReceipt(await json(`/api/v1/request-submissions/${encodeURIComponent(currentRequestId)}`));
  } catch (error) {
    $("#receipt-message").textContent = error.message;
  }
});

bootstrap().catch((error) => { $("#form-error").textContent = error.message; });
