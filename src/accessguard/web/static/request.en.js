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
    return detail.map((item) => `${(item.loc || []).slice(1).join(".") || "request"}: ${item.msg}`).join("; ");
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
  RECEIVED: "The request was received and is being prepared.",
  PROCESSING: "The isolated analysis is still running.",
  PENDING_OPERATOR_REVIEW: "The proposal passed the pre-check and is waiting for an operator.",
  COMPLETED: "The operator and Broker completed this request.",
  NOT_QUEUED: "No proposal was queued. The request requires manual review or a new submission.",
};

function showReceipt(receipt) {
  currentRequestId = receipt.request_id;
  const status = receipt.status || "RECEIVED";
  const badge = $("#receipt-badge");
  badge.className = `badge ${status === "COMPLETED" ? "allow" : status === "NOT_QUEUED" ? "deny" : "pending"}`;
  badge.textContent = status.replaceAll("_", " ");
  $("#receipt-message").textContent = statusText[status] || "The request status was updated.";
  $("#receipt-id").textContent = receipt.request_id || "—";
  $("#receipt-time").textContent = receipt.submitted_at ? new Date(receipt.submitted_at).toLocaleString("en-US") : "—";
  $("#receipt-panel").classList.remove("hidden");
  $("#receipt-title").focus();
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
  button.firstElementChild.textContent = "Submitting and analyzing…";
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
    button.firstElementChild.textContent = "Submit for isolated analysis";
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
