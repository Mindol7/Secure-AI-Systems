const health = document.querySelector("#health");

fetch("/health")
  .then((response) => {
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  })
  .then(() => {
    health.classList.add("online");
    health.querySelector("b").textContent = "Local service connected";
  })
  .catch(() => {
    health.classList.add("offline");
    health.querySelector("b").textContent = "Service connection failed";
  });
