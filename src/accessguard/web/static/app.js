const health = document.querySelector("#health");

fetch("/health")
  .then((response) => {
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  })
  .then(() => {
    health.classList.add("online");
    health.querySelector("b").textContent = "로컬 서비스 연결됨";
  })
  .catch(() => {
    health.classList.add("offline");
    health.querySelector("b").textContent = "서비스 연결 실패";
  });
