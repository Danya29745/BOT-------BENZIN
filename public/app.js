(() => {
  const tg = window.Telegram?.WebApp;
  tg?.ready();
  tg?.expand();

  const $ = (id) => document.getElementById(id);
  const domain = $("domain"), run = $("run"), progress = $("progress");
  const result = $("result"), toast = $("toast");
  let currentJob = null, pollHandle = null, reportBlobUrl = null;

  function notify(message) {
    toast.textContent = message;
    toast.classList.remove("hidden");
    setTimeout(() => toast.classList.add("hidden"), 3500);
    tg?.HapticFeedback?.notificationOccurred("error");
  }
  function authHeaders() {
    return { "Content-Type": "application/json", "X-Telegram-Init-Data": tg?.initData || "" };
  }
  function showProgress(message) {
    progress.classList.remove("hidden"); result.classList.add("hidden");
    $("progress-message").textContent = message;
    run.disabled = true; run.textContent = "Проверка выполняется…";
  }
  function reset() {
    currentJob = null;
    if (pollHandle) clearTimeout(pollHandle);
    progress.classList.add("hidden"); result.classList.add("hidden");
    run.disabled = false; run.innerHTML = 'Запустить проверку <span>↗</span>';
  }
  async function startScan() {
    if (!tg?.initData) return notify("Откройте приложение через Telegram-бота.");
    if (!domain.value.trim()) return notify("Введите домен сайта.");
    run.disabled = true;
    try {
      const response = await fetch("/api/scans", {
        method: "POST", headers: authHeaders(), body: JSON.stringify({ target: domain.value.trim() })
      });
      const data = await response.json().catch(async () => ({ message: await response.text() }));
      if (!response.ok) throw new Error(data.message || data.error || "Не удалось запустить проверку");
      currentJob = data.id;
      showProgress("Проверка поставлена в очередь…");
      poll();
    } catch (e) {
      run.disabled = false; notify(e.message);
    }
  }
  async function poll() {
    if (!currentJob) return;
    try {
      const response = await fetch(`/api/scans/${currentJob}`, { headers: authHeaders() });
      const data = await response.json().catch(async () => ({ message: await response.text() }));
      if (!response.ok) throw new Error(data.message || "Не удалось получить статус");
      $("progress-message").textContent = data.message;
      if (data.status === "done") {
        progress.classList.add("hidden"); result.classList.remove("hidden");
        $("result-domain").textContent = data.target;
        run.disabled = false; run.innerHTML = 'Запустить проверку <span>↗</span>';
        tg?.HapticFeedback?.notificationOccurred("success");
        return;
      }
      if (data.status === "error") throw new Error(data.message);
      pollHandle = setTimeout(poll, 2500);
    } catch (e) { reset(); notify(e.message); }
  }
  async function downloadReport() {
    if (!currentJob) return;
    try {
      const response = await fetch(`/api/reports/${currentJob}`, {
        headers: { "X-Telegram-Init-Data": tg?.initData || "" }
      });
      if (!response.ok) throw new Error("Не удалось загрузить отчёт");
      const blob = await response.blob();
      if (reportBlobUrl) URL.revokeObjectURL(reportBlobUrl);
      reportBlobUrl = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = reportBlobUrl; a.download = "suveren-report.html"; a.click();
    } catch (e) { notify(e.message); }
  }
  run.addEventListener("click", startScan);
  $("download").addEventListener("click", downloadReport);
  $("again").addEventListener("click", () => { domain.value = ""; reset(); domain.focus(); });
  domain.addEventListener("keydown", (e) => { if (e.key === "Enter") startScan(); });
})();
