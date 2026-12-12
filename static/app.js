const tabs = document.querySelectorAll(".tab");
const panels = document.querySelectorAll(".panel");

function openTab(name) {
  panels.forEach((panel) => panel.classList.toggle("active", panel.id === name));
  tabs.forEach((tab) => tab.classList.toggle("active", tab.dataset.tab === name));
}

tabs.forEach((tab) => tab.addEventListener("click", () => openTab(tab.dataset.tab)));

document.querySelectorAll(".password-toggle").forEach((button) => {
  button.addEventListener("click", () => {
    const input = document.getElementById(button.dataset.target);
    const visible = input.type === "password";
    input.type = visible ? "text" : "password";
    button.textContent = visible ? "Sembunyi" : "Tampil";
    button.setAttribute("aria-label", visible ? "Sembunyikan password" : "Tampilkan password");
  });
});

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} byte`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB (${bytes} byte)`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB (${bytes} byte)`;
}

function getHistory() {
  try { return JSON.parse(localStorage.getItem("rsa_file_history") || "[]"); }
  catch (_) { return []; }
}

function renderHistory() {
  const history = getHistory();
  const target = document.getElementById("history-list");

  if (!history.length) {
    target.innerHTML = '<p class="history-empty">Belum ada aktivitas enkripsi atau dekripsi.</p>';
    return;
  }

  let html = '<table class="history-table"><thead><tr><th>Waktu</th><th>Jenis</th><th>Nama hasil</th><th>Perubahan ukuran</th></tr></thead><tbody>';
  history.forEach((item) => {
    html += `<tr><td>${item.time}</td><td>${item.type}</td><td><code>${escapeHtml(item.name)}</code></td><td>${item.size}</td></tr>`;
  });
  html += '</tbody></table><button type="button" class="danger" id="clear-history">Hapus riwayat</button>';
  target.innerHTML = html;
  document.getElementById("clear-history").addEventListener("click", () => {
    localStorage.removeItem("rsa_file_history");
    renderHistory();
  });
}

function escapeHtml(value) {
  const element = document.createElement("span");
  element.textContent = value;
  return element.innerHTML;
}

function addHistory(type, name, inputBytes, outputBytes) {
  const history = getHistory();
  history.unshift({
    time: new Date().toLocaleString("id-ID"),
    type,
    name,
    size: `${formatBytes(inputBytes)} → ${formatBytes(outputBytes)}`,
  });
  localStorage.setItem("rsa_file_history", JSON.stringify(history.slice(0, 50)));
  renderHistory();
}

function getDownloadName(disposition) {
  const match = disposition && disposition.match(/filename="?([^";]+)"?/i);
  return match ? decodeURIComponent(match[1]) : "hasil-unduhan";
}

document.querySelectorAll("form").forEach((form) => {
  form.addEventListener("submit", (event) => {
    form.querySelectorAll("input[type=file][data-max]").forEach((input) => {
      if (input.files[0] && input.files[0].size > Number(input.dataset.max)) {
        alert("Ukuran file melebihi batas maksimum 10 MB.");
        event.preventDefault();
      }
    });

    if (!["/genkey", "/encrypt", "/decrypt"].some((path) => form.action.endsWith(path))) return;
    event.preventDefault();

    const statusId = form.action.endsWith("/genkey") ? "status-kunci"
      : form.action.endsWith("/encrypt") ? "status-enkripsi" : "status-dekripsi";
    const status = document.getElementById(statusId);
    const button = form.querySelector(".primary");
    const started = Date.now();
    const timer = setInterval(() => {
      status.className = "status busy";
      status.textContent = `Sedang diproses... ${((Date.now() - started) / 1000).toFixed(1)} detik`;
    }, 100);

    button.disabled = true;
    status.className = "status busy";
    status.textContent = "Sedang diproses... 0.0 detik";

    fetch(form.action, { method: "POST", body: new FormData(form) })
      .then(async (response) => {
        if (!response.ok) {
          const html = await response.text();
          document.open();
          document.write(html);
          document.close();
          throw new Error("Permintaan ditolak");
        }

        const blob = await response.blob();
        const name = getDownloadName(response.headers.get("Content-Disposition") || "");
        const inputSize = Number(response.headers.get("X-Input-Size") || blob.size);
        const outputSize = Number(response.headers.get("X-Output-Size") || blob.size);
        const processingMs = Number(response.headers.get("X-Processing-Time-Ms") || (Date.now() - started));

        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = name;
        document.body.appendChild(link);
        link.click();
        link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);

        clearInterval(timer);
        button.disabled = false;
        status.className = "status done";

        if (form.action.endsWith("/encrypt")) {
          status.textContent = `Selesai — ${formatBytes(inputSize)} → ${formatBytes(outputSize)} — ${processingMs / 1000 >= 0.01 ? (processingMs / 1000).toFixed(2) : "0.01"} detik.`;
          addHistory("Enkripsi", name, inputSize, outputSize);
        } else if (form.action.endsWith("/decrypt")) {
          status.textContent = `Selesai — ${formatBytes(inputSize)} → ${formatBytes(outputSize)} — ${processingMs / 1000 >= 0.01 ? (processingMs / 1000).toFixed(2) : "0.01"} detik.`;
          addHistory("Dekripsi", name, inputSize, outputSize);
        } else {
          status.textContent = `Selesai — waktu pemrosesan: ${(processingMs / 1000).toFixed(2)} detik.`;
        }
      })
      .catch(() => {
        clearInterval(timer);
        button.disabled = false;
      });
  });
});

renderHistory();
