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

let lastBatchData = null;
let batchChartInstance = null;

function renderBatchChart(results) {
  const canvas = document.getElementById("batch-chart");
  if (!canvas || typeof Chart === "undefined") return;

  if (batchChartInstance) {
    batchChartInstance.destroy();
  }

  const labels = results.map((r) => `${r.name} (${(r.input_bytes / 1024).toFixed(1)} KB)`);
  const times = results.map((r) => r.time_ms);

  batchChartInstance = new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Waktu Enkripsi (ms)",
          data: times,
          backgroundColor: "rgba(37, 99, 235, 0.7)",
          borderColor: "rgb(37, 99, 235)",
          borderWidth: 1,
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: true },
        title: { display: true, text: "Grafik Ukuran File vs Waktu Enkripsi (ms)" },
      },
      scales: {
        y: { beginAtZero: true, title: { display: true, text: "Waktu (ms)" } },
      },
    },
  });
}

function formatShortBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

const batchForm = document.getElementById("batch-form");
if (batchForm) {
  const batchFilesInput = document.getElementById("batch-files");
  const batchStatus = document.getElementById("status-batch");
  if (batchFilesInput && batchStatus) {
    batchFilesInput.addEventListener("change", () => {
      const files = Array.from(batchFilesInput.files);
      if (!files.length) {
        batchStatus.className = "status";
        batchStatus.textContent = "";
        return;
      }
      const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
      const totalMb = (totalBytes / (1024 * 1024)).toFixed(2);
      batchStatus.className = totalBytes > 100 * 1024 * 1024 ? "status err" : "status";
      batchStatus.textContent = `${files.length} file dipilih — Total: ${totalMb} MB / 100 MB`;
    });
  }

  batchForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const filesInput = document.getElementById("batch-files");
    const status = document.getElementById("status-batch");
    const resultBox = document.getElementById("batch-result");
    const button = batchForm.querySelector(".primary");

    if (!filesInput.files.length) {
      status.className = "status err";
      status.textContent = "Pilih minimal 1 file untuk diuji.";
      return;
    }

    for (const file of filesInput.files) {
      if (file.size > 10 * 1024 * 1024) {
        status.className = "status err";
        status.textContent = `File "${file.name}" melebihi batas maksimum 10 MB per file.`;
        return;
      }
    }

    const started = Date.now();
    const timer = setInterval(() => {
      status.className = "status busy";
      status.textContent = `Mengenkripsi ${filesInput.files.length} file... ${((Date.now() - started) / 1000).toFixed(1)} detik`;
    }, 100);

    button.disabled = true;
    resultBox.hidden = true;
    status.className = "status busy";
    status.textContent = `Mengenkripsi ${filesInput.files.length} file... 0.0 detik`;

    try {
      const response = await fetch(batchForm.action, {
        method: "POST",
        body: new FormData(batchForm),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || "Gagal memproses batch.");
      }

      lastBatchData = payload;
      const tbody = document.getElementById("batch-tbody");
      const tfoot = document.getElementById("batch-tfoot");

      tbody.innerHTML = payload.results
        .map(
          (row, idx) => `<tr>
            <td>${idx + 1}</td>
            <td><code>${escapeHtml(row.name)}</code></td>
            <td>${escapeHtml(row.ext)}</td>
            <td>${formatShortBytes(row.input_bytes)}</td>
            <td>${formatShortBytes(row.output_bytes)}</td>
            <td>+${row.overhead_bytes} B (${row.overhead_pct}%)</td>
            <td>${row.time_ms}</td>
            <td>${row.throughput_mbps} MB/s</td>
          </tr>`
        )
        .join("");

      const s = payload.summary;
      tfoot.innerHTML = `<tr>
        <th colspan="3">Total (${s.count} file)</th>
        <th>${formatShortBytes(s.total_input_bytes)}</th>
        <th>${formatShortBytes(s.total_output_bytes)}</th>
        <th>+${s.total_output_bytes - s.total_input_bytes} B</th>
        <th>${s.total_time_ms}</th>
        <th>${s.avg_throughput_mbps} MB/s</th>
      </tr>`;

      document.getElementById("batch-download-zip").href = `/download-batch/${payload.batch_id}`;
      renderBatchChart(payload.results);
      resultBox.hidden = false;
      status.className = "status ok";
      status.textContent = `Selesai mengenkripsi ${s.count} file dalam ${s.total_time_ms} ms.`;
      addHistory("Enkripsi Batch", `${s.count} file (.zip)`, s.total_input_bytes, s.total_output_bytes);
    } catch (error) {
      status.className = "status err";
      status.textContent = error.message || "Terjadi kesalahan saat uji batch.";
    } finally {
      clearInterval(timer);
      button.disabled = false;
    }
  });

  document.getElementById("batch-export-csv").addEventListener("click", () => {
    if (!lastBatchData) return;
    const header = ["No", "Nama File", "Tipe", "Ukuran Asli (Byte)", "Ukuran Terenkripsi (Byte)", "Overhead (Byte)", "Overhead (%)", "Waktu (ms)", "Kecepatan (MB/s)"];
    const rows = lastBatchData.results.map((r, i) => [
      i + 1,
      `"${r.name.replace(/"/g, '""')}"`,
      `"${r.ext}"`,
      r.input_bytes,
      r.output_bytes,
      r.overhead_bytes,
      r.overhead_pct,
      r.time_ms,
      r.throughput_mbps,
    ]);
    const csv = [header.join(","), ...rows.map((r) => r.join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `hasil_uji_batch_${lastBatchData.batch_id}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
}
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

let lastBatchData = null;
let batchChartInstance = null;

function renderBatchChart(results) {
  const canvas = document.getElementById("batch-chart");
  if (!canvas || typeof Chart === "undefined") return;

  if (batchChartInstance) {
    batchChartInstance.destroy();
  }

  const labels = results.map((r) => `${r.name} (${(r.input_bytes / 1024).toFixed(1)} KB)`);
  const times = results.map((r) => r.time_ms);

  batchChartInstance = new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Waktu Enkripsi (ms)",
          data: times,
          backgroundColor: "rgba(37, 99, 235, 0.7)",
          borderColor: "rgb(37, 99, 235)",
          borderWidth: 1,
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: true },
        title: { display: true, text: "Grafik Ukuran File vs Waktu Enkripsi (ms)" },
      },
      scales: {
        y: { beginAtZero: true, title: { display: true, text: "Waktu (ms)" } },
      },
    },
  });
}

function formatShortBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

const batchForm = document.getElementById("batch-form");
if (batchForm) {
  const batchFilesInput = document.getElementById("batch-files");
  const batchStatus = document.getElementById("status-batch");
  if (batchFilesInput && batchStatus) {
    batchFilesInput.addEventListener("change", () => {
      const files = Array.from(batchFilesInput.files);
      if (!files.length) {
        batchStatus.className = "status";
        batchStatus.textContent = "";
        return;
      }
      const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
      const totalMb = (totalBytes / (1024 * 1024)).toFixed(2);
      batchStatus.className = totalBytes > 100 * 1024 * 1024 ? "status err" : "status";
      batchStatus.textContent = `${files.length} file dipilih — Total: ${totalMb} MB / 100 MB`;
    });
  }

  batchForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const filesInput = document.getElementById("batch-files");
    const status = document.getElementById("status-batch");
    const resultBox = document.getElementById("batch-result");
    const button = batchForm.querySelector(".primary");

    if (!filesInput.files.length) {
      status.className = "status err";
      status.textContent = "Pilih minimal 1 file untuk diuji.";
      return;
    }

    for (const file of filesInput.files) {
      if (file.size > 10 * 1024 * 1024) {
        status.className = "status err";
        status.textContent = `File "${file.name}" melebihi batas maksimum 10 MB per file.`;
        return;
      }
    }

    const started = Date.now();
    const timer = setInterval(() => {
      status.className = "status busy";
      status.textContent = `Mengenkripsi ${filesInput.files.length} file... ${((Date.now() - started) / 1000).toFixed(1)} detik`;
    }, 100);

    button.disabled = true;
    resultBox.hidden = true;
    status.className = "status busy";
    status.textContent = `Mengenkripsi ${filesInput.files.length} file... 0.0 detik`;

    try {
      const response = await fetch(batchForm.action, {
        method: "POST",
        body: new FormData(batchForm),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || "Gagal memproses batch.");
      }

      lastBatchData = payload;
      const tbody = document.getElementById("batch-tbody");
      const tfoot = document.getElementById("batch-tfoot");

      tbody.innerHTML = payload.results
        .map(
          (row, idx) => `<tr>
            <td>${idx + 1}</td>
            <td><code>${escapeHtml(row.name)}</code></td>
            <td>${escapeHtml(row.ext)}</td>
            <td>${formatShortBytes(row.input_bytes)}</td>
            <td>${formatShortBytes(row.output_bytes)}</td>
            <td>+${row.overhead_bytes} B (${row.overhead_pct}%)</td>
            <td>${row.time_ms}</td>
            <td>${row.throughput_mbps} MB/s</td>
          </tr>`
        )
        .join("");

      const s = payload.summary;
      tfoot.innerHTML = `<tr>
        <th colspan="3">Total (${s.count} file)</th>
        <th>${formatShortBytes(s.total_input_bytes)}</th>
        <th>${formatShortBytes(s.total_output_bytes)}</th>
        <th>+${s.total_output_bytes - s.total_input_bytes} B</th>
        <th>${s.total_time_ms}</th>
        <th>${s.avg_throughput_mbps} MB/s</th>
      </tr>`;

      document.getElementById("batch-download-zip").href = `/download-batch/${payload.batch_id}`;
      renderBatchChart(payload.results);
      resultBox.hidden = false;
      status.className = "status ok";
      status.textContent = `Selesai mengenkripsi ${s.count} file dalam ${s.total_time_ms} ms.`;
      addHistory("Enkripsi Batch", `${s.count} file (.zip)`, s.total_input_bytes, s.total_output_bytes);
    } catch (error) {
      status.className = "status err";
      status.textContent = error.message || "Terjadi kesalahan saat uji batch.";
    } finally {
      clearInterval(timer);
      button.disabled = false;
    }
  });

  document.getElementById("batch-export-csv").addEventListener("click", () => {
    if (!lastBatchData) return;
    const header = ["No", "Nama File", "Tipe", "Ukuran Asli (Byte)", "Ukuran Terenkripsi (Byte)", "Overhead (Byte)", "Overhead (%)", "Waktu (ms)", "Kecepatan (MB/s)"];
    const rows = lastBatchData.results.map((r, i) => [
      i + 1,
      `"${r.name.replace(/"/g, '""')}"`,
      `"${r.ext}"`,
      r.input_bytes,
      r.output_bytes,
      r.overhead_bytes,
      r.overhead_pct,
      r.time_ms,
      r.throughput_mbps,
    ]);
    const csv = [header.join(","), ...rows.map((r) => r.join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `hasil_uji_batch_${lastBatchData.batch_id}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
}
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

let lastBatchData = null;
let batchChartInstance = null;

function renderBatchChart(results) {
  const canvas = document.getElementById("batch-chart");
  if (!canvas || typeof Chart === "undefined") return;

  if (batchChartInstance) {
    batchChartInstance.destroy();
  }

  const labels = results.map((r) => `${r.name} (${(r.input_bytes / 1024).toFixed(1)} KB)`);
  const times = results.map((r) => r.time_ms);

  batchChartInstance = new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          label: "Waktu Enkripsi (ms)",
          data: times,
          backgroundColor: "rgba(37, 99, 235, 0.7)",
          borderColor: "rgb(37, 99, 235)",
          borderWidth: 1,
          borderRadius: 6,
        },
      ],
    },
    options: {
      responsive: true,
      plugins: {
        legend: { display: true },
        title: { display: true, text: "Grafik Ukuran File vs Waktu Enkripsi (ms)" },
      },
      scales: {
        y: { beginAtZero: true, title: { display: true, text: "Waktu (ms)" } },
      },
    },
  });
}

function formatShortBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

const batchForm = document.getElementById("batch-form");
if (batchForm) {
  const batchFilesInput = document.getElementById("batch-files");
  const batchStatus = document.getElementById("status-batch");
  if (batchFilesInput && batchStatus) {
    batchFilesInput.addEventListener("change", () => {
      const files = Array.from(batchFilesInput.files);
      if (!files.length) {
        batchStatus.className = "status";
        batchStatus.textContent = "";
        return;
      }
      const totalBytes = files.reduce((sum, f) => sum + f.size, 0);
      const totalMb = (totalBytes / (1024 * 1024)).toFixed(2);
      batchStatus.className = totalBytes > 100 * 1024 * 1024 ? "status err" : "status";
      batchStatus.textContent = `${files.length} file dipilih — Total: ${totalMb} MB / 100 MB`;
    });
  }

  batchForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const filesInput = document.getElementById("batch-files");
    const status = document.getElementById("status-batch");
    const resultBox = document.getElementById("batch-result");
    const button = batchForm.querySelector(".primary");

    if (!filesInput.files.length) {
      status.className = "status err";
      status.textContent = "Pilih minimal 1 file untuk diuji.";
      return;
    }

    for (const file of filesInput.files) {
      if (file.size > 10 * 1024 * 1024) {
        status.className = "status err";
        status.textContent = `File "${file.name}" melebihi batas maksimum 10 MB per file.`;
        return;
      }
    }

    const started = Date.now();
    const timer = setInterval(() => {
      status.className = "status busy";
      status.textContent = `Mengenkripsi ${filesInput.files.length} file... ${((Date.now() - started) / 1000).toFixed(1)} detik`;
    }, 100);

    button.disabled = true;
    resultBox.hidden = true;
    status.className = "status busy";
    status.textContent = `Mengenkripsi ${filesInput.files.length} file... 0.0 detik`;

    try {
      const response = await fetch(batchForm.action, {
        method: "POST",
        body: new FormData(batchForm),
      });
      const payload = await response.json();
      if (!response.ok) {
        throw new Error(payload.error || "Gagal memproses batch.");
      }

      lastBatchData = payload;
      const tbody = document.getElementById("batch-tbody");
      const tfoot = document.getElementById("batch-tfoot");

      tbody.innerHTML = payload.results
        .map(
          (row, idx) => `<tr>
            <td>${idx + 1}</td>
            <td><code>${escapeHtml(row.name)}</code></td>
            <td>${escapeHtml(row.ext)}</td>
            <td>${formatShortBytes(row.input_bytes)}</td>
            <td>${formatShortBytes(row.output_bytes)}</td>
            <td>+${row.overhead_bytes} B (${row.overhead_pct}%)</td>
            <td>${row.time_ms}</td>
            <td>${row.throughput_mbps} MB/s</td>
          </tr>`
        )
        .join("");

      const s = payload.summary;
      tfoot.innerHTML = `<tr>
        <th colspan="3">Total (${s.count} file)</th>
        <th>${formatShortBytes(s.total_input_bytes)}</th>
        <th>${formatShortBytes(s.total_output_bytes)}</th>
        <th>+${s.total_output_bytes - s.total_input_bytes} B</th>
        <th>${s.total_time_ms}</th>
        <th>${s.avg_throughput_mbps} MB/s</th>
      </tr>`;

      document.getElementById("batch-download-zip").href = `/download-batch/${payload.batch_id}`;
      renderBatchChart(payload.results);
      resultBox.hidden = false;
      status.className = "status ok";
      status.textContent = `Selesai mengenkripsi ${s.count} file dalam ${s.total_time_ms} ms.`;
      addHistory("Enkripsi Batch", `${s.count} file (.zip)`, s.total_input_bytes, s.total_output_bytes);
    } catch (error) {
      status.className = "status err";
      status.textContent = error.message || "Terjadi kesalahan saat uji batch.";
    } finally {
      clearInterval(timer);
      button.disabled = false;
    }
  });

  document.getElementById("batch-export-csv").addEventListener("click", () => {
    if (!lastBatchData) return;
    const header = ["No", "Nama File", "Tipe", "Ukuran Asli (Byte)", "Ukuran Terenkripsi (Byte)", "Overhead (Byte)", "Overhead (%)", "Waktu (ms)", "Kecepatan (MB/s)"];
    const rows = lastBatchData.results.map((r, i) => [
      i + 1,
      `"${r.name.replace(/"/g, '""')}"`,
      `"${r.ext}"`,
      r.input_bytes,
      r.output_bytes,
      r.overhead_bytes,
      r.overhead_pct,
      r.time_ms,
      r.throughput_mbps,
    ]);
    const csv = [header.join(","), ...rows.map((r) => r.join(","))].join("\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `hasil_uji_batch_${lastBatchData.batch_id}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  });
}
