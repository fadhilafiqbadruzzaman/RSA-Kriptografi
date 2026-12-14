import io
import mimetypes
import os
import socket
import threading
import time
import uuid
import zipfile

from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

from crypto_core import (
    EXT_ENC,
    RSAFileError,
    decrypt_file,
    encrypt_file,
    generate_keys,
)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024
LOCATION = "komputer ini"
BATCH_RESULTS = {}
BATCH_TTL_SECONDS = 1800


def _prune_batch_results():
    now = time.time()
    expired = [k for k, (ts, _) in BATCH_RESULTS.items() if now - ts > BATCH_TTL_SECONDS]
    for k in expired:
        BATCH_RESULTS.pop(k, None)


def render_page(tab="kunci", error=None, status=200):
    return render_template("index.html", tab=tab, error=error, location=LOCATION), status


def read_upload(field_name, label):
    uploaded = request.files.get(field_name)
    if uploaded is None or not uploaded.filename:
        raise RSAFileError(f"{label} belum dipilih.")
    return uploaded.read(), secure_filename(uploaded.filename) or "upload"


def send_download(data, download_name, mimetype, started=None, input_size=None):
    response = send_file(
        io.BytesIO(data),
        as_attachment=True,
        download_name=download_name,
        mimetype=mimetype,
    )
    response.headers["X-Output-Size"] = str(len(data))
    if input_size is not None:
        response.headers["X-Input-Size"] = str(input_size)
    if started is not None:
        elapsed = round((time.perf_counter() - started) * 1000)
        response.headers["X-Processing-Time-Ms"] = str(elapsed)
    return response


@app.get("/")
def index():
    return render_page()


@app.post("/genkey")
def genkey():
    started = time.perf_counter()
    try:
        bits = int(request.form.get("bits", "3072"))
        private_pem, public_pem = generate_keys(
            bits,
            request.form.get("password") or None,
        )

        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            zip_file.writestr("private_key.pem", private_pem)
            zip_file.writestr("public_key.pem", public_pem)

        data = archive.getvalue()
        return send_download(data, "kunci_rsa.zip", "application/zip", started)
    except (RSAFileError, ValueError) as error:
        return render_page("kunci", str(error), 400)


@app.post("/encrypt")
def encrypt():
    started = time.perf_counter()
    try:
        data, name = read_upload("file", "File")
        public_pem, _ = read_upload("pub", "Kunci publik")
        encrypted = encrypt_file(data, public_pem, name)
        return send_download(
            encrypted,
            name + EXT_ENC,
            "application/octet-stream",
            started,
            len(data),
        )
    except RSAFileError as error:
        return render_page("enkripsi", str(error), 400)
    except HTTPException:
        raise
    except Exception:
        return render_page("enkripsi", "File tidak bisa diproses.", 400)


@app.post("/decrypt")
def decrypt():
    started = time.perf_counter()
    try:
        encrypted, _ = read_upload("enc", "File terenkripsi")
        private_pem, _ = read_upload("priv", "Kunci privat")
        data, original_name = decrypt_file(
            encrypted,
            private_pem,
            request.form.get("password") or None,
        )
        mimetype = mimetypes.guess_type(original_name)[0] or "application/octet-stream"
        return send_download(
            data,
            original_name,
            mimetype,
            started,
            len(encrypted),
        )
    except RSAFileError as error:
        return render_page("dekripsi", str(error), 400)
    except HTTPException:
        raise
    except Exception:
        return render_page("dekripsi", "File rusak, terpotong, atau kunci tidak cocok.", 400)


@app.post("/encrypt-batch")
def encrypt_batch():
    try:
        uploaded_files = [f for f in request.files.getlist("files") if f and f.filename]
        if not uploaded_files:
            raise RSAFileError("Belum ada file yang dipilih untuk uji batch.")

        public_pem, _ = read_upload("pub", "Kunci publik")

        results = []
        archive = io.BytesIO()
        used_names = set()
        total_input = 0
        total_output = 0
        total_time_ms = 0.0

        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for uploaded in uploaded_files:
                raw_name = secure_filename(uploaded.filename) or "upload"
                data = uploaded.read()
                t0 = time.perf_counter()
                encrypted = encrypt_file(data, public_pem, raw_name)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0

                input_size = len(data)
                output_size = len(encrypted)
                overhead = output_size - input_size
                overhead_pct = (overhead / input_size * 100.0) if input_size else 0.0
                throughput_mbps = (
                    (input_size / (1024 * 1024)) / (elapsed_ms / 1000.0)
                    if elapsed_ms > 0
                    else 0.0
                )
                ext = os.path.splitext(raw_name)[1].lower() or "(tanpa ekstensi)"

                out_name = raw_name + EXT_ENC
                if out_name in used_names:
                    stem, suffix = os.path.splitext(raw_name)
                    idx = 2
                    while f"{stem}_{idx}{suffix}{EXT_ENC}" in used_names:
                        idx += 1
                    out_name = f"{stem}_{idx}{suffix}{EXT_ENC}"
                used_names.add(out_name)
                zip_file.writestr(out_name, encrypted)

                total_input += input_size
                total_output += output_size
                total_time_ms += elapsed_ms

                results.append(
                    {
                        "name": raw_name,
                        "ext": ext,
                        "input_bytes": input_size,
                        "output_bytes": output_size,
                        "overhead_bytes": overhead,
                        "overhead_pct": round(overhead_pct, 2),
                        "time_ms": round(elapsed_ms, 2),
                        "throughput_mbps": round(throughput_mbps, 2),
                    }
                )

        _prune_batch_results()
        batch_id = uuid.uuid4().hex[:12]
        if len(BATCH_RESULTS) >= 5:
            BATCH_RESULTS.pop(next(iter(BATCH_RESULTS)))
        BATCH_RESULTS[batch_id] = (time.time(), archive.getvalue())

        avg_throughput = (
            (total_input / (1024 * 1024)) / (total_time_ms / 1000.0)
            if total_time_ms > 0
            else 0.0
        )

        return jsonify(
            {
                "batch_id": batch_id,
                "results": results,
                "summary": {
                    "count": len(results),
                    "total_input_bytes": total_input,
                    "total_output_bytes": total_output,
                    "total_time_ms": round(total_time_ms, 2),
                    "avg_throughput_mbps": round(avg_throughput, 2),
                },
            }
        )
    except RSAFileError as error:
        return jsonify({"error": str(error)}), 400
    except HTTPException:
        raise
    except Exception:
        return jsonify({"error": "Sebagian atau seluruh file tidak bisa diproses."}), 400


@app.get("/download-batch/<batch_id>")
def download_batch(batch_id):
    _prune_batch_results()
    entry = BATCH_RESULTS.get(batch_id)
    if entry is None:
        return render_page("batch", "Hasil batch sudah kedaluwarsa atau tidak ditemukan.", 404)
    _, data = entry
    return send_download(data, f"hasil_uji_batch_{batch_id}.zip", "application/zip")


@app.errorhandler(413)
def request_too_large(_):
    if request.path.endswith("encrypt-batch"):
        return jsonify({"error": "Total ukuran upload melebihi batas maksimum 100 MB."}), 413
    tab = "dekripsi" if request.path.endswith("decrypt") else "enkripsi"
    return render_page(tab, "Ukuran file melebihi batas maksimum.", 413)


def find_free_port(start=5000):
    for port in range(start, start + 20):
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError("Tidak menemukan port yang kosong.")


def wait_for_server(port, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def run():
    global LOCATION
    port = find_free_port()

    try:
        from google.colab import output
    except ImportError:
        output = None

    def serve():
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)

    if output is not None:
        LOCATION = "Google Colab"
        threading.Thread(target=serve, daemon=True).start()
        if not wait_for_server(port):
            raise RuntimeError("Server tidak berhasil dijalankan.")
        print("Aplikasi siap. Klik tautan di bawah ini untuk membukanya di tab baru.")
        output.serve_kernel_port_as_window(port)
    else:
        print(f"Aplikasi berjalan. Buka http://127.0.0.1:{port} di browser.")
        print("Tekan Ctrl+C untuk berhenti.")
        serve()


if __name__ == "__main__":
    run()
