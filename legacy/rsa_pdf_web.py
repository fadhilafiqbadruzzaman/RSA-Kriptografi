# -*- coding: utf-8 -*-
"""
RSA untuk enkripsi dan dekripsi dokumen PDF (maks. 10 MB) - versi web, satu file.

Cara pakai di Google Colab:
    tempel seluruh kode ini ke satu sel, jalankan, lalu klik tautan yang muncul.
Cara pakai di komputer (Anaconda):
    simpan sebagai rsa_pdf_web.py, lalu:  python rsa_pdf_web.py
    dan buka alamat yang tampil di layar.

Skema yang dipakai adalah hibrida:
    1. isi PDF dienkripsi dengan AES-256-GCM (cepat dan mendeteksi file yang diubah)
    2. kunci AES-nya dienkripsi dengan kunci publik RSA (OAEP, SHA-256)
    3. keduanya disimpan dalam satu file berakhiran .rsaenc
RSA sendirian tidak bisa mengenkripsi file sebesar PDF, sebab RSA-2048 hanya
muat sekitar 190 byte per operasi.
"""
import io
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import zipfile
import mimetypes
from urllib.parse import quote

try:
    import cryptography  # noqa: F401
    import flask  # noqa: F401
except ImportError:  # di komputer lokal yang belum memasang paketnya
    subprocess.check_call(
        [sys.executable, "-m", "pip", "install", "-q", "flask", "cryptography"]
    )

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, render_template_string, request, send_file
from werkzeug.exceptions import HTTPException
from werkzeug.utils import secure_filename

# ===========================================================================
# BAGIAN 1 - LOGIKA RSA (bekerja pada bytes, tidak menyimpan apa pun ke disk)
# ===========================================================================
MAX_SIZE_BYTES = 10 * 1024 * 1024      # batas 10 MB untuk file asli
MAGIC = b"RSAFILE01"                   # format file terenkripsi generik
LEGACY_MAGIC = b"RSAPDF01"             # kompatibilitas file PDF lama
EXT_ENC = ".rsaenc"
PDF_SIGNATURE = b"%PDF-"
OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


class RSAPDFError(Exception):
    """Kesalahan yang pesannya boleh langsung ditampilkan ke pengguna."""


def generate_keys(bits=3072, password=None):
    """Buat pasangan kunci RSA. Mengembalikan (kunci_privat_pem, kunci_publik_pem)."""
    if bits not in (2048, 3072, 4096):
        raise RSAPDFError("Ukuran kunci harus 2048, 3072, atau 4096 bit.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    if password:
        enc = serialization.BestAvailableEncryption(password.encode("utf-8"))
    else:
        enc = serialization.NoEncryption()
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc,
    )
    pub_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def load_public_key(pem):
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError):
        raise RSAPDFError("File kunci publik tidak valid (harus format PEM).")
    if not isinstance(key, rsa.RSAPublicKey):
        raise RSAPDFError("Kunci yang dipilih bukan kunci RSA.")
    return key


def load_private_key(pem, password=None):
    try:
        pw = password.encode("utf-8") if password else None
        key = serialization.load_pem_private_key(pem, password=pw)
    except TypeError:
        if password:
            raise RSAPDFError(
                "Kunci privat ini tidak memakai password. Kosongkan kolom password."
            )
        raise RSAPDFError("Kunci privat dilindungi password; password wajib diisi.")
    except ValueError:
        raise RSAPDFError("Password salah atau file kunci privat tidak valid.")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise RSAPDFError("Kunci yang dipilih bukan kunci RSA.")
    return key


def check_size(size, label):
    if size == 0:
        raise RSAPDFError(f"{label} kosong.")
    if size > MAX_SIZE_BYTES:
        mb = size / (1024 * 1024)
        raise RSAPDFError(
            f"{label} berukuran {mb:.2f} MB ({size:,} byte), "
            f"melebihi batas maksimum 10 MB ({MAX_SIZE_BYTES:,} byte)."
        )


# Susunan file generik .rsaenc:
#   MAGIC 9 byte
#   [2 byte] panjang kunci AES terenkripsi
#   [N byte] kunci AES-256 terenkripsi RSA-OAEP
#   [12 byte] nonce AES-GCM
#   [4 byte] panjang metadata
#   [metadata UTF-8] nama file asli
#   [data] ciphertext + tag 16 byte

def encrypt_file(data, pub_pem, original_name="file"):
    check_size(len(data), "File")
    public_key = load_public_key(pub_pem)

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    metadata = original_name.encode("utf-8")[:2048]
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, MAGIC + metadata)
    wrapped_key = public_key.encrypt(aes_key, OAEP)
    return (MAGIC + struct.pack(">H", len(wrapped_key)) + wrapped_key + nonce
            + struct.pack(">I", len(metadata)) + metadata + ciphertext)


def decrypt_file(blob, priv_pem, password=None):
    check_size(len(blob), "File terenkripsi")
    private_key = load_private_key(priv_pem, password)

    # Format lama untuk kompatibilitas PDF
    if blob.startswith(LEGACY_MAGIC):
        pos = len(LEGACY_MAGIC)
        if len(blob) < pos + 2:
            raise RSAPDFError("File terenkripsi terpotong atau rusak.")
        (klen,) = struct.unpack(">H", blob[pos:pos + 2])
        pos += 2
        if len(blob) < pos + klen + 12 + 16:
            raise RSAPDFError("File terenkripsi terpotong atau rusak.")
        wrapped_key = blob[pos:pos + klen]
        nonce = blob[pos + klen:pos + klen + 12]
        ciphertext = blob[pos + klen + 12:]
        try:
            aes_key = private_key.decrypt(wrapped_key, OAEP)
            data = AESGCM(aes_key).decrypt(nonce, ciphertext, LEGACY_MAGIC + b"")
        except (ValueError, InvalidTag):
            raise RSAPDFError("Kunci tidak cocok atau file rusak/modifikasi terdeteksi.")
        if not data.startswith(PDF_SIGNATURE):
            raise RSAPDFError("Hasil dekripsi bukan PDF yang valid.")
        return data, "dokumen.pdf"

    if not blob.startswith(MAGIC):
        raise RSAPDFError("Format file tidak dikenali (bukan file .rsaenc dari aplikasi ini).")
    pos = len(MAGIC)
    if len(blob) < pos + 2:
        raise RSAPDFError("File terenkripsi terpotong atau rusak.")
    (klen,) = struct.unpack(">H", blob[pos:pos + 2])
    pos += 2
    if len(blob) < pos + klen + 12 + 4:
        raise RSAPDFError("File terenkripsi terpotong atau rusak.")
    wrapped_key = blob[pos:pos + klen]
    pos += klen
    nonce = blob[pos:pos + 12]
    pos += 12
    (metadata_len,) = struct.unpack(">I", blob[pos:pos + 4])
    pos += 4
    if metadata_len > 2048 or len(blob) < pos + metadata_len + 16:
        raise RSAPDFError("Metadata file rusak atau format tidak dikenali.")
    try:
        original_name = blob[pos:pos + metadata_len].decode("utf-8")
    except UnicodeDecodeError:
        raise RSAPDFError("Nama file asli tidak valid.")
    metadata_name = blob[pos:pos + metadata_len]
    pos += metadata_len
    ciphertext = blob[pos:]

    try:
        aes_key = private_key.decrypt(wrapped_key, OAEP)
        data = AESGCM(aes_key).decrypt(nonce, ciphertext, MAGIC + metadata_name)
    except (ValueError, InvalidTag):
        raise RSAPDFError("Kunci tidak cocok atau file rusak/modifikasi terdeteksi.")
    if not original_name:
        original_name = "file_terdekripsi"
    return data, secure_filename(original_name) or "file_terdekripsi"


# Alias agar pemanggil lama tetap dapat dipakai
def encrypt_pdf(pdf, pub_pem):
    return encrypt_file(pdf, pub_pem, "dokumen.pdf")


def decrypt_pdf(blob, priv_pem, password=None):
    data, _ = decrypt_file(blob, priv_pem, password)
    return data


# ===========================================================================
# BAGIAN 3 - TAMPILAN WEB (Flask)
# ===========================================================================
app = Flask(__name__)
# PDF maks 10 MB, ditambah sedikit ruang untuk file kunci dan header form
app.config["MAX_CONTENT_LENGTH"] = 12 * 1024 * 1024
LOKASI = "komputer ini"          # diganti menjadi "Google Colab" saat jalan di Colab

TEMPLATE = """<!doctype html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RSA PDF</title>
<style>
  * { box-sizing: border-box; }
  :root { --primary: #1f4e79; --primary-dark: #173e61; --accent: #2e6fb5; --line: #d7e0ea; }
  body { margin: 0; background: #eef2f7; color: #1d2733;
         font-family: "Segoe UI", Arial, sans-serif; }
  header { background: linear-gradient(135deg, #1f3a5f, #2e6fb5); color: #fff;
           padding: 20px 24px; box-shadow: 0 2px 10px rgba(31,58,95,.18); }
  header h1 { margin: 0; font-size: 21px; }
  header p { margin: 5px 0 0; font-size: 13px; opacity: .82; }
  main { max-width: 820px; margin: 24px auto; padding: 0 16px 40px; }
  nav { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin-bottom: 14px; }
  nav button { border: 1px solid var(--line); background: #fff; padding: 11px 10px;
               border-radius: 8px; cursor: pointer; font-size: 14px; transition: .15s; }
  nav button:hover { border-color: #98aec7; background: #f8fafc; }
  nav button.on { background: var(--primary); color: #fff; border-color: var(--primary);
                  box-shadow: 0 3px 8px rgba(31,78,121,.18); }
  .panel { display: none; background: #fff; border: 1px solid var(--line);
           border-radius: 10px; padding: 22px; box-shadow: 0 5px 18px rgba(30,45,70,.06); }
  .panel.on { display: block; }
  h2 { margin: 0 0 6px; font-size: 18px; }
  .ket { margin: 0 0 16px; font-size: 13.5px; color: #55606e; line-height: 1.55; }
  label { display: block; margin: 12px 0 5px; font-size: 13.5px; font-weight: 600; }
  input[type=file], input[type=text], input[type=password], input[type=number],
  select { width: 100%; padding: 9px 10px; border: 1px solid #bfcbd9; border-radius: 7px;
           font-size: 14px; background: #fff; }
  input:focus, select:focus { outline: none; border-color: #4e89c7; box-shadow: 0 0 0 3px rgba(46,111,181,.12); }
  .baris { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
  .aksi { margin-top: 16px; padding: 10px 18px; border: 0; border-radius: 7px;
          background: var(--accent); color: #fff; font-size: 14px; cursor: pointer; font-weight: 600; }
  .aksi:hover { background: var(--primary-dark); }
  .aksi:disabled { background: #91a2b5; cursor: wait; }
  .password-wrap { display: flex; align-items: stretch; }
  .password-wrap input { border-radius: 7px 0 0 7px; }
  .toggle-password { width: 48px; border: 1px solid #bfcbd9; border-left: 0; border-radius: 0 7px 7px 0;
                     background: #f7f9fc; color: #4a5a6b; cursor: pointer; font-size: 16px; }
  .toggle-password:hover { background: #edf2f7; }
  .status { min-height: 20px; margin: 10px 0 0; color: #55606e; font-size: 13px; }
  .status.done { color: #24724a; }
  .status.busy { color: #2e6fb5; }
  .error { background: #fdecea; border: 1px solid #f1b0a8; color: #8a2a1f;
           padding: 10px 14px; border-radius: 7px; margin-bottom: 12px; }
  table { border-collapse: collapse; width: 100%; margin-top: 10px; font-size: 13.5px; }
  th, td { border: 1px solid #d6dde8; padding: 7px 8px; text-align: left; }
  th { background: #e8eef6; }
  code { background: #eef1f5; padding: 1px 5px; border-radius: 4px; }
  @media (max-width: 620px) {
    nav { grid-template-columns: repeat(2, 1fr); }
    .baris { grid-template-columns: 1fr; }
  }
</style>
</head>
<body>
<header>
  <h1>RSA untuk Semua Jenis File</h1>
  <p>Enkripsi dan dekripsi file hingga 10 MB. Mendukung dokumen, gambar, video, audio, dan lainnya.
     Berjalan di {{ lokasi }}; file diproses di memori dan tidak disimpan.</p>
</header>
<main>
  {% if error %}<div class="error">{{ error }}</div>{% endif %}
  <nav>
    <button type="button" data-tab="kunci">1. Buat kunci</button>
    <button type="button" data-tab="enkripsi">2. Enkripsi</button>
    <button type="button" data-tab="dekripsi">3. Dekripsi</button>
    <button type="button" data-tab="riwayat">4. Riwayat</button>
  </nav>

  <section class="panel" id="kunci">
    <h2>Buat pasangan kunci</h2>
    <p class="ket">Hasilnya berupa file zip berisi <code>public_key.pem</code> (boleh
      dibagikan ke pengirim) dan <code>private_key.pem</code> (simpan sendiri, jangan
      dikirim ke siapa pun).</p>
    <form method="post" action="genkey">
      <div class="baris">
        <div>
          <label for="bits">Ukuran kunci</label>
          <select name="bits" id="bits">
            <option value="2048">2048 bit</option>
            <option value="3072" selected>3072 bit</option>
            <option value="4096">4096 bit (lebih lama dibuat)</option>
          </select>
        </div>
        <div>
          <label for="pw">Password kunci privat (disarankan)</label>
          <div class="password-wrap">
            <input type="password" name="password" id="pw" autocomplete="new-password">
            <button type="button" class="toggle-password" data-target="pw" aria-label="Tampilkan password" title="Tampilkan/sembunyikan password">👁</button>
          </div>
        </div>
      </div>
      <button class="aksi" type="submit">Buat dan unduh kunci</button>
      <p class="status" id="status-kunci"></p>
    </form>
  </section>

  <section class="panel" id="enkripsi">
    <h2>Enkripsi File</h2>
    <p class="ket">Pilih file apa pun (dokumen, gambar, video, audio, arsip, atau lainnya). Ukuran maksimal <b>10 MB</b>. Hasilnya file berakhiran <code>.rsaenc</code>.</p>
    <form method="post" action="encrypt" enctype="multipart/form-data">
      <label for="file-asli">File yang akan dienkripsi (maks 10 MB)</label>
      <input type="file" name="file" id="file-asli" data-max="10485760" required>
      <label for="pub">Kunci publik (.pem)</label>
      <input type="file" name="pub" id="pub" accept=".pem" required>
      <button class="aksi" type="submit">Enkripsi dan unduh</button>
      <p class="status" id="status-enkripsi"></p>
    </form>
  </section>

  <section class="panel" id="dekripsi">
    <h2>Dekripsi File</h2>
    <p class="ket">Pakai kunci privat yang pasangannya dipakai saat enkripsi. Nama dan tipe file asli akan dipulihkan saat tersedia.</p>
    <form method="post" action="decrypt" enctype="multipart/form-data">
      <label for="enc">File terenkripsi (.rsaenc)</label>
      <input type="file" name="enc" id="enc" accept=".rsaenc" required>
      <label for="priv">Kunci privat (.pem)</label>
      <input type="file" name="priv" id="priv" accept=".pem" required>
      <label for="pw2">Password kunci privat (kosongkan jika tidak ada)</label>
      <div class="password-wrap">
        <input type="password" name="password" id="pw2" autocomplete="off">
        <button type="button" class="toggle-password" data-target="pw2" aria-label="Tampilkan password" title="Tampilkan/sembunyikan password">👁</button>
      </div>
      <button class="aksi" type="submit">Dekripsi dan unduh</button>
      <p class="status" id="status-dekripsi"></p>
    </form>
  </section>

  <section class="panel" id="riwayat">
    <h2>Riwayat Enkripsi/Dekripsi</h2>
    <p class="ket">Daftar file yang pernah dienkripsi atau didekripsi dalam sesi ini.</p>
    <div id="daftar-riwayat"></div>
  </section>

</main>
<script>
  var tab = "{{ tab }}";
  function buka(nama) {
    document.querySelectorAll(".panel").forEach(function (p) {
      p.classList.toggle("on", p.id === nama);
    });
    document.querySelectorAll("nav button").forEach(function (b) {
      b.classList.toggle("on", b.dataset.tab === nama);
    });
  }
  document.querySelectorAll("nav button").forEach(function (b) {
    b.addEventListener("click", function () { buka(b.dataset.tab); });
  });

  document.querySelectorAll(".toggle-password").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = document.getElementById(button.dataset.target);
      var tampil = input.type === "password";
      input.type = tampil ? "text" : "password";
      button.setAttribute("aria-label", tampil ? "Sembunyikan password" : "Tampilkan password");
    });
  });

  document.querySelectorAll("form").forEach(function (f) {
    f.addEventListener("submit", function (ev) {
      f.querySelectorAll("input[type=file][data-max]").forEach(function (i) {
        if (i.files[0] && i.files[0].size > Number(i.dataset.max)) {
          alert("Ukuran file melebihi 10 MB.");
          ev.preventDefault();
        }
      });

      if (f.action.endsWith("/genkey") || f.action.endsWith("/encrypt") || f.action.endsWith("/decrypt")) {
        ev.preventDefault();
        var statusId = f.action.endsWith("/genkey") ? "status-kunci" :
                       (f.action.endsWith("/encrypt") ? "status-enkripsi" : "status-dekripsi");
        var status = document.getElementById(statusId);
        var tombol = f.querySelector(".aksi");
        var mulai = Date.now();
        var timer = setInterval(function () {
          status.className = "status busy";
          status.textContent = "Sedang diproses... " + ((Date.now() - mulai) / 1000).toFixed(1) + " detik";
        }, 100);
        tombol.disabled = true;
        status.className = "status busy";
        status.textContent = "Sedang diproses... 0.0 detik";

        fetch(f.action, { method: "POST", body: new FormData(f) })
          .then(function (res) {
            if (!res.ok) return res.text().then(function (html) {
              document.open(); document.write(html); document.close();
              throw new Error("Permintaan ditolak");
            });
            var ukuranInput = res.headers.get("X-Input-Size");
            var ukuranOutput = res.headers.get("X-Output-Size");
            var ringkasanUkuran = "";
            if (ukuranInput && ukuranOutput) {
              var inputByte = Number(ukuranInput);
              var outputByte = Number(ukuranOutput);
              if (f.action.endsWith("/encrypt")) {
                ringkasanUkuran = " File: " + formatByte(inputByte) + " → RSAENC: " + formatByte(outputByte) + "; ukuran berubah " + formatByte(outputByte - inputByte) + ".";
              } else if (f.action.endsWith("/decrypt")) {
                ringkasanUkuran = " RSAENC: " + formatByte(inputByte) + " → File: " + formatByte(outputByte) + ".";
              }
            }
            var header = res.headers.get("X-Processing-Time-Ms");
            var waktu = header ? (Number(header) / 1000).toFixed(2) : ((Date.now() - mulai) / 1000).toFixed(2);
            return res.blob().then(function (blob) {
              var disposition = res.headers.get("Content-Disposition") || "";
              var match = disposition.match(/filename="?([^";]+)"?/i);
              var nama = match ? match[1] : "hasil-unduhan";
              var url = URL.createObjectURL(blob);
              var link = document.createElement("a");
              link.href = url;
              link.download = nama;
              document.body.appendChild(link);
              link.click();
              link.remove();
              setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
              clearInterval(timer);
              tombol.disabled = false;
              status.className = "status done";
              status.textContent = "Selesai" + ringkasanUkuran + " — waktu pemrosesan: " + waktu + " detik.";
              var jenis = f.action.endsWith("/encrypt") ? "Enkripsi" : "Dekripsi";
              tambahRiwayat(jenis, nama, Number(ukuranInput || blob.size), Number(ukuranOutput || blob.size));
            });
          })
          .catch(function () {
            clearInterval(timer);
            tombol.disabled = false;
          });
      }
    });
  });
  muatRiwayat();
  buka(tab);

  function formatByte(ukuran) {
    var b = Number(ukuran);
    if (b < 1024) return b + " byte";
    if (b < 1024 * 1024) return (b / 1024).toFixed(2) + " KB (" + b + " byte)";
    return (b / 1024 / 1024).toFixed(2) + " MB (" + b + " byte)";
  }

  function togglePassword(id) {
    const input = document.getElementById(id);
    const type = input.getAttribute("type") === "password" ? "text" : "password";
    input.setAttribute("type", type);
  }

  function muatRiwayat() {
    var data = JSON.parse(localStorage.getItem("rsa_riwayat") || "[]");
    var target = document.getElementById("daftar-riwayat");
    if (!data.length) {
      target.innerHTML = '<p class="ket">Belum ada aktivitas.</p>'; return;
    }
    var html = '<table><tr><th>Waktu</th><th>Kegiatan</th><th>Nama hasil</th><th>Ukuran</th></tr>';
    data.forEach(function (r) {
      html += '<tr><td>' + r.waktu + '</td><td>' + r.jenis + '</td><td><code>' + r.nama + '</code></td><td>' + r.ukuran + '</td></tr>';
    });
    html += '</table><button type="button" class="aksi" onclick="hapusRiwayat()">Hapus riwayat</button>';
    target.innerHTML = html;
  }
  function tambahRiwayat(jenis, nama, inputByte, outputByte) {
    var data = JSON.parse(localStorage.getItem("rsa_riwayat") || "[]");
    data.unshift({ waktu: new Date().toLocaleString("id-ID"), jenis: jenis, nama: nama,
                   ukuran: formatByte(inputByte) + ' → ' + formatByte(outputByte) });
    localStorage.setItem("rsa_riwayat", JSON.stringify(data.slice(0, 50)));
    muatRiwayat();
  }
  function hapusRiwayat() {
    localStorage.removeItem("rsa_riwayat");
    muatRiwayat();
  }
</script>
</body>
</html>
"""


def tampil(tab="kunci", error=None, status=200):
    html = render_template_string(
        TEMPLATE, tab=tab, error=error, lokasi=LOKASI
    )
    return html, status


def baca_upload(nama_field, label):
    """Baca file upload langsung ke memori. Mengembalikan (isi_bytes, nama_aman)."""
    f = request.files.get(nama_field)
    if f is None or not f.filename:
        raise RSAPDFError(f"{label} belum dipilih.")
    return f.read(), secure_filename(f.filename) or "upload"


def kirim(data, nama_unduhan, mimetype, waktu_mulai=None, ukuran_input=None):
    response = send_file(
        io.BytesIO(data), as_attachment=True, download_name=nama_unduhan, mimetype=mimetype
    )
    response.headers["X-Output-Size"] = str(len(data))
    if ukuran_input is not None:
        response.headers["X-Input-Size"] = str(ukuran_input)
    if waktu_mulai is not None:
        response.headers["X-Processing-Time-Ms"] = str(round((time.perf_counter() - waktu_mulai) * 1000))
    return response


@app.get("/")
def index():
    return tampil()


@app.post("/genkey")
def genkey():
    mulai = time.perf_counter()
    try:
        bits = int(request.form.get("bits", "3072"))
        priv, pub = generate_keys(bits, request.form.get("password") or None)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("private_key.pem", priv)
            z.writestr("public_key.pem", pub)
        return kirim(buf.getvalue(), "kunci_rsa.zip", "application/zip", mulai)
    except (RSAPDFError, ValueError) as e:
        return tampil("kunci", str(e), status=400)


@app.post("/encrypt")
def encrypt():
    mulai = time.perf_counter()
    try:
        data, nama = baca_upload("file", "File")
        pub, _ = baca_upload("pub", "Kunci publik")
        hasil = encrypt_file(data, pub, nama)
        return kirim(hasil, nama + EXT_ENC, "application/octet-stream", mulai, len(data))
    except RSAPDFError as e:
        return tampil("enkripsi", str(e), status=400)
    except HTTPException:
        raise
    except Exception:
        return tampil("enkripsi", "File tidak bisa diproses.", status=400)


@app.post("/decrypt")
def decrypt():
    mulai = time.perf_counter()
    try:
        enc, nama_enc = baca_upload("enc", "File terenkripsi")
        priv, _ = baca_upload("priv", "Kunci privat")
        hasil, nama_asli = decrypt_file(enc, priv, request.form.get("password") or None)
        if nama_asli.endswith(EXT_ENC):
            nama_asli = nama_asli[:-len(EXT_ENC)]
        mimetype = mimetypes.guess_type(nama_asli)[0] or "application/octet-stream"
        return kirim(hasil, nama_asli, mimetype, mulai, len(enc))
    except RSAPDFError as e:
        return tampil("dekripsi", str(e), status=400)
    except HTTPException:
        raise
    except Exception:
        return tampil("dekripsi", "File tidak bisa diproses. Mungkin rusak atau terpotong.", status=400)
    


@app.errorhandler(413)
def terlalu_besar(_):
    tab = "dekripsi" if request.path.endswith("decrypt") else "enkripsi"
    return tampil(tab, "Ukuran file melebihi batas. Ukuran file maksimal 10 MB.", status=413)


# ===========================================================================
# BAGIAN 4 - MENJALANKAN APLIKASI (otomatis mengenali Colab atau komputer lokal)
# ===========================================================================
def port_kosong(mulai=5000):
    for port in range(mulai, mulai + 20):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:  # tidak ada yang mendengarkan
                return port
    raise RuntimeError("Tidak menemukan port yang kosong.")


def tunggu_server(port, batas_detik=10):
    akhir = time.time() + batas_detik
    while time.time() < akhir:
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.2)
    return False


def jalankan():
    global LOKASI
    port = port_kosong()
    try:
        from google.colab import output  # hanya ada di Google Colab
    except ImportError:
        output = None

    def layani():
        app.run(host="127.0.0.1", port=port, debug=False, use_reloader=False)

    if output is not None:
        LOKASI = "Google Colab"
        threading.Thread(target=layani, daemon=True).start()
        if not tunggu_server(port):
            raise RuntimeError("Server tidak berhasil dijalankan.")
        print("Aplikasi siap. Klik tautan di bawah ini untuk membukanya di tab baru.")
        # Jika tampilan di tab baru bermasalah, ganti dengan baris di bawahnya:
        # output.serve_kernel_port_as_iframe(port, height=700)
        output.serve_kernel_port_as_window(port)
    else:
        print(f"Aplikasi berjalan. Buka http://127.0.0.1:{port} di browser.")
        print("Tekan Ctrl+C untuk berhenti.")
        layani()


if __name__ == "__main__":
    jalankan()
