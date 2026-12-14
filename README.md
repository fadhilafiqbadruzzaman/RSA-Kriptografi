# Enkripsi RSA File (Hibrida RSA-OAEP + AES-256-GCM)

Aplikasi web berbasis Flask untuk mengenkripsi dan mendekripsi **semua jenis file** menggunakan skema kriptografi hibrida:
- **AES-256-GCM** untuk mengenkripsi isi file dengan cepat sekaligus menjaga integritas data.
- **RSA-OAEP (SHA-256)** untuk membungkus/mengenkripsi kunci AES (mendukung ukuran kunci 2048, 3072, dan 4096 bit).

### Fitur Utama
1. **Buat Kunci:** Membuat pasangan kunci RSA (`public_key.pem` & `private_key.pem`) dalam arsip `.zip` (opsional dengan password).
2. **Enkripsi & Dekripsi Tunggal:** Mendukung semua jenis file (maks. 10 MB per file) dengan format keluaran `.rsaenc`.
3. **Uji Batch (Penelitian Performa):** Mengenkripsi banyak file sekaligus (misal 10 file dengan ukuran dan tipe berbeda, total maks. 100 MB), menampilkan tabel metrik (ukuran asli, terenkripsi, overhead, waktu proses `ms`, dan kecepatan `MB/s`), serta mendukung **Export CSV** dan **Download Semua (.zip)**.
4. **Riwayat:** Mencatat aktivitas enkripsi/dekripsi secara lokal di browser.

---

## Persyaratan & Cek Sebelum Install

Pastikan **Python 3.10+** dan **pip** sudah terpasang di sistem sebelum menjalankan aplikasi.

- **Windows (PowerShell / CMD):**
  ```powershell
  python --version
  pip --version
  ```
- **Ubuntu / Linux:**
  ```bash
  python3 --version
  pip3 --version
  ```

Library Python yang dibutuhkan:
- `flask`
- `cryptography`

---

## Cara Menjalankan

### 1. Windows PowerShell
```powershell
# 1. Buat virtual environment
python -m venv .venv

# 2. Aktifkan virtual environment
.\.venv\Scripts\Activate.ps1

# 3. Install dependensi
pip install -r requirements.txt

# 4. Jalankan aplikasi
python app.py
```

### 2. Windows Command Prompt (CMD)
```cmd
:: 1. Buat virtual environment
python -m venv .venv

:: 2. Aktifkan virtual environment
.venv\Scripts\activate.bat

:: 3. Install dependensi
pip install -r requirements.txt

:: 4. Jalankan aplikasi
python app.py
```

### 3. Ubuntu / Linux
```bash
# 1. Pastikan modul venv tersedia (jika belum)
sudo apt update && sudo apt install -y python3-venv python3-pip

# 2. Buat virtual environment
python3 -m venv .venv

# 3. Aktifkan virtual environment
source .venv/bin/activate

# 4. Install dependensi
pip install -r requirements.txt

# 5. Jalankan aplikasi
python3 app.py
```

Setelah dijalankan, buka alamat yang muncul di terminal (biasanya `http://127.0.0.1:5000`) melalui browser.
