# Aplikasi Enkripsi File RSA

Aplikasi web ini mengenkripsi file apa pun hingga 10 MB menggunakan kombinasi AES-256-GCM dan RSA-OAEP. Hasilnya berupa file `.rsaenc`. Nama file asli tersimpan di metadata terenkripsi dan dipulihkan saat dekripsi.

## Struktur proyek

- `app.py` — route, upload/download, dan server Flask.
- `crypto_core.py` — pembuatan kunci, enkripsi, dekripsi, dan validasi format.
- `templates/index.html` — struktur tampilan.
- `static/style.css` — gaya/tampilan responsif.
- `static/app.js` — tab, status proses, unduhan, dan riwayat browser.
- `README.md` — petunjuk pemasangan dan penggunaan.

Jalankan aplikasi terbaru memakai `app.py`, bukan `rsa_pdf_web.py`.

## Persyaratan

- Python 3.10 atau lebih baru.
- `pip` untuk memasang paket Python.
- Flask untuk server web.
- cryptography untuk AES-GCM dan RSA.
- Browser modern.

Versi yang direkomendasikan: **Python 3.12 atau 3.13**. Versi yang diuji saat ini adalah Python 3.13.0, Flask 3.1.3, cryptography 51.0.1, dan pip 24.2 atau lebih baru.

## Cek dahulu sebelum memasang

Masuk ke folder proyek.

### PowerShell

```powershell
cd "d:\KULIAH\pandasApp\Perkuliahan\Khusus Doc atau Pdf\Semester 5\Kriptografi\Ujicoba"
python --version
python -m pip --version
```

Jika `python` tidak dikenali, coba `py -3 --version`.

### CMD

```bat
cd /d "d:\KULIAH\pandasApp\Perkuliahan\Khusus Doc atau Pdf\Semester 5\Kriptografi\Ujicoba"
python --version
python -m pip --version
```

Jika `python` tidak dikenali, coba `py -3 --version`.

### Ubuntu

```bash
cd "/path/menuju/Ujicoba"
python3 --version
python3 -m pip --version
```

Jika Python atau paket virtual environment belum tersedia:

```bash
sudo apt update
sudo apt install python3 python3-pip python3-venv
```

## Cek paket yang sudah terpasang

### PowerShell atau CMD

```powershell
python -c "import importlib.metadata as m; print('Flask:', m.version('flask')); print('cryptography:', m.version('cryptography'))"
```

### Ubuntu

```bash
python3 -c "import importlib.metadata as m; print('Flask:', m.version('flask')); print('cryptography:', m.version('cryptography'))"
```

Jika muncul `PackageNotFoundError`, paket tersebut belum terpasang.

## Jalankan di Windows PowerShell

1. Masuk ke folder proyek:

```powershell
cd "d:\KULIAH\pandasApp\Perkuliahan\Khusus Doc atau Pdf\Semester 5\Kriptografi\Ujicoba"
```

2. Buat lingkungan virtual:

```powershell
python -m venv .venv
```

3. Aktifkan:

```powershell
.\.venv\Scripts\Activate.ps1
```

Jika kebijakan eksekusi PowerShell menolak script:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

4. Pasang paket yang diperlukan:

```powershell
python -m pip install --upgrade pip
python -m pip install flask cryptography
```

5. Jalankan dan buka alamat yang ditampilkan:

```powershell
python app.py
```

Biasanya: `http://127.0.0.1:5000`.

## Jalankan di Windows CMD

1. Masuk ke folder proyek:

```bat
cd /d "d:\KULIAH\pandasApp\Perkuliahan\Khusus Doc atau Pdf\Semester 5\Kriptografi\Ujicoba"
```

2. Buat dan aktifkan lingkungan virtual:

```bat
python -m venv .venv
.venv\Scripts\activate.bat
```

3. Pasang paket:

```bat
python -m pip install --upgrade pip
python -m pip install flask cryptography
```

4. Jalankan:

```bat
python app.py
```

Keluar dari lingkungan virtual:

```bat
deactivate
```

## Jalankan di Ubuntu

1. Masuk ke folder proyek:

```bash
cd "/path/menuju/Ujicoba"
```

2. Buat lingkungan virtual:

```bash
python3 -m venv .venv
```

Jika modul `venv` belum tersedia:

```bash
sudo apt install python3-venv
python3 -m venv .venv
```

3. Aktifkan:

```bash
source .venv/bin/activate
```

4. Pasang paket:

```bash
python -m pip install --upgrade pip
python -m pip install flask cryptography
```

5. Jalankan:

```bash
python app.py
```

Keluar dari lingkungan virtual:

```bash
deactivate
```

## Membuka aplikasi

Server mencoba port mulai dari 5000 dan menampilkan alamat aktual di terminal. Buka alamat `http://127.0.0.1:5000` atau alamat port lain yang ditampilkan. Tekan `Ctrl+C` untuk menghentikan server.

## Cara menggunakan

### Membuat kunci

1. Buka tab **Buat kunci**.
2. Pilih ukuran kunci 2048, 3072, atau 4096 bit.
3. Isi password bila ingin melindungi kunci privat.
4. Unduh ZIP berisi `public_key.pem` dan `private_key.pem`.

### Mengenkripsi

1. Buka tab **Enkripsi**.
2. Pilih file sampai maksimal 10 MB.
3. Pilih kunci publik penerima.
4. Unduh file hasil berakhiran `.rsaenc`.

### Mendekripsi

1. Buka tab **Dekripsi**.
2. Pilih file `.rsaenc`.
3. Pilih kunci privat yang cocok.
4. Isi password kunci privat bila diperlukan.
5. Unduh file dengan nama asli.

## Periksa program

Dengan lingkungan virtual aktif:

```text
python -m py_compile app.py crypto_core.py
```

## Jika mengalami masalah

### Python atau py tidak dikenal

Pasang Python dan aktifkan opsi **Add Python to PATH** saat pemasangan di Windows. Untuk Ubuntu, jalankan:

```bash
sudo apt install python3 python3-pip python3-venv
```

### Flask atau cryptography tidak tersedia

Pasang ulang di lingkungan virtual:

```text
python -m pip install --upgrade flask cryptography
```

### Port sudah digunakan

Aplikasi otomatis mencoba port berikutnya, jadi gunakan alamat baru yang ditampilkan terminal.

### Script aktivasi ditolak PowerShell

Gunakan:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Catatan keamanan

- Jangan membagikan `private_key.pem`.
- Simpan cadangan kunci privat dan password.
- Tanpa kunci privat dan password yang benar, file tidak dapat dibuka.
- File diproses di memori dan tidak disimpan permanen oleh aplikasi.
- Server Flask bawaan hanya untuk pengembangan atau penggunaan lokal, bukan server produksi internet.

## Lisensi

Proyek ini dibuat oleh **Fadhil Afiq Badruzzaman** dan menggunakan lisensi [MIT License](LICENSE). Lisensi MIT memperbolehkan penggunaan, modifikasi, dan distribusi, selama pemberitahuan hak cipta dan teks lisensi tetap disertakan.
