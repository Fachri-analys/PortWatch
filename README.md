<p align="center">
  <img src="docs/assets/logo.svg" alt="PortWatch Logo" width="96" height="96">
</p>

<h1 align="center">PortWatch</h1>

<p align="center">
  Toolkit keamanan siber untuk audit perangkat USB/HID, deteksi BadUSB &amp; eksfiltrasi data,<br>
  validasi kontrol endpoint Windows, serta pemantauan multi-komputer di jaringan lokal (LAN).
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-2.1.1-0f172a?style=flat-square">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-047857?style=flat-square">
  <img alt="Tests" src="https://img.shields.io/badge/tests-393%20passed-047857?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-334155?style=flat-square">
</p>

---

## Tampilan

Antarmuka web menggunakan desain **Experimental Editorial Brutalism** (kanvas Vermilion `#F04424`, tipografi besar Pale Lavender `#E5D8F5`, layout asimetris, dan kontras tinggi).

### Web Dashboard
![PortWatch Web Dashboard](docs/assets/ui-dashboard.png)

### Fleet & LAN Targets (`/fleet`)
![PortWatch Fleet LAN Targets](docs/assets/ui-fleet.png)

### CLI Interaktif
![PortWatch CLI Screenshot](docs/assets/cli-screenshot.svg)

---

## Kegunaan Setiap Fitur

| Fitur / Modul | Kegunaan Singkat |
| :--- | :--- |
| **USB & HID Reconnaissance** | Mendata perangkat USB/HID aktif dan historis di Windows (Registry, `CM_Locate_DevNodeW`, SetupAPI), Linux (`/sys/bus/usb/devices`), dan macOS (`system_profiler`), lengkap dengan kamus vendor offline (`usb_vendors.py`). |
| **HID / BadUSB Assessment** | Mengenali pola mikrokontroler terprogram (`Arduino`, `Teensy`, `Digispark`, `Pico`), perangkat komposit HID + `USBSTOR`, dan spoofing identitas vendor tanpa memicu false positive pada webcam/audio/printer sah. |
| **GoodUSB & KeystrokeShield** | Memeriksa kecocokan peran perangkat dengan driver yang aktif (*GoodUSB*) dan mendeteksi injeksi ketikan cepat maupun lambat (`CV < 0.15`, cooldown alert 15 detik). |
| **Exfiltration & Covert Channel** | Mendeteksi media penyimpanan aktif di luar allowlist saat `Deny_Write` tidak aktif, kanal `RNDIS`/`USB Serial`, serta penulisan file baru/sensitif di drive removable sambil mengabaikan metadata OS. |
| **Post-Unplug Forensics** | Melacak jejak file dari flashdisk yang sudah dicabut lewat `Recent\*.lnk`, atribusi proses/user via Security Event `4688`/`4663`, dan status kesiapan NTFS USN Journal. |
| **Non-USB Physical Vectors** | Mengecek kebijakan Kernel DMA Protection (`DmaGuard`), Bluetooth HID aktif, dan pembaca kartu SD/MMC yang bisa melewati aturan `USBSTOR`. |
| **Canary Tripwire & DFIR Hunt** | Menyebar file umpan ber-hash SHA-256 untuk mendeteksi penyalinan ke drive removable (`CRITICAL`), mengumpulkan artefak `MountedDevices`/`USBSTOR`, dan mengekspor aturan bergaya USBGuard untuk Linux. |
| **Security Control Validation** | Memeriksa 12 kontrol keamanan Windows secara paralel (~9 detik): Autorun, Write-Block USB, Defender, BitLocker, UAC, SMBv1, RDP NLA, Firewall, WDigest, dan Windows Update. |
| **Security Testing & Validation Matrix** | Menjalankan 6 pengujian keamanan nyata yang terotorisasi langsung pada endpoint lokal (USB/HID, BadUSB, KeystrokeShield, Exfiltration, Controls, Canary Tripwire) dengan status `PASS`, `FAIL`, `NOT TESTED`, dan `ERROR` serta bukti verifikasi manual. |
| **Event Correlation & Anti-Duplikat** | Memfilter noise PnP virtual (`SWD\`, `ROOT\`), mengorelasikan temuan dengan Event Log, dan menggabungkan temuan berulang via `merge_findings`. |
| **Incident Storyline & Playbook** | Menghitung *Blast-Radius Score* (0–100) dan menyusun perintah PowerShell siap salin untuk hashing forensik, isolasi perangkat, hardening kebijakan, dan rollback. |
| **Smart Allowlist Advisor** | Membuat draf `rules.json` berisi perangkat aman dengan masa berlaku 90 hari (`expires_at`), otomatis mengecualikan storage dan perangkat berisiko. |
| **Fleet LAN & JIT Access** | Menjalankan scan ke komputer target di LAN berdasarkan IP (hasil tersimpan di masing-masing komputer target), menandatangani job dengan HMAC-SHA256, mendukung izin USB sementara (JIT), deteksi outlier peer-group, antrean offline, dan WebSocket real-time. |
| **Laporan & Chain of Custody** | Mengekspor HTML, PDF, JSON, 4 CSV, dan `manifest.json` berisi hash SHA-256 dengan retensi otomatis (maks. 50 folder laporan / 30 hari). |

---

## Cara Menjalankan

### 1. Tanpa Python (Windows Standalone `.exe`)
Unduh `portwatch.exe` siap pakai dari [GitHub Releases v2.1.1](https://github.com/Fachri-analys/PortWatch/releases/tag/v2.1.1), atau build dari source dengan `build_exe.ps1`:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File build_exe.ps1
```
Klik ganda `dist\portwatch.exe` untuk membuka Web Dashboard otomatis di browser, atau jalankan lewat terminal:
```powershell
.\dist\portwatch.exe --scan --quiet    # Audit one-shot senyap
.\dist\portwatch.exe --cli             # Menu CLI interaktif (opsi 1-21)
```

### 2. Dari Source Python
```powershell
pip install -r requirements.txt

python main.py --web                   # Web Dashboard lokal (http://127.0.0.1:8000)
python main.py --cli                   # Menu CLI interaktif
python main.py --scan --rules example_rules.json --quiet
```

### 3. Mode Fleet LAN (Multi-Komputer dalam 1 Jaringan)
```powershell
# Di komputer pusat (Controller) dengan autentikasi RBAC aktif:
$env:PORTWATCH_AUTH_ENABLED="1"
$env:PORTWATCH_ADMIN_API_KEY="ganti-dengan-kunci-rahasia"
python main.py --web --host 0.0.0.0 --port 8000

# Di setiap komputer target di jaringan LAN yang sama:
python main.py --agent --server-url http://<IP_CONTROLLER>:8000
```
Buka `http://<IP_CONTROLLER>:8000/fleet`, pilih IP target, lalu jalankan scan.

---

## Mode Logging
Secara default konsol berjalan **senyap** (`WARNING+`, tanpa spam HTTP access log) sementara detail penuh (`DEBUG+`) tetap tercatat di `logs/portwatch_*.log`.
- `--quiet`: Hanya menampilkan error (`ERROR+`) dan tanpa banner.
- `--verbose`: Menampilkan log detail dan HTTP access log di terminal.

---

## Referensi Penelitian
- **GoodUSB** (ACSAC 2015) — [DOI: 10.1145/2818000.2818040](https://doi.org/10.1145/2818000.2818040)
- **USB Keypress Injection Detection via Free-Text Keystroke Dynamics** (IEEE SPIN 2021) — [DOI: 10.1109/SPIN52536.2021.9566083](https://doi.org/10.1109/SPIN52536.2021.9566083)
- **Forensic Log Based Detection For Keystroke Injection "BadUSB" Attacks** (arXiv 2023) — [DOI: 10.48550/arXiv.2302.04541](https://doi.org/10.48550/arXiv.2302.04541)
- **Forensic analysis of bad USB attacks** (2024) — [DOI: 10.55214/25768484.v8i5.1809](https://doi.org/10.55214/25768484.v8i5.1809)

---

## Lisensi
[MIT License](LICENSE)
