Aurum-OBF
=========

Aurum-OBF adalah CLI hardening untuk binary Go di Windows. Implementasi ini menyiapkan fondasi produksi yang aman:

- `build` membungkus `go build` dengan `-trimpath` dan `-ldflags "-s -w -buildid="`, termasuk opsi `--file` untuk build satu file `.go`
- `build` dapat menulis ulang literal URL (`http://`, `https://`) dan string yang tercantum di `sensitive_strings` pada workspace sementara sebelum kompilasi
- `build` profil `enterprise` menambahkan runtime guard anti-debug dan runtime integrity self-check yang disuntikkan ke workspace sementara
- `protect` menambahkan overlay manifest Aurum ke executable PE
- `inspect` membaca header PE dan manifest Aurum
- `verify` memastikan payload PE, metadata Aurum, dan seal enterprise masih konsisten

Contoh `aurum.yaml`:

target_platform: windows/amd64
profile: enterprise
integrity: true
anti_debug: false
import_hiding: false
section_randomization: false
string_obfuscation: targeted
auto_protect_urls: true
secret_policy: only_listed
runtime_anti_debug: true
runtime_integrity: true
anti_dump: true
hard_fail_on_detection: true
sensitive_packages:
  - internal/licensing
sensitive_strings:
  - API_KEY

Contoh penggunaan:

  aurum-obf build -o app.exe ./cmd/app
  aurum-obf build --file .\cmd\tool\main.go -o tool.exe
  aurum-obf build -o app-enterprise.exe --profile enterprise ./cmd/app
  aurum-obf protect app.exe --profile enterprise
  aurum-obf inspect app.exe --json
  aurum-obf verify app.exe

Catatan:

- Source repo asli tidak diubah; rewrite string dan runtime guard enterprise hanya terjadi di workspace sementara saat `build`.
- Manifest Aurum hanya menyimpan ringkasan konfigurasi, statistik obfuscation, dan metadata seal enterprise, bukan plaintext string sensitif.
- Profil `enterprise` bersifat opt-in dan memprioritaskan hard-fail saat deteksi debugger atau mismatch integrity.
- Anti-debug legacy pada field `anti_debug`, import hiding, dan section randomization tetap ditolak secara eksplisit dalam build ini; runtime anti-debug enterprise menggunakan pipeline baru yang terpisah.
- Fokus implementasi saat ini adalah hardening defensif, runtime anti-debug dasar, runtime self-check, verifikasi plaintext sederhana, auditability, dan integrasi CI.
