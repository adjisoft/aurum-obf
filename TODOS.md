## SELESAI
- `build` sudah memakai hardening dasar: `-trimpath`, `-ldflags "-s -w -buildid="`, workspace sementara, dan output replace atomik.
- Targeted string obfuscation sudah ada, termasuk rewrite literal terpilih dan verifikasi plaintext sederhana pada hasil build.
- Profil `enterprise` sudah menyuntikkan runtime guard saat build.
- Overlay manifest Aurum sudah ada untuk `protect`, `inspect`, dan `verify`.
- Runtime seal sudah merekam `payload_size`, `section_count`, `import_count`, dan `machine`.

## MENDATANG
- `P0`: Tambah autentikasi manifest dengan HMAC/signature yang memakai secret atau private key eksternal. Saat ini hash manifest belum mencegah tamper karena bisa dihitung ulang oleh attacker.
- `P0`: Upgrade runtime integrity dari cek ukuran/header menjadi hash per section penting (`.text`, `.rdata`, import table, entrypoint`) dan validasi di runtime.
- `P0`: Jadikan anti-debug berjalan bertahap, bukan hanya sekali di `init()`, supaya attach debugger setelah startup ikut terdeteksi.
- `P1`: Implementasi anti-debug Windows yang lebih dalam: PEB flags, `NtQueryInformationProcess`, thread hiding, anti-breakpoint, anti-hook, dan timing checks.
- `P1`: Implementasi anti-dump yang nyata pada Windows; saat ini flag ada tetapi fungsi runtime masih kosong.
- `P1`: Lindungi key string obfuscation supaya tidak dibundel mentah di binary; minimal pakai split-key atau derivasi runtime.
- `P1`: Tambahkan enforcement bahwa overlay wajib ada bila profile enterprise aktif, sehingga strip overlay dianggap tamper saat runtime.
- `P2`: Tambahkan regression test untuk skenario bypass: attach `x64dbg` setelah startup, strip overlay, patch binary dengan ukuran sama, patch IAT/API anti-debug, dan rebuild manifest palsu.
- `P2`: Rapikan semantik `hard_fail_on_detection`; sekarang flag tercatat di metadata tetapi belum benar-benar mengubah perilaku guard.

## BUG & KERENTANAN
- Status audit saat ini: binary masih bisa di-debug dan masih bisa di-tamper.
- Bisa di-debug: anti-debug Windows hanya memakai `IsDebuggerPresent` dan `CheckRemoteDebuggerPresent`, sehingga relatif mudah dihook atau dibypass.
- Bisa di-debug: pengecekan debugger hanya berjalan sekali di `init()`, jadi debugger yang attach setelah proses start berpotensi lolos.
- Bisa di-debug: implementasi Linux/Darwin masih best-effort. Linux hanya membaca `TracerPid`, Darwin hanya cek `DYLD_INSERT_LIBRARIES`, dan platform lain selalu `false`.
- Bisa di-tamper: `anti_dump` belum diimplementasikan. Semua `__aurumEnterpriseApplyAntiDump()` masih kosong.
- Bisa di-tamper: runtime integrity di Windows hanya mengecek `payload_size`, `machine`, dan `section_count`; belum ada hash isi kode/section. Patch yang menjaga ukuran file tetap sama masih berpeluang lolos.
- Bisa di-tamper: `import_count` disegel di metadata build, tetapi tidak divalidasi di runtime guard Windows.
- Bisa di-tamper: overlay manifest belum punya signature/HMAC. Attacker bisa memodifikasi payload, mengganti `payload_sha256`, lalu menghitung ulang footer hash.
- Bisa di-tamper: overlay bisa dihapus seluruhnya dan self-check masih mungkin lolos selama payload PE utama tetap utuh, karena guard menerima binary tanpa footer Aurum.
- Bisa di-debug / di-reverse: key string obfuscation masih ditanam langsung ke helper runtime, jadi string terproteksi masih dapat dipulihkan dari binary.
- Bug implementasi: `hard_fail_on_detection` belum mempengaruhi alur guard; walau flag `false`, guard tetap `os.Exit(173)` saat deteksi gagal.
