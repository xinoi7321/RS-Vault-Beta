# NEUN Vault

Brankas file terenkripsi untuk Windows (juga jalan di Linux/macOS). **Rust murni**, antarmuka native
(egui/eframe) yang terbuka seperti File Explorer, bukan di browser. Tidak ada WebView, React, atau Node.js.
Semua data disimpan lokal dan tidak memakai internet.

## Menjalankan
1. Pasang Rust: https://rustup.rs (di Windows pilih toolchain `stable-x86_64-pc-windows-msvc`;
   Visual Studio Build Tools "Desktop development with C++" dibutuhkan).
2. Buka folder ini di VS Code (ekstensi *rust-analyzer*), lalu:
```
cargo run --release      # jalankan
cargo test               # 11 tes: kripto, vault, impor/ekspor
cargo build --release    # hasil: target/release/neun-vault.exe (satu file)
```

## Fitur
- Buat brankas dengan password utama; buka dengan password (jeda otomatis bila salah berulang).
- Tampilan File Explorer: pohon folder, breadcrumb, daftar/ikon, panel detail, pratinjau gambar, pencarian, sort.
- Tambah file/folder lewat tombol **atau seret dari Explorer Windows** ke jendela (folder diimpor rekursif).
- Seret item di dalam aplikasi ke folder lain untuk memindahkan; multi-pilih (Ctrl/Shift).
- Buka file (didekripsi sementara, dihapus saat kunci/keluar; perubahan bisa disimpan balik), ekspor, ganti nama, hapus.
- Kunci otomatis saat tidak aktif (bisa diatur), ganti password tanpa enkripsi ulang semua file.
- Pintasan: Ctrl+O tambah, Ctrl+Shift+N folder baru, Ctrl+F cari, Ctrl+L kunci, F2 ganti nama,
  Delete hapus, Enter buka, Backspace naik, Alt+←/→ riwayat, Ctrl+A pilih semua.

## Lokasi penyimpanan (lokal)
Default `%LOCALAPPDATA%\NeunVault`. Mode portabel: buat folder `NeunVaultData` di samping `.exe`.
Atau set variabel `NEUN_VAULT_DIR`. Cadangkan seluruh folder itu untuk backup brankas.

## Keamanan
- Password -> kunci: **Argon2id** (64 MiB, 3 iterasi, salt acak).
- Master key acak 32 byte dibungkus kunci dari password; sub-key terpisah (BLAKE3) untuk indeks dan file.
- Isi file: **XChaCha20-Poly1305** streaming per 64 KiB, terautentikasi; pemotongan, modifikasi,
  dan penukaran blob antar file terdeteksi.
- Nama file dan struktur folder ikut terenkripsi (indeks `vault.idx`); di disk hanya ada `blobs/<uuid>.nvb`.
- Kunci dihapus dari memori (zeroize) saat dikunci. **Tidak ada pemulihan password.**
- Batasan: file yang sedang dibuka ada sebagai salinan plaintext sementara di `tmp/`; penghapusan
  dengan menimpa nol tidak menjamin pada SSD. Tidak melindungi dari malware yang sudah aktif di PC Anda.

## Struktur kode
```
src/main.rs         jendela & entri eframe
src/crypto.rs       Argon2id, XChaCha20-Poly1305, format stream blob
src/vault.rs        header, indeks terenkripsi, operasi pohon file
src/jobs.rs         enkripsi/dekripsi di thread latar + tes end-to-end
src/app.rs          state aplikasi, aksi, event
src/ui_*.rs         layar kunci, penjelajah, dialog
src/theme.rs        tema   |  src/util.rs  format tampilan
```
