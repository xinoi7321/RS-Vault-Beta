//! Pekerjaan berat (enkripsi/dekripsi file) dijalankan di thread terpisah
//! supaya antarmuka tetap responsif. Hasilnya dikirim lewat channel sebagai `Event`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;

use crate::crypto::{self, CryptoError, Key};
use crate::vault::{self, Entry, Kind, Vault};

#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
}

impl Progress {
    pub fn fraction(&self) -> f32 {
        let t = self.total.load(Ordering::Relaxed);
        if t == 0 {
            return 0.0;
        }
        (self.done.load(Ordering::Relaxed) as f32 / t as f32).clamp(0.0, 1.0)
    }
}

pub enum Event {
    /// Satu file selesai dienkripsi; UI harus memasukkannya ke indeks.
    FileImported { entry: Entry },
    ImportFinished { job: u64, ok: usize, failed: Vec<String>, cancelled: bool },
    ExportFinished { job: u64, ok: usize, failed: Vec<String>, cancelled: bool, dest: PathBuf },
    Opened { id: String, path: PathBuf },
    OpenFailed { name: String, error: String },
}

#[derive(Clone)]
pub struct Notifier {
    pub tx: Sender<Event>,
    pub ctx: eframe::egui::Context,
}

impl Notifier {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
        self.ctx.request_repaint();
    }
}

// ------------------------------------------------------------------ impor
pub struct ImportItem {
    pub src: PathBuf,
    pub id: String,
    pub parent: Option<String>,
    pub name: String,
}

pub struct ImportPlan {
    pub items: Vec<ImportItem>,
    pub total: u64,
    pub skipped: Vec<String>,
    pub folders_created: usize,
}

/// Susun rencana impor di thread UI: folder dibuat langsung di indeks, file dikerjakan thread.
pub fn plan_import(vault: &mut Vault, paths: &[PathBuf], parent: Option<&str>) -> ImportPlan {
    let mut plan = ImportPlan { items: vec![], total: 0, skipped: vec![], folders_created: 0 };
    let mut reserved: HashSet<(Option<String>, String)> = HashSet::new();
    for p in paths {
        plan_path(vault, p, parent.map(str::to_string), &mut plan, &mut reserved, 0);
    }
    plan
}

fn reserve_name(
    vault: &Vault,
    parent: &Option<String>,
    raw: &str,
    reserved: &mut HashSet<(Option<String>, String)>,
) -> String {
    let base = vault::sanitize_name(raw);
    let p = Path::new(&base);
    let (stem, ext) = match (p.file_stem(), p.extension()) {
        (Some(s), Some(e)) => (s.to_string_lossy().to_string(), format!(".{}", e.to_string_lossy())),
        _ => (base.clone(), String::new()),
    };
    let mut cand = base.clone();
    let mut i = 2;
    loop {
        let key = (parent.clone(), cand.to_lowercase());
        if !vault.name_taken(parent.as_deref(), &cand, None) && !reserved.contains(&key) {
            reserved.insert(key);
            return cand;
        }
        cand = format!("{stem} ({i}){ext}");
        i += 1;
    }
}

fn plan_path(
    vault: &mut Vault,
    path: &Path,
    parent: Option<String>,
    plan: &mut ImportPlan,
    reserved: &mut HashSet<(Option<String>, String)>,
    depth: usize,
) {
    let shown = path.display().to_string();
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            plan.skipped.push(format!("{shown} ({e})"));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        plan.skipped.push(format!("{shown} (tautan simbolik dilewati)"));
        return;
    }
    let raw_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "tanpa-nama".into());

    if meta.is_dir() {
        if depth > 64 {
            plan.skipped.push(format!("{shown} (terlalu dalam)"));
            return;
        }
        let name = reserve_name(vault, &parent, &raw_name, reserved);
        match vault.create_folder(parent.as_deref(), &name) {
            Ok(id) => {
                plan.folders_created += 1;
                let mut kids: Vec<PathBuf> = match fs::read_dir(path) {
                    Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
                    Err(e) => {
                        plan.skipped.push(format!("{shown} ({e})"));
                        return;
                    }
                };
                kids.sort();
                for k in kids {
                    plan_path(vault, &k, Some(id.clone()), plan, reserved, depth + 1);
                }
            }
            Err(e) => plan.skipped.push(format!("{shown} ({e})")),
        }
    } else if meta.is_file() {
        let name = reserve_name(vault, &parent, &raw_name, reserved);
        plan.total += meta.len();
        plan.items.push(ImportItem {
            src: path.to_path_buf(),
            id: vault::new_id(),
            parent,
            name,
        });
    } else {
        plan.skipped.push(format!("{shown} (bukan file biasa)"));
    }
}

pub fn spawn_import(
    notifier: Notifier,
    job: u64,
    key: Key,
    blob_dir: PathBuf,
    items: Vec<ImportItem>,
    progress: Arc<Progress>,
    skipped: Vec<String>,
) {
    thread::spawn(move || {
        let mut ok = 0;
        let mut failed = skipped;
        let mut cancelled = false;
        for it in items {
            if progress.cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            let part = blob_dir.join(format!("{}.part", it.id));
            let blob = blob_dir.join(format!("{}.nvb", it.id));
            let res = encrypt_file(&key, &it.src, &part, &it.id, &progress);
            match res {
                Ok(size) => {
                    if let Err(e) = fs::rename(&part, &blob) {
                        let _ = fs::remove_file(&part);
                        failed.push(format!("{} ({e})", it.name));
                        continue;
                    }
                    let t = vault::now();
                    ok += 1;
                    notifier.send(Event::FileImported {
                        entry: Entry {
                            id: it.id,
                            parent: it.parent,
                            name: it.name,
                            kind: Kind::File,
                            size,
                            created: t,
                            modified: t,
                        },
                    });
                }
                Err(e) => {
                    let _ = fs::remove_file(&part);
                    if progress.cancel.load(Ordering::Relaxed) {
                        cancelled = true;
                        break;
                    }
                    failed.push(format!("{} ({e})", it.name));
                }
            }
        }
        notifier.send(Event::ImportFinished { job, ok, failed, cancelled });
    });
}

fn encrypt_file(
    key: &Key,
    src: &Path,
    part: &Path,
    id: &str,
    progress: &Progress,
) -> Result<u64, CryptoError> {
    let input = BufReader::with_capacity(256 * 1024, File::open(src)?);
    let output = BufWriter::with_capacity(256 * 1024, File::create(part)?);
    crypto::encrypt_stream(key, id.as_bytes(), input, output, &mut |n| {
        progress.done.fetch_add(n, Ordering::Relaxed);
        !progress.cancel.load(Ordering::Relaxed)
    })
}

/// Enkripsi ulang file dari disk ke blob yang sudah ada (dipakai saat menyimpan perubahan).
pub fn replace_blob(key: &Key, src: &Path, part: &Path, blob: &Path, id: &str) -> Result<u64, CryptoError> {
    let p = Progress::default();
    let size = encrypt_file(key, src, part, id, &p).inspect_err(|_| {
        let _ = fs::remove_file(part);
    })?;
    fs::rename(part, blob)?;
    Ok(size)
}

// ----------------------------------------------------------------- ekspor
pub struct ExportItem {
    pub id: String,
    pub blob: PathBuf,
    pub dest: PathBuf,
    pub name: String,
}

pub struct ExportPlan {
    pub dirs: Vec<PathBuf>,
    pub items: Vec<ExportItem>,
    pub total: u64,
}

fn free_path(dir: &Path, name: &str, reserved: &mut HashSet<PathBuf>) -> PathBuf {
    let safe = vault::fs_safe_name(name);
    let mut cand = dir.join(&safe);
    if !cand.exists() && !reserved.contains(&cand) {
        reserved.insert(cand.clone());
        return cand;
    }
    let p = Path::new(&safe);
    let (stem, ext) = match (p.file_stem(), p.extension()) {
        (Some(s), Some(e)) => (s.to_string_lossy().to_string(), format!(".{}", e.to_string_lossy())),
        _ => (safe.clone(), String::new()),
    };
    for i in 2.. {
        cand = dir.join(format!("{stem} ({i}){ext}"));
        if !cand.exists() && !reserved.contains(&cand) {
            reserved.insert(cand.clone());
            return cand;
        }
    }
    unreachable!()
}

pub fn plan_export(vault: &Vault, ids: &[String], dest_dir: &Path) -> ExportPlan {
    let mut plan = ExportPlan { dirs: vec![], items: vec![], total: 0 };
    let mut reserved = HashSet::new();
    for id in ids {
        if let Some(e) = vault.get(id) {
            plan_export_entry(vault, e, dest_dir, &mut plan, &mut reserved);
        }
    }
    plan
}

fn plan_export_entry(
    vault: &Vault,
    e: &Entry,
    dir: &Path,
    plan: &mut ExportPlan,
    reserved: &mut HashSet<PathBuf>,
) {
    let target = free_path(dir, &e.name, reserved);
    if e.is_folder() {
        plan.dirs.push(target.clone());
        for c in vault.children(Some(&e.id)) {
            plan_export_entry(vault, c, &target, plan, reserved);
        }
    } else {
        plan.total += e.size;
        plan.items.push(ExportItem {
            id: e.id.clone(),
            blob: vault.blob_path(&e.id),
            dest: target,
            name: e.name.clone(),
        });
    }
}

pub fn spawn_export(
    notifier: Notifier,
    job: u64,
    key: Key,
    plan: ExportPlan,
    dest: PathBuf,
    progress: Arc<Progress>,
) {
    thread::spawn(move || {
        let mut failed = Vec::new();
        let mut ok = 0;
        let mut cancelled = false;
        for d in &plan.dirs {
            if let Err(e) = fs::create_dir_all(d) {
                failed.push(format!("{} ({e})", d.display()));
            }
        }
        for it in plan.items {
            if progress.cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            let part = it.dest.with_extension("nvpart");
            let res = decrypt_file(&key, &it.blob, &part, &it.id, &progress)
                .map_err(|e| e.to_string())
                .and_then(|_| fs::rename(&part, &it.dest).map_err(|e| e.to_string()));
            match res {
                Ok(()) => ok += 1,
                Err(e) => {
                    let _ = fs::remove_file(&part);
                    if progress.cancel.load(Ordering::Relaxed) {
                        cancelled = true;
                        break;
                    }
                    failed.push(format!("{} ({e})", it.name));
                }
            }
        }
        notifier.send(Event::ExportFinished { job, ok, failed, cancelled, dest });
    });
}

fn decrypt_file(
    key: &Key,
    blob: &Path,
    out: &Path,
    id: &str,
    progress: &Progress,
) -> Result<u64, CryptoError> {
    let input = BufReader::with_capacity(256 * 1024, File::open(blob)?);
    let output = BufWriter::with_capacity(256 * 1024, File::create(out)?);
    crypto::decrypt_stream(key, id.as_bytes(), input, output, &mut |n| {
        progress.done.fetch_add(n, Ordering::Relaxed);
        !progress.cancel.load(Ordering::Relaxed)
    })
}

// ------------------------------------------------------------------ buka
/// Dekripsi ke folder sementara lalu kirim event `Opened` agar UI membukanya.
pub fn spawn_open(notifier: Notifier, key: Key, entry: Entry, blob: PathBuf, tmp_root: PathBuf) {
    thread::spawn(move || {
        let dir = tmp_root.join(vault::new_id());
        let result = (|| -> Result<PathBuf, String> {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let dest = dir.join(vault::fs_safe_name(&entry.name));
            let p = Progress::default();
            decrypt_file(&key, &blob, &dest, &entry.id, &p).map_err(|e| e.to_string())?;
            Ok(dest)
        })();
        match result {
            Ok(path) => notifier.send(Event::Opened { id: entry.id, path }),
            Err(error) => {
                vault::wipe_dir(&dir);
                notifier.send(Event::OpenFailed { name: entry.name, error });
            }
        }
    });
}

/// Dekripsi sebagian kecil ke memori (untuk pratinjau gambar).
pub fn decrypt_to_memory(key: &Key, blob: &Path, id: &str, max_size: u64) -> Result<Vec<u8>, String> {
    let f = File::open(blob).map_err(|e| e.to_string())?;
    if f.metadata().map(|m| m.len()).unwrap_or(0) > max_size + 1024 {
        return Err("file terlalu besar untuk pratinjau".into());
    }
    let mut out = Vec::new();
    crypto::decrypt_stream(key, id.as_bytes(), BufReader::new(f), &mut out, &mut |_| true)
        .map_err(|e| e.to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("neunvault-jobs-{tag}-{}", vault::new_id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn all_files(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                all_files(&p, base, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().replace('\\', "/");
                out.push((rel, fs::read(&p).unwrap()));
            }
        }
        out.sort();
    }

    #[test]
    fn import_export_roundtrip_with_folders_and_big_file() {
        let src = tmp("src");
        let data = tmp("data");
        let out = tmp("out");
        fs::create_dir_all(src.join("Proyek/sub")).unwrap();
        fs::write(src.join("Proyek/a.txt"), b"halo dunia").unwrap();
        fs::write(src.join("Proyek/kosong.bin"), b"").unwrap();
        let big: Vec<u8> = (0..(3 * 65536 + 123)).map(|i| (i % 253) as u8).collect();
        fs::write(src.join("Proyek/sub/besar.dat"), &big).unwrap();
        fs::write(src.join("lepas.txt"), b"x").unwrap();

        let mut v = Vault::create(&data, "password-uji-123").unwrap();
        let plan = plan_import(&mut v, &[src.join("Proyek"), src.join("lepas.txt")], None);
        assert_eq!(plan.items.len(), 4);
        assert!(plan.skipped.is_empty());

        let (tx, rx) = mpsc::channel();
        let notifier = Notifier { tx, ctx: eframe::egui::Context::default() };
        let progress = Arc::new(Progress::default());
        progress.total.store(plan.total.max(1), Ordering::Relaxed);
        spawn_import(notifier.clone(), 1, v.file_key(), data.join("blobs"), plan.items, progress.clone(), vec![]);
        loop {
            match rx.recv_timeout(Duration::from_secs(20)).expect("event") {
                Event::FileImported { entry } => v.insert_file(entry),
                Event::ImportFinished { ok, failed, .. } => {
                    assert_eq!(ok, 4);
                    assert!(failed.is_empty(), "{failed:?}");
                    break;
                }
                _ => {}
            }
        }
        assert!((progress.fraction() - 1.0).abs() < 1e-3);
        v.save().unwrap();

        // Isi blob di disk tidak boleh memuat plaintext.
        for e in fs::read_dir(data.join("blobs")).unwrap().flatten() {
            let raw = fs::read(e.path()).unwrap();
            assert!(!raw.windows(10).any(|w| w == b"halo dunia"));
        }

        // Muat ulang dari disk lalu ekspor semuanya.
        drop(v);
        let v = Vault::unlock(&data, "password-uji-123").unwrap();
        let ids: Vec<String> = v.children(None).iter().map(|e| e.id.clone()).collect();
        let plan = plan_export(&v, &ids, &out);
        let (tx, rx) = mpsc::channel();
        let notifier = Notifier { tx, ctx: eframe::egui::Context::default() };
        spawn_export(notifier, 2, v.file_key(), plan, out.clone(), Arc::new(Progress::default()));
        match rx.recv_timeout(Duration::from_secs(20)).expect("event") {
            Event::ExportFinished { ok, failed, .. } => {
                assert_eq!(ok, 4);
                assert!(failed.is_empty(), "{failed:?}");
            }
            _ => panic!("event tak terduga"),
        }
        let mut a = vec![];
        let mut b = vec![];
        all_files(&src, &src, &mut a);
        all_files(&out, &out, &mut b);
        assert_eq!(a, b, "hasil ekspor harus identik dengan sumber");

        // Buka (dekripsi ke tmp)
        let f = v.entries().iter().find(|e| e.name == "a.txt").unwrap().clone();
        let (tx, rx) = mpsc::channel();
        spawn_open(Notifier { tx, ctx: eframe::egui::Context::default() }, v.file_key(), f.clone(), v.blob_path(&f.id), v.tmp_dir());
        match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
            Event::Opened { path, .. } => {
                assert_eq!(fs::read(&path).unwrap(), b"halo dunia");
                vault::wipe_dir(path.parent().unwrap());
                assert!(!path.exists());
            }
            _ => panic!("harus Opened"),
        }
        for d in [src, data, out] {
            let _ = fs::remove_dir_all(d);
        }
    }

    #[test]
    fn replace_blob_updates_content_and_blob_swap_is_rejected() {
        let data = tmp("rb");
        let v = Vault::create(&data, "password-uji-123").unwrap();
        let key = v.file_key();
        let f1 = data.join("one.txt");
        fs::write(&f1, b"versi satu").unwrap();
        let blob_a = v.blob_path("aaa");
        replace_blob(&key, &f1, &v.part_path("aaa"), &blob_a, "aaa").unwrap();
        assert_eq!(decrypt_to_memory(&key, &blob_a, "aaa", 1 << 20).unwrap(), b"versi satu");
        fs::write(&f1, b"versi dua, lebih panjang").unwrap();
        replace_blob(&key, &f1, &v.part_path("aaa"), &blob_a, "aaa").unwrap();
        assert_eq!(decrypt_to_memory(&key, &blob_a, "aaa", 1 << 20).unwrap(), b"versi dua, lebih panjang");
        // blob milik id lain tidak boleh bisa dibaca dengan id berbeda (anti-swap)
        assert!(decrypt_to_memory(&key, &blob_a, "bbb", 1 << 20).is_err());
        let _ = fs::remove_dir_all(data);
    }
}
