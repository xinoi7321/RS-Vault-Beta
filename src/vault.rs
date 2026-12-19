//! Model data brankas: header, indeks terenkripsi, dan operasi pohon file/folder.
//!
//! Tata letak penyimpanan lokal:
//! ```text
//! <data>/
//!   vault.hdr        header (JSON): parameter Argon2id, salt, master key terbungkus
//!   vault.idx        indeks terenkripsi (nama file, struktur folder, ukuran, tanggal)
//!   vault.idx.bak    cadangan indeks sebelumnya
//!   blobs/<uuid>.nvb isi tiap file, terenkripsi (nama asli tidak terlihat di disk)
//!   tmp/             file sementara saat "Buka" (dihapus saat dikunci/keluar)
//! ```

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::crypto::{self, CryptoError, KdfParams, Key};

const HDR_FILE: &str = "vault.hdr";
const IDX_FILE: &str = "vault.idx";
const IDX_BAK: &str = "vault.idx.bak";
const FORMAT_NAME: &str = "NEUNVAULT";
const FORMAT_VERSION: u32 = 1;
const AAD_WRAP: &[u8] = b"neunvault/wrap/v1";
const AAD_INDEX: &[u8] = b"neunvault/index/v1";
const CTX_INDEX: &str = "neunvault 2026 index key";
const CTX_FILES: &str = "neunvault 2026 file key";
pub const MIN_PASSWORD_LEN: usize = 8;

#[derive(Debug)]
pub enum VaultError {
    WrongPassword,
    NotFound,
    AlreadyExists(String),
    InvalidName(String),
    InvalidMove(&'static str),
    Corrupt(String),
    WeakPassword,
    Io(io::Error),
    Crypto(CryptoError),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::WrongPassword => write!(f, "Password salah."),
            VaultError::NotFound => write!(f, "Item tidak ditemukan."),
            VaultError::AlreadyExists(n) => write!(f, "Sudah ada item bernama \"{n}\" di folder ini."),
            VaultError::InvalidName(m) => write!(f, "Nama tidak valid: {m}"),
            VaultError::InvalidMove(m) => write!(f, "Tidak bisa memindahkan: {m}"),
            VaultError::Corrupt(m) => write!(f, "Data brankas rusak: {m}"),
            VaultError::WeakPassword => {
                write!(f, "Password minimal {MIN_PASSWORD_LEN} karakter.")
            }
            VaultError::Io(e) => write!(f, "Kesalahan disk: {e}"),
            VaultError::Crypto(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<io::Error> for VaultError {
    fn from(e: io::Error) -> Self {
        VaultError::Io(e)
    }
}
impl From<CryptoError> for VaultError {
    fn from(e: CryptoError) -> Self {
        VaultError::Crypto(e)
    }
}

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Kind {
    File,
    Folder,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub parent: Option<String>,
    pub name: String,
    pub kind: Kind,
    pub size: u64,
    pub created: i64,
    pub modified: i64,
}

impl Entry {
    pub fn is_folder(&self) -> bool {
        self.kind == Kind::Folder
    }

    pub fn extension(&self) -> String {
        if self.is_folder() {
            return String::new();
        }
        Path::new(&self.name)
            .extension()
            .map(|e| e.to_string_lossy().to_lowercase())
            .unwrap_or_default()
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Index {
    entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Header {
    format: String,
    version: u32,
    kdf: KdfParams,
    salt: String,
    wrapped_key: String,
}

pub struct Vault {
    dir: PathBuf,
    header: Header,
    master: Key,
    index_key: Key,
    file_key: Key,
    index: Index,
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Validasi nama yang diketik pengguna.
pub fn validate_name(name: &str) -> Result<()> {
    let n = name.trim();
    if n.is_empty() {
        return Err(VaultError::InvalidName("tidak boleh kosong".into()));
    }
    if n.chars().count() > 200 {
        return Err(VaultError::InvalidName("terlalu panjang (maks 200 karakter)".into()));
    }
    if n == "." || n == ".." || n.ends_with('.') || n.ends_with(' ') {
        return Err(VaultError::InvalidName("tidak boleh berakhir dengan titik atau spasi".into()));
    }
    if let Some(c) = n.chars().find(|c| "\\/:*?\"<>|".contains(*c) || c.is_control()) {
        return Err(VaultError::InvalidName(format!("karakter '{c}' tidak diperbolehkan")));
    }
    Ok(())
}

/// Ubah nama dari sistem file luar menjadi nama yang valid di brankas.
pub fn sanitize_name(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if "\\/:*?\"<>|".contains(c) || c.is_control() { '_' } else { c })
        .collect();
    s = s.trim().trim_end_matches('.').to_string();
    if s.is_empty() {
        s = "tanpa-nama".into();
    }
    s
}

/// Nama aman untuk ditulis ke disk Windows (hindari nama perangkat khusus).
pub fn fs_safe_name(name: &str) -> String {
    let base = sanitize_name(name);
    let stem = base.split('.').next().unwrap_or("").to_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL"];
    let is_com_lpt = (stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem.len() == 4
        && stem.as_bytes()[3].is_ascii_digit();
    if reserved.contains(&stem.as_str()) || is_com_lpt {
        format!("_{base}")
    } else {
        base
    }
}

/// Hapus file dengan menimpa isinya dulu (upaya terbaik; tidak menjamin pada SSD).
pub fn wipe_file(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        if meta.is_file() {
            if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                let zeros = vec![0u8; 64 * 1024];
                let mut left = meta.len();
                while left > 0 {
                    let n = left.min(zeros.len() as u64) as usize;
                    if f.write_all(&zeros[..n]).is_err() {
                        break;
                    }
                    left -= n as u64;
                }
                let _ = f.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
}

pub fn wipe_dir(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                wipe_dir(&p);
            } else {
                wipe_file(&p);
            }
        }
    }
    let _ = fs::remove_dir(dir);
}

fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

impl Vault {
    pub fn exists(dir: &Path) -> bool {
        dir.join(HDR_FILE).is_file()
    }

    pub fn create(dir: &Path, password: &str) -> Result<Vault> {
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(VaultError::WeakPassword);
        }
        if Self::exists(dir) {
            return Err(VaultError::Corrupt("brankas sudah ada di lokasi ini".into()));
        }
        fs::create_dir_all(dir.join("blobs"))?;
        fs::create_dir_all(dir.join("tmp"))?;

        let kdf = KdfParams::default();
        let salt: [u8; 16] = crypto::random_array();
        let master = Key::random();
        let kek = crypto::derive_kek(password, &salt, &kdf)?;
        let wrapped = crypto::seal(&kek, AAD_WRAP, master_bytes(&master));

        let header = Header {
            format: FORMAT_NAME.into(),
            version: FORMAT_VERSION,
            kdf,
            salt: crypto::hex_encode(&salt),
            wrapped_key: crypto::hex_encode(&wrapped),
        };
        let vault = Vault {
            dir: dir.to_path_buf(),
            index_key: master.derive(CTX_INDEX),
            file_key: master.derive(CTX_FILES),
            master,
            header,
            index: Index::default(),
        };
        vault.write_header()?;
        vault.save()?;
        Ok(vault)
    }

    pub fn unlock(dir: &Path, password: &str) -> Result<Vault> {
        let raw = fs::read(dir.join(HDR_FILE))?;
        let header: Header = serde_json::from_slice(&raw)
            .map_err(|e| VaultError::Corrupt(format!("header: {e}")))?;
        if header.format != FORMAT_NAME || header.version != FORMAT_VERSION {
            return Err(VaultError::Corrupt("versi/format tidak dikenali".into()));
        }
        if header.kdf.m_kib > 1024 * 1024 || header.kdf.t > 100 || header.kdf.p > 16 {
            return Err(VaultError::Corrupt("parameter KDF tidak masuk akal".into()));
        }
        let salt = crypto::hex_decode(&header.salt)
            .ok_or_else(|| VaultError::Corrupt("salt".into()))?;
        let wrapped = crypto::hex_decode(&header.wrapped_key)
            .ok_or_else(|| VaultError::Corrupt("wrapped_key".into()))?;

        let kek = crypto::derive_kek(password, &salt, &header.kdf)?;
        let master_bytes_v = crypto::open(&kek, AAD_WRAP, &wrapped).map_err(|e| match e {
            CryptoError::Authentication => VaultError::WrongPassword,
            other => other.into(),
        })?;
        let master = key_from_bytes(&master_bytes_v)?;
        let index_key = master.derive(CTX_INDEX);
        let file_key = master.derive(CTX_FILES);

        let index = Self::read_index(dir, &index_key)?;
        fs::create_dir_all(dir.join("blobs"))?;
        fs::create_dir_all(dir.join("tmp"))?;
        // Bersihkan sisa unggahan yang terputus.
        if let Ok(rd) = fs::read_dir(dir.join("blobs")) {
            for e in rd.flatten() {
                if e.path().extension().is_some_and(|x| x == "part") {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        Ok(Vault { dir: dir.to_path_buf(), header, master, index_key, file_key, index })
    }

    fn read_index(dir: &Path, key: &Key) -> Result<Index> {
        let try_read = |name: &str| -> Result<Index> {
            let data = fs::read(dir.join(name))?;
            let json = crypto::open(key, AAD_INDEX, &data)?;
            serde_json::from_slice(&json).map_err(|e| VaultError::Corrupt(format!("indeks: {e}")))
        };
        match try_read(IDX_FILE) {
            Ok(i) => Ok(i),
            Err(first) => try_read(IDX_BAK).map_err(|_| first),
        }
    }

    fn write_header(&self) -> Result<()> {
        let json = serde_json::to_vec_pretty(&self.header)
            .map_err(|e| VaultError::Corrupt(e.to_string()))?;
        write_atomic(&self.dir.join(HDR_FILE), &json)?;
        Ok(())
    }

    /// Simpan indeks (terenkripsi) secara atomik, dengan cadangan versi sebelumnya.
    pub fn save(&self) -> Result<()> {
        let json = serde_json::to_vec(&self.index).map_err(|e| VaultError::Corrupt(e.to_string()))?;
        let sealed = crypto::seal(&self.index_key, AAD_INDEX, &json);
        let idx = self.dir.join(IDX_FILE);
        if idx.is_file() {
            let _ = fs::copy(&idx, self.dir.join(IDX_BAK));
        }
        write_atomic(&idx, &sealed)?;
        Ok(())
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        if new.chars().count() < MIN_PASSWORD_LEN {
            return Err(VaultError::WeakPassword);
        }
        let salt = crypto::hex_decode(&self.header.salt).ok_or_else(|| VaultError::Corrupt("salt".into()))?;
        let wrapped = crypto::hex_decode(&self.header.wrapped_key)
            .ok_or_else(|| VaultError::Corrupt("wrapped_key".into()))?;
        let old_kek = crypto::derive_kek(old, &salt, &self.header.kdf)?;
        crypto::open(&old_kek, AAD_WRAP, &wrapped).map_err(|e| match e {
            CryptoError::Authentication => VaultError::WrongPassword,
            other => other.into(),
        })?;

        let kdf = KdfParams::default();
        let new_salt: [u8; 16] = crypto::random_array();
        let new_kek = crypto::derive_kek(new, &new_salt, &kdf)?;
        let new_wrapped = crypto::seal(&new_kek, AAD_WRAP, master_bytes(&self.master));
        self.header.kdf = kdf;
        self.header.salt = crypto::hex_encode(&new_salt);
        self.header.wrapped_key = crypto::hex_encode(&new_wrapped);
        self.write_header()
    }

    // ---------------------------------------------------------------- akses
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn tmp_dir(&self) -> PathBuf {
        self.dir.join("tmp")
    }
    pub fn file_key(&self) -> Key {
        self.file_key.clone()
    }
    pub fn blob_path(&self, id: &str) -> PathBuf {
        self.dir.join("blobs").join(format!("{id}.nvb"))
    }
    pub fn part_path(&self, id: &str) -> PathBuf {
        self.dir.join("blobs").join(format!("{id}.part"))
    }
    pub fn entries(&self) -> &[Entry] {
        &self.index.entries
    }
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.index.entries.iter().find(|e| e.id == id)
    }
    fn get_mut(&mut self, id: &str) -> Option<&mut Entry> {
        self.index.entries.iter_mut().find(|e| e.id == id)
    }

    pub fn children(&self, parent: Option<&str>) -> Vec<&Entry> {
        self.index.entries.iter().filter(|e| e.parent.as_deref() == parent).collect()
    }

    /// Rantai folder dari root sampai `id` (inklusif).
    pub fn breadcrumb(&self, id: Option<&str>) -> Vec<&Entry> {
        let mut out = Vec::new();
        let mut cur = id.and_then(|i| self.get(i));
        while let Some(e) = cur {
            out.push(e);
            cur = e.parent.as_deref().and_then(|p| self.get(p));
            if out.len() > 4096 {
                break;
            }
        }
        out.reverse();
        out
    }

    /// Apakah `id` berada di dalam (atau sama dengan) `ancestor`?
    pub fn is_within(&self, id: &str, ancestor: &str) -> bool {
        let mut cur = Some(id);
        let mut guard = 0;
        while let Some(c) = cur {
            if c == ancestor {
                return true;
            }
            cur = self.get(c).and_then(|e| e.parent.as_deref());
            guard += 1;
            if guard > 4096 {
                break;
            }
        }
        false
    }

    /// Semua keturunan (tidak termasuk dirinya).
    pub fn descendants(&self, id: &str) -> Vec<&Entry> {
        let mut out = Vec::new();
        let mut stack = vec![id.to_string()];
        while let Some(p) = stack.pop() {
            for c in self.children(Some(&p)) {
                if c.is_folder() {
                    stack.push(c.id.clone());
                }
                out.push(c);
            }
        }
        out
    }

    pub fn name_taken(&self, parent: Option<&str>, name: &str, except: Option<&str>) -> bool {
        let lower = name.to_lowercase();
        self.children(parent)
            .iter()
            .any(|e| Some(e.id.as_str()) != except && e.name.to_lowercase() == lower)
    }

    /// "laporan.pdf" -> "laporan (2).pdf" bila bentrok.
    #[allow(dead_code)]
    pub fn unique_name(&self, parent: Option<&str>, name: &str) -> String {
        if !self.name_taken(parent, name, None) {
            return name.to_string();
        }
        let p = Path::new(name);
        let (stem, ext) = match (p.file_stem(), p.extension()) {
            (Some(s), Some(e)) => (s.to_string_lossy().to_string(), format!(".{}", e.to_string_lossy())),
            _ => (name.to_string(), String::new()),
        };
        for i in 2.. {
            let cand = format!("{stem} ({i}){ext}");
            if !self.name_taken(parent, &cand, None) {
                return cand;
            }
        }
        unreachable!()
    }

    pub fn stats(&self) -> (usize, usize, u64) {
        let mut files = 0;
        let mut folders = 0;
        let mut bytes = 0;
        for e in &self.index.entries {
            if e.is_folder() {
                folders += 1;
            } else {
                files += 1;
                bytes += e.size;
            }
        }
        (files, folders, bytes)
    }

    // ------------------------------------------------------------- mutasi
    pub fn create_folder(&mut self, parent: Option<&str>, name: &str) -> Result<String> {
        validate_name(name)?;
        let name = name.trim().to_string();
        if let Some(p) = parent {
            if self.get(p).is_none_or(|e| !e.is_folder()) {
                return Err(VaultError::NotFound);
            }
        }
        if self.name_taken(parent, &name, None) {
            return Err(VaultError::AlreadyExists(name));
        }
        let id = new_id();
        let t = now();
        self.index.entries.push(Entry {
            id: id.clone(),
            parent: parent.map(str::to_string),
            name,
            kind: Kind::Folder,
            size: 0,
            created: t,
            modified: t,
        });
        Ok(id)
    }

    /// Daftarkan file yang blob-nya sudah tertulis di disk.
    pub fn insert_file(&mut self, entry: Entry) {
        self.index.entries.push(entry);
    }

    pub fn replace_file_meta(&mut self, id: &str, size: u64) {
        if let Some(e) = self.get_mut(id) {
            e.size = size;
            e.modified = now();
        }
    }

    pub fn rename(&mut self, id: &str, new_name: &str) -> Result<()> {
        validate_name(new_name)?;
        let new_name = new_name.trim().to_string();
        let parent = self.get(id).ok_or(VaultError::NotFound)?.parent.clone();
        if self.name_taken(parent.as_deref(), &new_name, Some(id)) {
            return Err(VaultError::AlreadyExists(new_name));
        }
        if let Some(e) = self.get_mut(id) {
            e.name = new_name;
            e.modified = now();
        }
        Ok(())
    }

    /// Pindahkan item ke folder `target` (None = root). Mengembalikan jumlah yang berhasil.
    pub fn move_entries(&mut self, ids: &[String], target: Option<&str>) -> Result<usize> {
        if let Some(t) = target {
            if self.get(t).is_none_or(|e| !e.is_folder()) {
                return Err(VaultError::NotFound);
            }
        }
        // Validasi dulu semuanya supaya operasi atomik.
        for id in ids {
            let e = self.get(id).ok_or(VaultError::NotFound)?;
            if let Some(t) = target {
                if e.is_folder() && self.is_within(t, id) {
                    return Err(VaultError::InvalidMove("folder tidak bisa dipindah ke dalam dirinya sendiri"));
                }
            }
            if e.parent.as_deref() != target && self.name_taken(target, &e.name, None) {
                return Err(VaultError::AlreadyExists(e.name.clone()));
            }
        }
        let mut moved = 0;
        for id in ids {
            let same = self.get(id).map(|e| e.parent.as_deref() == target).unwrap_or(true);
            if same {
                continue;
            }
            if let Some(e) = self.get_mut(id) {
                e.parent = target.map(str::to_string);
                moved += 1;
            }
        }
        Ok(moved)
    }

    /// Hapus permanen (rekursif) beserta blob-nya. Mengembalikan jumlah file yang dihapus.
    pub fn delete(&mut self, ids: &[String]) -> Result<usize> {
        let mut to_remove: Vec<String> = Vec::new();
        for id in ids {
            let e = self.get(id).ok_or(VaultError::NotFound)?;
            to_remove.push(e.id.clone());
            if e.is_folder() {
                to_remove.extend(self.descendants(id).iter().map(|d| d.id.clone()));
            }
        }
        to_remove.sort();
        to_remove.dedup();
        let mut files = 0;
        for id in &to_remove {
            if self.get(id).is_some_and(|e| !e.is_folder()) {
                files += 1;
                wipe_file(&self.blob_path(id));
            }
        }
        self.index.entries.retain(|e| !to_remove.contains(&e.id));
        Ok(files)
    }
}

fn master_bytes(k: &Key) -> &[u8] {
    // Key membungkus [u8; 32]; akses lewat derive tidak mungkin untuk raw bytes,
    // jadi disediakan accessor khusus di modul crypto.
    k.as_bytes()
}

fn key_from_bytes(b: &[u8]) -> Result<Key> {
    Key::from_bytes(b).ok_or_else(|| VaultError::Corrupt("panjang master key".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("neunvault-test-{tag}-{}", new_id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn create_unlock_wrong_password_and_persist() {
        let dir = tmpdir("a");
        let mut v = Vault::create(&dir, "kata sandi kuat 123").unwrap();
        let f = v.create_folder(None, "Dokumen").unwrap();
        v.create_folder(Some(&f), "Pribadi").unwrap();
        v.save().unwrap();
        drop(v);

        assert!(matches!(Vault::unlock(&dir, "salah salah"), Err(VaultError::WrongPassword)));
        let v = Vault::unlock(&dir, "kata sandi kuat 123").unwrap();
        assert_eq!(v.entries().len(), 2);
        assert_eq!(v.children(None).len(), 1);

        // Indeks di disk tidak boleh memuat nama asli.
        let raw = fs::read(dir.join(IDX_FILE)).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("Dokumen"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn weak_password_rejected() {
        let dir = tmpdir("b");
        assert!(matches!(Vault::create(&dir, "pendek"), Err(VaultError::WeakPassword)));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tree_ops_rename_move_delete() {
        let dir = tmpdir("c");
        let mut v = Vault::create(&dir, "password-panjang").unwrap();
        let a = v.create_folder(None, "A").unwrap();
        let b = v.create_folder(Some(&a), "B").unwrap();
        assert!(matches!(v.create_folder(None, "a"), Err(VaultError::AlreadyExists(_))));
        assert!(v.create_folder(None, "bad/name").is_err());
        // folder tidak boleh masuk ke keturunannya sendiri
        assert!(v.move_entries(&[a.clone()], Some(&b)).is_err());
        v.rename(&b, "C").unwrap();
        assert_eq!(v.get(&b).unwrap().name, "C");
        assert_eq!(v.breadcrumb(Some(&b)).len(), 2);
        // file dummy
        let id = new_id();
        fs::write(v.blob_path(&id), b"x").unwrap();
        v.insert_file(Entry { id: id.clone(), parent: Some(b.clone()), name: "f.txt".into(),
            kind: Kind::File, size: 1, created: 0, modified: 0 });
        assert_eq!(v.unique_name(Some(&b), "f.txt"), "f (2).txt");
        let n = v.delete(&[a]).unwrap();
        assert_eq!(n, 1);
        assert!(v.entries().is_empty());
        assert!(!v.blob_path(&id).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn change_password_keeps_data_accessible() {
        let dir = tmpdir("d");
        let mut v = Vault::create(&dir, "password-lama-1").unwrap();
        v.create_folder(None, "X").unwrap();
        v.save().unwrap();
        assert!(matches!(v.change_password("salah-banget", "password-baru-2"), Err(VaultError::WrongPassword)));
        v.change_password("password-lama-1", "password-baru-2").unwrap();
        drop(v);
        assert!(Vault::unlock(&dir, "password-lama-1").is_err());
        let v = Vault::unlock(&dir, "password-baru-2").unwrap();
        assert_eq!(v.entries().len(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn name_helpers() {
        assert_eq!(sanitize_name("a:b*c?.txt"), "a_b_c_.txt");
        assert_eq!(fs_safe_name("CON.txt"), "_CON.txt");
        assert!(validate_name("ok name.pdf").is_ok());
        assert!(validate_name("..").is_err());
    }
}
