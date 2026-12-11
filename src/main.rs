#![allow(dead_code)]

//! treescan — deterministic filesystem scan capture & diff.
//!
//! Subcommands:
//!   scan  ROOTS...            capture full-fidelity records (TSV) for later diffing
//!   diff  OLD NEW             compare two captures (added / removed / changed)
//!   ingest CAPTURE --db FILE  load a .tsv capture into a sqlite table (feature `sqlite`)
//!   list  PATHS...            legacy human-readable text listing
//!
//! CORE scan/diff over .tsv captures are pure-Rust and have no C dependency,
//! so a device cross-build with `--no-default-features` keeps full scan+diff.
//! The `sqlite` feature (default ON) adds `ingest` and lets `diff` read `.db`
//! captures as well as `.tsv`.
//!
//! Capture format (TSV, one record per line, newline-terminated).
//! Header lines begin with `#` and carry metadata (format+version, tool
//! version, host, roots, and the column order).
//!
//! COLUMN ORDER (fixed):
//!   1  kind         one of f (regular file) / d (directory) / l (symlink) / o (other/special)
//!   2  size         u64, decimal (st_size; for symlink = length of the link path per lstat)
//!   3  mode         u32, decimal (raw st_mode, includes type + permission bits)
//!   4  uid          u32, decimal
//!   5  gid          u32, decimal
//!   6  mtime_sec    i64, decimal (seconds since epoch)
//!   7  mtime_nsec   u32, decimal (nanosecond part of mtime)
//!   8  md5          32 lowercase hex for regular files; EMPTY for dir/symlink/special;
//!                   the literal token `OVERSIZE` for a regular file skipped due to --maxsumsize
//!   9  path         absolute/scanned path, backslash-escaped (see below)
//!   10 link_target  symlink target, backslash-escaped; EMPTY for non-symlinks
//!
//! ESCAPING (path and link_target only): `\` -> `\\`, TAB -> `\t`, LF -> `\n`.
//! Numeric/hex/kind fields never contain those bytes, so they are emitted raw.
//!
//! OVERSIZE marker: an empty md5 means "hash not applicable" (dir/symlink/special)
//! whereas the literal `OVERSIZE` means "regular file, intentionally not hashed
//! because it exceeded --maxsumsize". The two are therefore distinguishable.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

use clap::{Parser, Subcommand};
use chrono::{DateTime, Utc};
use globset::{Glob, GlobSet, GlobSetBuilder};
use md5::Context;
use walkdir::WalkDir;

const CAPTURE_FORMAT: &str = "treescan-capture v1";
const COLUMNS: &str =
    "kind\tsize\tmode\tuid\tgid\tmtime_sec\tmtime_nsec\tmd5\tpath\tlink_target";

/// Noise paths excluded by `diff` unless `--no-default-excludes` is given.
/// These are volatile runtime/state locations whose churn drowns out the
/// real signal on a running system. Explicit `--exclude` globs ADD to this
/// set rather than replacing it.
const DEFAULT_EXCLUDES: &[&str] = &[
    "/var/log/**",
    "/var/cache/**",
    "/var/lib/**",
    "/run/**",
    "/tmp",
    "/tmp/**",
    "/proc/**",
    "/sys/**",
    "/dev/**",
    "/etc/ld.so.cache",
    "/var/spool/**",
    "/home/*/.bash_history",
];

#[derive(Parser, Debug)]
#[clap(author, version, about = "Deterministic filesystem scan capture & diff.")]
struct Cli {
    #[clap(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Walk roots and emit one full-fidelity TSV record per entry.
    Scan(ScanArgs),
    /// Compare two capture files (added / removed / changed).
    Diff(DiffArgs),
    /// Load a .tsv capture into a sqlite table.
    #[cfg(feature = "sqlite")]
    Ingest(IngestArgs),
    /// Legacy human-readable text listing (original treescan output).
    List(ListArgs),
}

#[derive(Parser, Debug)]
struct ScanArgs {
    /// Optional perf cap in MB. 0 = unlimited (hash every regular file).
    /// Regular files larger than this are still recorded but with md5=OVERSIZE.
    #[clap(long, default_value_t = 0)]
    maxsumsize: u64,

    /// Write the capture here instead of stdout.
    #[clap(long, parse(from_os_str))]
    out: Option<PathBuf>,

    /// One or more roots to scan (each walked with same_file_system semantics).
    #[clap(name = "ROOTS", parse(from_os_str), required = true)]
    roots: Vec<PathBuf>,
}

#[derive(Parser, Debug)]
#[clap(after_help = "\
DEFAULT NOISE FILTERING (for a clean signal out of the box):
  Unless --no-default-excludes is given, these globs are dropped:
    /var/log/**  /var/cache/**  /var/lib/**  /run/**  /tmp  /tmp/**
    /proc/**  /sys/**  /dev/**  /etc/ld.so.cache  /var/spool/**
    /home/*/.bash_history
  Entries whose ONLY difference is mtime are also treated as unchanged
  unless --show-mtime is given.

  --exclude globs ADD to the default set (they do not replace it) and
  --ignore-mtime still forces mtime-only diffs to be dropped even when
  --show-mtime is present. So a plain `treescan diff A B` is already quiet.")]
struct DiffArgs {
    #[clap(name = "OLD", parse(from_os_str))]
    old: PathBuf,
    #[clap(name = "NEW", parse(from_os_str))]
    new: PathBuf,

    /// Ignore entries whose ONLY difference is mtime. This is already the
    /// default; the flag forces it even alongside --show-mtime.
    #[clap(long)]
    ignore_mtime: bool,

    /// Include entries whose ONLY difference is mtime (undo the default
    /// mtime-only suppression).
    #[clap(long)]
    show_mtime: bool,

    /// Drop paths matching any of these globs (repeatable). ADDs to the
    /// built-in default exclude set.
    #[clap(long)]
    exclude: Vec<String>,

    /// Turn OFF the built-in default path exclude set (see below). Explicit
    /// --exclude globs still apply.
    #[clap(long)]
    no_default_excludes: bool,

    /// Print only changed paths, no field detail.
    #[clap(long)]
    names: bool,

    /// Print only counts (added/removed/changed).
    #[clap(long)]
    summary: bool,
}

#[cfg(feature = "sqlite")]
#[derive(Parser, Debug)]
struct IngestArgs {
    /// Capture file (.tsv) to load.
    #[clap(name = "CAPTURE", parse(from_os_str))]
    capture: PathBuf,

    /// SQLite database file to write/append into (table `files`).
    #[clap(long, parse(from_os_str))]
    db: PathBuf,

    /// Drop any existing `files` table first (default: replace rows by path).
    #[clap(long)]
    fresh: bool,
}

#[derive(Parser, Debug)]
struct ListArgs {
    /// Activate debug mode
    #[clap(short, long)]
    debug: bool,

    #[clap(short, long, default_value_t = 3)]
    maxsumsize: u64,

    #[clap(long, default_value_t = 8)]
    hashlen: u32,

    /// Files to process
    #[clap(name = "PATHS", parse(from_os_str))]
    paths: Vec<PathBuf>,
}

// ----------------------------------------------------------------------------
// escaping helpers (path + link_target fields)
// ----------------------------------------------------------------------------

fn escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\t' => o.push_str("\\t"),
            '\n' => o.push_str("\\n"),
            _ => o.push(c),
        }
    }
    o
}

fn unescape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('\\') => o.push('\\'),
                Some('t') => o.push('\t'),
                Some('n') => o.push('\n'),
                Some(other) => {
                    o.push('\\');
                    o.push(other);
                }
                None => o.push('\\'),
            }
        } else {
            o.push(c);
        }
    }
    o
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn md5_file(path: &Path) -> Option<String> {
    let mut file = File::open(path).ok()?;
    let mut ctx = Context::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        ctx.consume(&buf[..n]);
    }
    Some(hex::encode(ctx.compute().0))
}

// ----------------------------------------------------------------------------
// scan
// ----------------------------------------------------------------------------

fn cmd_scan(args: &ScanArgs) -> std::io::Result<()> {
    let mut out: Box<dyn Write> = match &args.out {
        Some(p) => Box::new(BufWriter::new(File::create(p)?)),
        None => Box::new(BufWriter::new(std::io::stdout())),
    };

    let roots_str: Vec<String> = args
        .roots
        .iter()
        .map(|r| escape(&r.to_string_lossy()))
        .collect();

    writeln!(out, "# {}", CAPTURE_FORMAT)?;
    writeln!(out, "# tool: treescan {}", env!("CARGO_PKG_VERSION"))?;
    writeln!(out, "# host: {}", hostname())?;
    writeln!(out, "# roots: {}", roots_str.join("\t"))?;
    writeln!(out, "# columns: {}", COLUMNS)?;

    for root in &args.roots {
        for result in WalkDir::new(root)
            .sort_by_file_name()
            .same_file_system(true)
        {
            match result {
                Ok(entry) => {
                    if let Err(e) = emit_record(&mut *out, entry.path(), args.maxsumsize) {
                        eprintln!("treescan: record error for {}: {}", entry.path().display(), e);
                    }
                }
                // Scan/permission errors go to STDERR, never into the capture.
                Err(e) => eprintln!("treescan: scan error: {}", e),
            }
        }
    }

    out.flush()
}

fn emit_record(out: &mut dyn Write, path: &Path, maxsumsize: u64) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    let ft = meta.file_type();

    let kind = if ft.is_symlink() {
        'l'
    } else if ft.is_dir() {
        'd'
    } else if ft.is_file() {
        'f'
    } else {
        'o'
    };

    let size = meta.size();
    let mode = meta.mode();
    let uid = meta.uid();
    let gid = meta.gid();
    let mtime_sec = meta.mtime();
    let mtime_nsec = meta.mtime_nsec() as u32;

    let md5 = if kind == 'f' {
        if maxsumsize > 0 && size > maxsumsize * 1024 * 1024 {
            "OVERSIZE".to_string()
        } else {
            match md5_file(path) {
                Some(h) => h,
                None => {
                    eprintln!("treescan: could not read {} for hashing", path.display());
                    String::new()
                }
            }
        }
    } else {
        String::new()
    };

    let link = if kind == 'l' {
        match std::fs::read_link(path) {
            Ok(t) => escape(&t.to_string_lossy()),
            Err(_) => String::new(),
        }
    } else {
        String::new()
    };

    writeln!(
        out,
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        kind,
        size,
        mode,
        uid,
        gid,
        mtime_sec,
        mtime_nsec,
        md5,
        escape(&path.to_string_lossy()),
        link,
    )
}

// ----------------------------------------------------------------------------
// diff
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct Rec {
    kind: char,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    msec: i64,
    mnsec: u32,
    md5: String,
    link: String,
}

fn parse_capture(path: &Path) -> std::io::Result<HashMap<String, Rec>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut map = HashMap::new();

    for line in reader.lines() {
        let line = line?;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 10 {
            eprintln!("treescan: skipping malformed record: {}", line);
            continue;
        }
        let rec = Rec {
            kind: f[0].chars().next().unwrap_or('?'),
            size: f[1].parse().unwrap_or(0),
            mode: f[2].parse().unwrap_or(0),
            uid: f[3].parse().unwrap_or(0),
            gid: f[4].parse().unwrap_or(0),
            msec: f[5].parse().unwrap_or(0),
            mnsec: f[6].parse().unwrap_or(0),
            md5: f[7].to_string(),
            link: unescape(f[9]),
        };
        let key = unescape(f[8]);
        map.insert(key, rec);
    }
    Ok(map)
}

/// Load a capture into a path->Rec map, auto-detecting a TSV capture vs a
/// sqlite `.db` (by header magic, then by `.db` extension). Without the
/// `sqlite` feature everything is treated as TSV.
fn load_capture(path: &Path) -> std::io::Result<HashMap<String, Rec>> {
    #[cfg(feature = "sqlite")]
    {
        if is_sqlite_db(path) {
            return sqlite_load_capture(path).map_err(|e| {
                std::io::Error::new(
                    std::io::ErrorKind::Other,
                    format!("sqlite load {}: {}", path.display(), e),
                )
            });
        }
    }
    parse_capture(path)
}

/// Names of fields (other than mtime) that differ, plus "mtime" appended last
/// if the mtime differs. Order is stable for deterministic output.
fn diff_fields(a: &Rec, b: &Rec) -> Vec<&'static str> {
    let mut f = Vec::new();
    if a.kind != b.kind {
        f.push("kind");
    }
    if a.size != b.size {
        f.push("size");
    }
    if a.mode != b.mode {
        f.push("mode");
    }
    if a.uid != b.uid {
        f.push("uid");
    }
    if a.gid != b.gid {
        f.push("gid");
    }
    if a.md5 != b.md5 {
        f.push("md5");
    }
    if a.link != b.link {
        f.push("link");
    }
    if a.msec != b.msec || a.mnsec != b.mnsec {
        f.push("mtime");
    }
    f
}

fn build_globset(patterns: &[String]) -> Result<GlobSet, globset::Error> {
    let mut b = GlobSetBuilder::new();
    for p in patterns {
        b.add(Glob::new(p)?);
    }
    b.build()
}

fn cmd_diff(args: &DiffArgs) -> std::io::Result<()> {
    let old = load_capture(&args.old)?;
    let new = load_capture(&args.new)?;

    // Built-in noise defaults (unless disabled) PLUS any explicit --exclude.
    let mut patterns: Vec<String> = Vec::new();
    if !args.no_default_excludes {
        patterns.extend(DEFAULT_EXCLUDES.iter().map(|s| s.to_string()));
    }
    patterns.extend(args.exclude.iter().cloned());

    let globset = match build_globset(&patterns) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("treescan: bad exclude glob: {}", e);
            std::process::exit(2);
        }
    };
    let excluded = |p: &str| !patterns.is_empty() && globset.is_match(p);

    // mtime-only diffs are suppressed by default; --show-mtime re-enables
    // them, but an explicit --ignore-mtime always wins (adds suppression).
    let ignore_mtime = args.ignore_mtime || !args.show_mtime;

    let mut added: Vec<&String> = new
        .keys()
        .filter(|p| !old.contains_key(*p) && !excluded(p))
        .collect();
    let mut removed: Vec<&String> = old
        .keys()
        .filter(|p| !new.contains_key(*p) && !excluded(p))
        .collect();

    // changed: (path, differing fields)
    let mut changed: Vec<(&String, Vec<&'static str>)> = Vec::new();
    for (path, orec) in &old {
        if excluded(path) {
            continue;
        }
        if let Some(nrec) = new.get(path) {
            let mut fields = diff_fields(orec, nrec);
            if ignore_mtime {
                fields.retain(|f| *f != "mtime");
            }
            if !fields.is_empty() {
                changed.push((path, fields));
            }
        }
    }

    added.sort();
    removed.sort();
    changed.sort_by(|a, b| a.0.cmp(b.0));

    if args.summary {
        println!("added: {}", added.len());
        println!("removed: {}", removed.len());
        println!("changed: {}", changed.len());
        return Ok(());
    }

    if args.names {
        for (path, _) in &changed {
            println!("{}", path);
        }
        return Ok(());
    }

    for path in &added {
        println!("+ {}", path);
    }
    for path in &removed {
        println!("- {}", path);
    }
    for (path, fields) in &changed {
        println!("* {} [{}]", path, fields.join(", "));
    }

    Ok(())
}

// ----------------------------------------------------------------------------
// sqlite (feature-gated; host-only). CORE scan/diff never reference this.
// ----------------------------------------------------------------------------

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::{Rec, parse_capture};
    use std::collections::HashMap;
    use std::fs::File;
    use std::io::Read;
    use std::path::Path;

    use rusqlite::Connection;

    const SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS files (
    path       TEXT PRIMARY KEY,
    kind       TEXT,
    size       INTEGER,
    mode       INTEGER,
    uid        INTEGER,
    gid        INTEGER,
    mtime_sec  INTEGER,
    mtime_nsec INTEGER,
    md5        TEXT,
    link       TEXT
)";

    /// True if `path` is a sqlite database — decided by the file header magic,
    /// falling back to a `.db` extension for not-yet-created targets.
    pub fn is_sqlite_db(path: &Path) -> bool {
        if let Ok(mut f) = File::open(path) {
            let mut buf = [0u8; 16];
            if f.read(&mut buf).unwrap_or(0) == 16 && &buf == b"SQLite format 3\0" {
                return true;
            }
        }
        path.extension().map_or(false, |e| e == "db")
    }

    /// Load every row of the `files` table into a path -> Rec map.
    pub fn load_capture(path: &Path) -> rusqlite::Result<HashMap<String, Rec>> {
        let conn = Connection::open(path)?;
        let mut stmt = conn.prepare(
            "SELECT path, kind, size, mode, uid, gid, mtime_sec, mtime_nsec, md5, link FROM files",
        )?;
        let rows = stmt.query_map([], |row| {
            let path: String = row.get(0)?;
            let kind: String = row.get(1)?;
            let rec = Rec {
                kind: kind.chars().next().unwrap_or('?'),
                size: row.get::<_, i64>(2)? as u64,
                mode: row.get::<_, i64>(3)? as u32,
                uid: row.get::<_, i64>(4)? as u32,
                gid: row.get::<_, i64>(5)? as u32,
                msec: row.get(6)?,
                mnsec: row.get::<_, i64>(7)? as u32,
                md5: row.get(8)?,
                link: row.get(9)?,
            };
            Ok((path, rec))
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let (p, rec) = r?;
            map.insert(p, rec);
        }
        Ok(map)
    }

    /// Load a .tsv capture into the sqlite `files` table.
    pub fn ingest(capture: &Path, db: &Path, fresh: bool) -> std::io::Result<()> {
        let map = parse_capture(capture)?;

        let to_io = |e: rusqlite::Error| {
            std::io::Error::new(std::io::ErrorKind::Other, format!("sqlite: {}", e))
        };

        let mut conn = Connection::open(db).map_err(to_io)?;
        if fresh {
            conn.execute("DROP TABLE IF EXISTS files", []).map_err(to_io)?;
        }
        conn.execute(SCHEMA, []).map_err(to_io)?;

        let tx = conn.transaction().map_err(to_io)?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT OR REPLACE INTO files \
                     (path, kind, size, mode, uid, gid, mtime_sec, mtime_nsec, md5, link) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .map_err(to_io)?;
            for (path, r) in &map {
                stmt.execute(rusqlite::params![
                    path,
                    r.kind.to_string(),
                    r.size as i64,
                    r.mode as i64,
                    r.uid as i64,
                    r.gid as i64,
                    r.msec,
                    r.mnsec as i64,
                    r.md5,
                    r.link,
                ])
                .map_err(to_io)?;
            }
        }
        tx.commit().map_err(to_io)?;

        eprintln!(
            "treescan: ingested {} records from {} into {}",
            map.len(),
            capture.display(),
            db.display()
        );
        Ok(())
    }
}

#[cfg(feature = "sqlite")]
use sqlite::{is_sqlite_db, load_capture as sqlite_load_capture};

#[cfg(feature = "sqlite")]
fn cmd_ingest(args: &IngestArgs) -> std::io::Result<()> {
    sqlite::ingest(&args.capture, &args.db, args.fresh)
}

// ----------------------------------------------------------------------------
// list (legacy human-readable listing — original treescan behaviour)
// ----------------------------------------------------------------------------

struct Scanner<'a> {
    args: &'a ListArgs,
    users: HashMap<u32, String>,
    groups: HashMap<u32, String>,
    root: PathBuf,
    parent: PathBuf,
    dev: u64,
    count: u64,
}

impl<'a> Scanner<'a> {
    fn new(args: &'a ListArgs) -> Self {
        Self {
            args,
            users: HashMap::new(),
            groups: HashMap::new(),
            root: PathBuf::new(),
            parent: PathBuf::new(),
            dev: 0,
            count: 0,
        }
    }

    fn scan(&mut self, depth: u32, dirs: Vec<PathBuf>) {
        for dir in dirs {
            if self.args.debug {
                eprintln!("{:?}", dir.metadata());
            }

            if depth == 0 {
                self.root = dir.to_path_buf();
                self.dev = dir.metadata().unwrap().dev();
                self.count = 0;

                println!("{}", "-".repeat(40));
                println!("(root) {}:", dir.to_string_lossy());
            } else {
                println!();
                self.parent = dir.clone();
                if let Ok(x) = dir.strip_prefix(&self.root) {
                    println!("{}/:", x.to_string_lossy());
                }
            }

            self.visit(
                depth,
                WalkDir::new(dir)
                    .sort_by_file_name()
                    .min_depth(1)
                    .max_depth(1)
                    .same_file_system(true),
            );

            if depth == 0 {
                println!("total bytes: {}", self.count);
            }
        }
    }

    fn visit(&mut self, depth: u32, walk: WalkDir) {
        let mut dirs: Vec<PathBuf> = Vec::new();

        for res in walk {
            if self.args.debug {
                eprintln!("visit {:?}", res);
            }

            if let Ok(entry) = res {
                let path = entry.path();
                let buf = path.to_path_buf();

                self.report(&buf);

                if path.is_dir() && !path.is_symlink() {
                    if path.metadata().unwrap().dev() == self.dev {
                        dirs.push(buf);
                    }
                }
            } else {
                eprintln!("treescan: list error: {:?}", res);
            }
        }

        self.scan(depth + 1, dirs);
    }

    fn report(&mut self, path: &PathBuf) {
        let mut perms = String::new();
        let mut flen = 0;
        let mut owner = String::new();
        let mut ts = String::new();
        let mut hash = String::new();
        let mut extra = String::new();

        let fname = match path.file_name() {
            Some(name) => name.to_string_lossy(),
            None => Cow::Borrowed("?"),
        };

        let meta = if path.is_symlink() {
            std::fs::symlink_metadata(path)
        } else {
            path.metadata()
        };

        let otherdev;
        if let Ok(meta) = meta {
            flen = meta.len();
            perms.push_str(&unix_mode::to_string(meta.permissions().mode()));
            otherdev = meta.dev() != self.dev;
            if let Ok(mtime) = meta.modified() {
                let now: DateTime<Utc> = mtime.into();
                ts.push_str(&format!("{}", now.format("%Y-%m-%dT%H:%M")));
            } else {
                ts.push_str("?");
            }

            let uid = meta.uid();
            let user: &str = match self.users.get(&uid) {
                Some(name) => name,
                None => {
                    let name = match users::get_user_by_uid(uid) {
                        Some(user) => user.name().to_string_lossy().into_owned(),
                        None => "?".into(),
                    };
                    self.users.insert(uid, name);
                    self.users.get(&uid).unwrap()
                }
            };

            let user: String = if user.len() > 8 {
                format!("~{:<7}", &user[user.len() - 7..])
            } else {
                user.into()
            };

            let gid = meta.gid();
            let group: &str = match self.groups.get(&gid) {
                Some(name) => name,
                None => {
                    let name = match users::get_group_by_gid(gid) {
                        Some(grp) => grp.name().to_string_lossy().into_owned(),
                        None => "?".into(),
                    };
                    self.groups.insert(gid, name);
                    self.groups.get(&gid).unwrap()
                }
            };

            let group: String = if group.len() > 8 {
                format!("~{:<7}", &group[group.len() - 7..])
            } else {
                group.into()
            };

            owner.push_str(&format!("{:8} {:8}", &user, &group));
        } else {
            perms.push_str("no meta");
            otherdev = false;
        }

        if path.is_symlink() {
            extra.push_str(" -> ");
            extra.push_str(&std::fs::read_link(path).unwrap().to_string_lossy());
            self.count += flen;
        } else if path.is_dir() {
            extra.push_str("/");
            ts.clear();
            hash.clear();
            flen = 0;
            if otherdev {
                extra.push_str(" (mountpoint)");
            }
        } else if path.is_file() {
            self.count += flen;

            if flen > 0 && flen < self.args.maxsumsize * 1024 * 1024 {
                let mut md5 = Context::new();
                if let Ok(mut file) = std::fs::File::open(&path) {
                    const CHUNK: usize = 1024 * 64;
                    let mut chunk = Vec::with_capacity(CHUNK);
                    while let Ok(n) = Read::by_ref(&mut file).take(CHUNK as u64).read_to_end(&mut chunk) {
                        md5.consume(&chunk[..n]);
                        if n < CHUNK {
                            break;
                        }
                        chunk.clear();
                    }
                }
                hash.push_str(&hex::encode(md5.compute().0)[..8]);
            } else {
                hash.push_str(&"-".repeat(self.args.hashlen as usize));
            }
        }

        println!(
            "{:10} {:10} {:17} {:16} {:8} {}{}",
            perms, flen, owner, ts, hash, fname, extra
        );
    }
}

fn cmd_list(args: &ListArgs) {
    let mut paths = args.paths.clone();
    if paths.is_empty() {
        paths.push(".".into());
    }
    let mut scanner = Scanner::new(args);
    scanner.scan(0, paths);
}

// ----------------------------------------------------------------------------

fn main() {
    let cli = Cli::parse();
    let result = match &cli.cmd {
        Command::Scan(a) => cmd_scan(a),
        Command::Diff(a) => cmd_diff(a),
        #[cfg(feature = "sqlite")]
        Command::Ingest(a) => cmd_ingest(a),
        Command::List(a) => {
            cmd_list(a);
            Ok(())
        }
    };
    if let Err(e) = result {
        eprintln!("treescan: {}", e);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    // Hash of empty string
    #[test]
    fn md5_empty() {
        let x = md5::Context::new();
        assert_eq!(
            "d41d8cd98f00b204e9800998ecf8427e",
            format!("{:?}", x.compute())
        );
    }

    #[test]
    fn escape_roundtrip() {
        let cases = [
            "plain/path",
            "with\ttab",
            "with\nnewline",
            "with\\backslash",
            "mixed\t\\\n end",
        ];
        for c in cases {
            assert_eq!(unescape(&escape(c)), c, "roundtrip failed for {:?}", c);
        }
    }

    fn rec() -> Rec {
        Rec {
            kind: 'f',
            size: 10,
            mode: 0o100644,
            uid: 1000,
            gid: 1000,
            msec: 100,
            mnsec: 0,
            md5: "abc".into(),
            link: String::new(),
        }
    }

    #[test]
    fn diff_detects_size() {
        let a = rec();
        let mut b = rec();
        b.size = 20;
        assert_eq!(diff_fields(&a, &b), vec!["size"]);
    }

    #[test]
    fn diff_mtime_only() {
        let a = rec();
        let mut b = rec();
        b.msec = 200;
        // full diff sees mtime
        assert_eq!(diff_fields(&a, &b), vec!["mtime"]);
        // and after retaining non-mtime, it is empty (ignore-mtime behaviour)
        let mut fields = diff_fields(&a, &b);
        fields.retain(|f| *f != "mtime");
        assert!(fields.is_empty());
    }

    #[test]
    fn diff_no_change() {
        assert!(diff_fields(&rec(), &rec()).is_empty());
    }

    #[test]
    fn default_excludes_match_noise() {
        let gs = build_globset(
            &DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .expect("default excludes must be valid globs");

        // Noise that must be dropped.
        for p in [
            "/var/log/syslog",
            "/var/cache/apt/pkgcache.bin",
            "/var/lib/dpkg/status",
            "/run/utmp",
            "/tmp",
            "/tmp/foo/bar",
            "/proc/1/stat",
            "/sys/kernel/mm",
            "/dev/null",
            "/etc/ld.so.cache",
            "/var/spool/cron/root",
            "/home/pi/.bash_history",
        ] {
            assert!(gs.is_match(p), "expected default exclude to match {p}");
        }

        // Real signal that must survive.
        for p in [
            "/etc/passwd",
            "/usr/bin/treescan",
            "/home/pi/.bashrc",
            "/opt/app/config.toml",
        ] {
            assert!(!gs.is_match(p), "default exclude should NOT match {p}");
        }
    }
}

// EOF
