use std::fs;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[cfg(feature = "bundled-pg")]
use std::io::{Cursor, Read};

#[cfg(feature = "bundled-pg")]
const BUNDLED_PG_ZIP: &[u8] = include_bytes!("../vendor/pgsql.zip");

pub struct ManagedPostgres {
    pub database_url: String,
    bin_dir: PathBuf,
    db_dir: PathBuf,
}

impl ManagedPostgres {
    pub fn stop(&self) {
        stop_pg_cluster(&self.bin_dir, &self.db_dir);
    }
}

impl Drop for ManagedPostgres {
    fn drop(&mut self) {
        self.stop();
    }
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

fn stop_pg_cluster(bin_dir: &Path, db_dir: &Path) {
    let pg_ctl = bin_dir.join(exe_name("pg_ctl"));
    if pg_ctl.exists() && db_dir.join("postmaster.pid").exists() {
        let _ = Command::new(pg_ctl)
            .args(["-D", &db_dir.to_string_lossy(), "stop", "-m", "fast"])
            .output();
    }
}

pub fn parse_major_version(version: &str) -> Option<&str> {
    let trimmed = version.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return None;
    }
    let major = trimmed.split('.').next()?.trim();
    if major.is_empty() || !major.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(major)
}

pub fn needs_runtime_refresh(
    installed_version: Option<&str>,
    bundled_version: &str,
    postgres_exists: bool,
) -> bool {
    if !postgres_exists {
        return true;
    }
    let bundled = bundled_version.trim().trim_start_matches('\u{feff}');
    match installed_version {
        Some(v) => v.trim().trim_start_matches('\u{feff}') != bundled,
        None => true,
    }
}

pub fn needs_major_migration(db_major: Option<&str>, runtime_major: Option<&str>) -> bool {
    match (db_major.map(str::trim), runtime_major.map(str::trim)) {
        (Some(d), Some(r)) if !d.is_empty() && !r.is_empty() => d != r,
        _ => false,
    }
}

#[cfg(feature = "bundled-pg")]
fn read_bundled_pg_version() -> Option<String> {
    let reader = Cursor::new(BUNDLED_PG_ZIP);
    let mut archive = zip::ZipArchive::new(reader).ok()?;
    let mut file = archive.by_name("PG_RUNTIME_VERSION").ok()?;
    let mut s = String::new();
    file.read_to_string(&mut s).ok()?;
    let trimmed = s.trim().trim_start_matches('\u{feff}').to_string();
    if trimmed.is_empty() { None } else { Some(trimmed) }
}

#[cfg(feature = "bundled-pg")]
fn extract_zip(bytes: &[u8], dest: &Path) -> Result<(), String> {
    fs::create_dir_all(dest).map_err(|e| format!("Failed to create runtime dir: {e}"))?;
    let reader = Cursor::new(bytes);
    let mut archive =
        zip::ZipArchive::new(reader).map_err(|e| format!("Invalid zip archive: {e}"))?;

    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| format!("Zip entry error: {e}"))?;
        let Some(rel_path) = file.enclosed_name() else {
            continue;
        };
        let out_path = dest.join(rel_path);
        if file.is_dir() {
            fs::create_dir_all(&out_path).map_err(|e| format!("Dir create error: {e}"))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("Dir create error: {e}"))?;
            }
            let mut out_file =
                fs::File::create(&out_path).map_err(|e| format!("File create error: {e}"))?;
            std::io::copy(&mut file, &mut out_file)
                .map_err(|e| format!("File extract error: {e}"))?;
        }
    }
    Ok(())
}

fn find_bin_dir(data_dir: &Path, port: u16) -> Result<PathBuf, String> {
    let runtime_dir = data_dir.join("runtime");
    let runtime_old = data_dir.join("runtime_old");
    let runtime_bin = runtime_dir.join("bin");
    let db_dir = data_dir.join("db");

    #[cfg(feature = "bundled-pg")]
    {
        let bundled_ver = read_bundled_pg_version().unwrap_or_default();
        let installed_ver = fs::read_to_string(runtime_dir.join("PG_RUNTIME_VERSION")).ok();
        let pg_exists = runtime_bin.join(exe_name("postgres")).exists();

        if !bundled_ver.is_empty()
            && needs_runtime_refresh(installed_ver.as_deref(), &bundled_ver, pg_exists)
        {
            if db_dir.join("postmaster.pid").exists() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return Err(format!(
                    "Cannot upgrade PostgreSQL runtime while Postgres is still running on port {port}. Stop the running instance first."
                ));
            }
            if runtime_old.exists() {
                let _ = fs::remove_dir_all(&runtime_old);
            }
            if runtime_dir.exists() {
                fs::rename(&runtime_dir, &runtime_old)
                    .map_err(|e| format!("Failed to stage previous PostgreSQL runtime: {e}"))?;
            }
            println!(
                "Extracting embedded PostgreSQL runtime ({bundled_ver}) to {}...",
                runtime_dir.display()
            );
            if let Err(e) = extract_zip(BUNDLED_PG_ZIP, &runtime_dir) {
                if runtime_old.exists() && !runtime_dir.exists() {
                    let _ = fs::rename(&runtime_old, &runtime_dir);
                }
                return Err(e);
            }
            let _ = fs::write(runtime_dir.join("PG_RUNTIME_VERSION"), &bundled_ver);
        }
    }

    if runtime_bin.join(exe_name("postgres")).exists() {
        return Ok(runtime_bin);
    }

    // Check if pgsql/ sits alongside pgpocket.exe (portable zip kit mode)
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let sibling_bin = exe_dir.join("pgsql").join("bin");
            if sibling_bin.join(exe_name("postgres")).exists() {
                return Ok(sibling_bin);
            }
        }
    }

    #[cfg(feature = "bundled-pg")]
    {
        println!("Extracting embedded PostgreSQL runtime to {}...", runtime_dir.display());
        extract_zip(BUNDLED_PG_ZIP, &runtime_dir)?;
        if runtime_bin.join(exe_name("postgres")).exists() {
            return Ok(runtime_bin);
        }
        let nested_bin = runtime_dir.join("pgsql").join("bin");
        if nested_bin.join(exe_name("postgres")).exists() {
            return Ok(nested_bin);
        }
        return Err("Embedded PostgreSQL archive did not contain bin/postgres".to_string());
    }

    #[cfg(not(feature = "bundled-pg"))]
    {
        Err(format!(
            "No local PostgreSQL runtime found in '{}' or alongside the executable.\n\
             Either pass --database-url postgres://..., place a portable 'pgsql/' folder next to pgpocket.exe, \
             or run build-kit.ps1 to build with --features bundled-pg.",
            runtime_dir.display()
        ))
    }
}

fn wait_for_pg_tcp(port: u16) -> Result<(), String> {
    for _ in 0..40 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(format!("PostgreSQL did not become ready on port {port}"))
}

fn start_pg_cluster(bin_dir: &Path, db_dir: &Path, log_file: &Path, port: u16) -> Result<(), String> {
    let pg_ctl = bin_dir.join(exe_name("pg_ctl"));
    let listen_opts = format!("-p {port} -h 127.0.0.1");
    let status = Command::new(&pg_ctl)
        .args([
            "-D",
            &db_dir.to_string_lossy(),
            "-l",
            &log_file.to_string_lossy(),
            "-o",
            &listen_opts,
            "start",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("Failed to run pg_ctl start: {e}"))?;
    if !status.success() {
        return Err(format!("pg_ctl start failed (see {})", log_file.display()));
    }
    wait_for_pg_tcp(port)
}

fn init_pg_cluster(bin_dir: &Path, db_dir: &Path) -> Result<(), String> {
    if db_dir.exists() {
        let _ = fs::remove_dir_all(db_dir);
    }
    let initdb = bin_dir.join(exe_name("initdb"));
    let status = Command::new(&initdb)
        .args([
            "-D",
            &db_dir.to_string_lossy(),
            "-U",
            "postgres",
            "-A",
            "trust",
            "--encoding=UTF8",
            "--no-locale",
            "--no-sync",
        ])
        .status()
        .map_err(|e| format!("Failed to run initdb: {e}"))?;
    if !status.success() {
        return Err(format!("initdb failed with exit code {:?}", status.code()));
    }
    Ok(())
}

fn migrate_major_version_if_needed(
    data_dir: &Path,
    new_bin_dir: &Path,
    db_dir: &Path,
    base_port: u16,
) -> Result<(), String> {
    let runtime_old = data_dir.join("runtime_old");
    let db_ver_path = db_dir.join("PG_VERSION");
    if !db_ver_path.exists() {
        if runtime_old.exists() {
            let _ = fs::remove_dir_all(&runtime_old);
        }
        return Ok(());
    }

    let db_major = fs::read_to_string(&db_ver_path).ok();
    let runtime_ver = fs::read_to_string(data_dir.join("runtime").join("PG_RUNTIME_VERSION")).ok();
    let runtime_major = runtime_ver.as_deref().and_then(parse_major_version);

    if !needs_major_migration(db_major.as_deref(), runtime_major) {
        if runtime_old.exists() {
            let _ = fs::remove_dir_all(&runtime_old);
        }
        return Ok(());
    }

    let old_major = db_major.as_deref().unwrap_or("old").trim().to_string();
    let new_major = runtime_major.unwrap_or("new");
    let old_bin_dir = runtime_old.join("bin");
    if !old_bin_dir.join(exe_name("postgres")).exists() {
        return Err(format!(
            "Cluster in {} is PostgreSQL {old_major}, but runtime is {new_major} and previous runtime_old/bin was not found.",
            db_dir.display()
        ));
    }

    println!("Upgrading embedded PostgreSQL cluster from v{old_major} to v{new_major}...");
    let temp_port = if base_port < 65000 { base_port + 100 } else { base_port - 100 };
    let dump_file = data_dir.join("upgrade_dump.sql");
    let db_new_dir = data_dir.join("db_new");
    let migration_log = data_dir.join("postgres_upgrade.log");

    // Step A: Dump existing cluster using old server + new (or old) pg_dumpall
    start_pg_cluster(&old_bin_dir, db_dir, &migration_log, temp_port)?;
    let pg_dumpall = if new_bin_dir.join(exe_name("pg_dumpall")).exists() {
        new_bin_dir.join(exe_name("pg_dumpall"))
    } else {
        old_bin_dir.join(exe_name("pg_dumpall"))
    };
    let dump_status = Command::new(&pg_dumpall)
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &temp_port.to_string(),
            "-U",
            "postgres",
            "-f",
            &dump_file.to_string_lossy(),
        ])
        .status()
        .map_err(|e| format!("Failed to run pg_dumpall: {e}"))?;
    stop_pg_cluster(&old_bin_dir, db_dir);
    if !dump_status.success() {
        let _ = fs::remove_file(&dump_file);
        return Err("pg_dumpall failed during major PostgreSQL upgrade".to_string());
    }

    // Step B: Initialize new cluster and restore dump
    if let Err(e) = init_pg_cluster(new_bin_dir, &db_new_dir) {
        let _ = fs::remove_dir_all(&db_new_dir);
        let _ = fs::remove_file(&dump_file);
        return Err(e);
    }
    if let Err(e) = start_pg_cluster(new_bin_dir, &db_new_dir, &migration_log, temp_port) {
        let _ = fs::remove_dir_all(&db_new_dir);
        let _ = fs::remove_file(&dump_file);
        return Err(e);
    }
    let restore_status = Command::new(new_bin_dir.join(exe_name("psql")))
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &temp_port.to_string(),
            "-U",
            "postgres",
            "-f",
            &dump_file.to_string_lossy(),
        ])
        .output();
    stop_pg_cluster(new_bin_dir, &db_new_dir);

    match restore_status {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let _ = fs::remove_dir_all(&db_new_dir);
            let _ = fs::remove_file(&dump_file);
            return Err(format!(
                "psql restore failed during major upgrade: {}",
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&db_new_dir);
            let _ = fs::remove_file(&dump_file);
            return Err(format!("Failed to execute psql restore: {e}"));
        }
    }

    // Step C: Atomic swap with backup preservation
    let backup_dir = data_dir.join(format!("db_backup_v{old_major}"));
    if backup_dir.exists() {
        let _ = fs::remove_dir_all(&backup_dir);
    }
    fs::rename(db_dir, &backup_dir)
        .map_err(|e| format!("Failed to back up old cluster: {e}"))?;
    if let Err(e) = fs::rename(&db_new_dir, db_dir) {
        let _ = fs::rename(&backup_dir, db_dir);
        return Err(format!("Failed to activate upgraded cluster: {e}"));
    }

    let _ = fs::remove_file(&dump_file);
    let _ = fs::remove_dir_all(&runtime_old);
    println!(
        "PostgreSQL cluster upgraded to v{new_major} (previous cluster preserved at {}).",
        backup_dir.display()
    );
    Ok(())
}

pub fn start_embedded_postgres(data_dir: &Path, port: u16) -> Result<ManagedPostgres, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Failed to create data dir: {e}"))?;
    let bin_dir = find_bin_dir(data_dir, port)?;
    let db_dir = data_dir.join("db");
    let log_file = data_dir.join("postgres.log");

    migrate_major_version_if_needed(data_dir, &bin_dir, &db_dir, port)?;

    if !db_dir.join("PG_VERSION").exists() {
        println!("Initializing PostgreSQL cluster in {}...", db_dir.display());
        init_pg_cluster(&bin_dir, &db_dir)?;
    }

    // Start PostgreSQL if not already listening
    if TcpStream::connect(("127.0.0.1", port)).is_err() {
        println!("Starting embedded PostgreSQL on 127.0.0.1:{port}...");
        start_pg_cluster(&bin_dir, &db_dir, &log_file, port)?;
    }

    // Ensure 'pgpocket' database exists
    let createdb = bin_dir.join(exe_name("createdb"));
    let _ = Command::new(&createdb)
        .args([
            "-h",
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-U",
            "postgres",
            "pgpocket",
        ])
        .output();

    Ok(ManagedPostgres {
        database_url: format!("postgres://postgres@127.0.0.1:{port}/pgpocket"),
        bin_dir,
        db_dir,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_major_version_correctly() {
        assert_eq!(parse_major_version("16.6-1"), Some("16"));
        assert_eq!(parse_major_version("17.0-1"), Some("17"));
        assert_eq!(parse_major_version("  18.2 "), Some("18"));
        assert_eq!(parse_major_version(""), None);
    }

    #[test]
    fn detects_runtime_refresh() {
        assert!(needs_runtime_refresh(Some("16.6-1"), "16.8-1", true));
        assert!(!needs_runtime_refresh(Some("16.6-1"), "16.6-1", true));
        assert!(needs_runtime_refresh(None, "16.6-1", true));
        assert!(needs_runtime_refresh(Some("16.6-1"), "16.6-1", false));
    }

    #[test]
    fn detects_major_migration() {
        assert!(!needs_major_migration(Some("16"), Some("16")));
        assert!(needs_major_migration(Some("16"), Some("17")));
        assert!(!needs_major_migration(None, Some("17")));
    }
}
