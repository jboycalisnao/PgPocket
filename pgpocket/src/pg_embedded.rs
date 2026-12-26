use std::fs;
use std::io::Cursor;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

#[cfg(feature = "bundled-pg")]
const BUNDLED_PG_ZIP: &[u8] = include_bytes!("../vendor/pgsql.zip");

pub struct ManagedPostgres {
    pub database_url: String,
    bin_dir: PathBuf,
    db_dir: PathBuf,
}

impl ManagedPostgres {
    pub fn stop(&self) {
        let pg_ctl = self.bin_dir.join(exe_name("pg_ctl"));
        if pg_ctl.exists() && self.db_dir.join("postmaster.pid").exists() {
            let _ = Command::new(pg_ctl)
                .args(["-D", &self.db_dir.to_string_lossy(), "stop", "-m", "fast"])
                .output();
        }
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

fn find_bin_dir(data_dir: &Path) -> Result<PathBuf, String> {
    let runtime_dir = data_dir.join("runtime");
    let runtime_bin = runtime_dir.join("bin");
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

    // Extract bundled-pg zip if compiled with --features bundled-pg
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

pub fn start_embedded_postgres(data_dir: &Path, port: u16) -> Result<ManagedPostgres, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("Failed to create data dir: {e}"))?;
    let bin_dir = find_bin_dir(data_dir)?;
    let db_dir = data_dir.join("db");
    let log_file = data_dir.join("postgres.log");

    let initdb = bin_dir.join(exe_name("initdb"));
    let pg_ctl = bin_dir.join(exe_name("pg_ctl"));
    let createdb = bin_dir.join(exe_name("createdb"));

    if !db_dir.join("PG_VERSION").exists() {
        if db_dir.exists() {
            let _ = fs::remove_dir_all(&db_dir);
        }
        println!("Initializing PostgreSQL cluster in {}...", db_dir.display());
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
    }

    // Start PostgreSQL if not already listening
    if TcpStream::connect(("127.0.0.1", port)).is_err() {
        println!("Starting embedded PostgreSQL on 127.0.0.1:{port}...");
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
            return Err(format!(
                "pg_ctl start failed (see {})",
                log_file.display()
            ));
        }

        // Wait up to 10s for TCP readiness
        let mut ready = false;
        for _ in 0..40 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        if !ready {
            return Err(format!("PostgreSQL did not become ready on port {port}"));
        }
    }

    // Ensure 'pgpocket' database exists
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
