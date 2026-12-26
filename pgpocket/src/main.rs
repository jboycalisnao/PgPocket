mod auth;
mod db;
mod models;
mod pg_embedded;
mod routes;
mod rules;

use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tokio::sync::broadcast;

use crate::pg_embedded::{start_embedded_postgres, ManagedPostgres};
use crate::routes::{build_router, AppState};

#[derive(Parser, Debug)]
#[command(
    name = "pgpocket",
    version,
    about = "PgPocket — Single-executable BaaS powered by PostgreSQL"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the PgPocket HTTP server and Admin UI
    Serve {
        /// HTTP listen address
        #[arg(long, env = "PGPOCKET_HTTP", default_value = "127.0.0.1:8090")]
        http: String,

        /// External PostgreSQL connection URL (omit to use embedded pg_data)
        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,

        /// Local data directory for embedded PostgreSQL
        #[arg(long, env = "PGPOCKET_DATA_DIR", default_value = "./pg_data")]
        data_dir: PathBuf,

        /// Local port for embedded PostgreSQL
        #[arg(long, env = "PGPOCKET_PG_PORT", default_value_t = 5433)]
        pg_port: u16,

        /// JWT signing secret
        #[arg(
            long,
            env = "PGPOCKET_JWT_SECRET",
            default_value = "pgpocket-change-this-secret-in-production"
        )]
        jwt_secret: String,

        /// Initial admin email (seeded when no admins exist)
        #[arg(long, env = "PGPOCKET_ADMIN_EMAIL")]
        admin_email: Option<String>,

        /// Initial admin password (seeded when no admins exist)
        #[arg(long, env = "PGPOCKET_ADMIN_PASSWORD")]
        admin_password: Option<String>,
    },

    /// Create or update an admin superuser account
    Superuser {
        #[command(subcommand)]
        action: SuperuserAction,
    },
}

#[derive(Subcommand, Debug)]
enum SuperuserAction {
    /// Insert or update an admin by email
    Upsert {
        email: String,
        password: String,

        #[arg(long, env = "DATABASE_URL")]
        database_url: Option<String>,

        #[arg(long, env = "PGPOCKET_DATA_DIR", default_value = "./pg_data")]
        data_dir: PathBuf,

        #[arg(long, env = "PGPOCKET_PG_PORT", default_value_t = 5433)]
        pg_port: u16,
    },
}

fn resolve_database(
    database_url: Option<String>,
    data_dir: &PathBuf,
    pg_port: u16,
) -> (String, Option<ManagedPostgres>) {
    if let Some(url) = database_url {
        if !url.trim().is_empty() {
            return (url, None);
        }
    }

    match start_embedded_postgres(data_dir, pg_port) {
        Ok(managed) => {
            let url = managed.database_url.clone();
            (url, Some(managed))
        }
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}

fn load_local_env() {
    for filename in [".env", "pgpocket.env"] {
        if let Ok(content) = std::fs::read_to_string(filename) {
            for raw_line in content.lines() {
                let line = raw_line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = line.split_once('=') {
                    let key = k.trim();
                    let val = v.trim().trim_matches('"').trim_matches('\'');
                    if !key.is_empty() && std::env::var_os(key).is_none() {
                        unsafe {
                            std::env::set_var(key, val);
                        }
                    }
                }
            }
        }
    }
}

#[tokio::main]
async fn main() {
    load_local_env();
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Superuser {
            action:
                SuperuserAction::Upsert {
                    email,
                    password,
                    database_url,
                    data_dir,
                    pg_port,
                },
        }) => {
            let (db_url, _managed) = resolve_database(database_url, &data_dir, pg_port);
            let pool = db::connect_pool(&db_url).await.unwrap_or_else(|e| {
                eprintln!("Failed to connect to PostgreSQL: {e}");
                std::process::exit(1);
            });
            db::run_migrations(&pool).await.unwrap_or_else(|e| {
                eprintln!("Failed to run migrations: {e}");
                std::process::exit(1);
            });
            match db::upsert_admin(&pool, &email, &password).await {
                Ok(admin) => {
                    println!("Successfully saved superuser: {} ({})", admin.email, admin.id);
                }
                Err(e) => {
                    eprintln!("Error: {e}");
                    std::process::exit(1);
                }
            }
        }

        Some(Commands::Serve {
            http,
            database_url,
            data_dir,
            pg_port,
            jwt_secret,
            admin_email,
            admin_password,
        }) => {
            run_server(http, database_url, data_dir, pg_port, jwt_secret, admin_email, admin_password).await;
        }

        None => {
            let http =
                std::env::var("PGPOCKET_HTTP").unwrap_or_else(|_| "127.0.0.1:8090".to_string());
            let database_url = std::env::var("DATABASE_URL").ok();
            let data_dir = PathBuf::from(
                std::env::var("PGPOCKET_DATA_DIR").unwrap_or_else(|_| "./pg_data".to_string()),
            );
            let pg_port = std::env::var("PGPOCKET_PG_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(5433);
            let jwt_secret = std::env::var("PGPOCKET_JWT_SECRET")
                .unwrap_or_else(|_| "pgpocket-change-this-secret-in-production".to_string());
            let admin_email = std::env::var("PGPOCKET_ADMIN_EMAIL").ok();
            let admin_password = std::env::var("PGPOCKET_ADMIN_PASSWORD").ok();
            run_server(http, database_url, data_dir, pg_port, jwt_secret, admin_email, admin_password).await;
        }
    }
}

async fn run_server(
    http: String,
    database_url: Option<String>,
    data_dir: PathBuf,
    pg_port: u16,
    jwt_secret: String,
    admin_email: Option<String>,
    admin_password: Option<String>,
) {
    let (db_url, managed_pg) = resolve_database(database_url, &data_dir, pg_port);

    let pool = db::connect_pool(&db_url).await.unwrap_or_else(|e| {
        eprintln!("Failed to connect to PostgreSQL at {db_url}: {e}");
        std::process::exit(1);
    });

    db::run_migrations(&pool).await.unwrap_or_else(|e| {
        eprintln!("Failed to run PostgreSQL migrations: {e}");
        std::process::exit(1);
    });

    if let (Some(email), Some(password)) = (admin_email, admin_password) {
        let email = email.trim().to_string();
        if !email.is_empty() && !password.is_empty() {
            let count: i64 = sqlx::query_scalar("SELECT COUNT(*)::bigint FROM _pgpocket_admins")
                .fetch_one(&pool)
                .await
                .unwrap_or(0);
            if count == 0 {
                if let Err(e) = db::upsert_admin(&pool, &email, &password).await {
                    eprintln!("Failed to seed initial admin {email}: {e}");
                } else {
                    println!("  Admin    : seeded initial superuser {email}");
                }
            }
        }
    }

    let (realtime_tx, _) = broadcast::channel(256);
    let state = Arc::new(AppState {
        pool: pool.clone(),
        jwt_secret,
        data_dir: data_dir.clone(),
        realtime_tx,
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&http)
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind {http}: {e}");
            std::process::exit(1);
        });

    println!("PgPocket server started");
    println!("  REST API : http://{http}/api/");
    println!("  Admin UI : http://{http}/_/");
    if managed_pg.is_some() {
        println!("  Postgres : embedded on 127.0.0.1:{pg_port} ({})", data_dir.display());
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nShutting down PgPocket...");
        })
        .await
        .unwrap_or_else(|e| {
            eprintln!("Server error: {e}");
            std::process::exit(1);
        });

    pool.close().await;
    if let Some(pg) = managed_pg {
        pg.stop();
    }
}
