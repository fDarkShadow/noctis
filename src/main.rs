mod api;
mod checks;
mod cli;
mod crawl;
mod engine;
mod error;
mod expr;
mod feeds;
mod loader;
mod model;
mod oob;
mod scan;
mod shutdown;
mod time;

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;

use clap::Parser;
use tracing::Level;
use tracing_subscriber::EnvFilter;

use cli::{Cli, Command};
use oob::OobServer;
use scan::manager::ScanManager;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    init_logging(cli.verbose);

    match cli.command {
        Command::Serve(args) => serve(args).await,
        Command::Feeds(args) => feeds_cmd(args).await,
    }
}

async fn feeds_cmd(args: cli::FeedsArgs) {
    let Some(dir) = feeds::resolve_dir(args.feeds_dir) else {
        eprintln!("no feeds directory: set --feeds-dir or NOCTIS_FEEDS_DIR (HOME is not set)");
        std::process::exit(2);
    };
    match args.command {
        cli::FeedsCommand::Path => println!("{}", dir.display()),
        cli::FeedsCommand::Update { tag, archive } => {
            let result = match archive {
                Some(path) => feeds::update_from_file(&dir, &path),
                None => {
                    let tag = tag.unwrap_or_else(feeds::own_tag);
                    eprintln!("downloading {} from release {tag}…", feeds::ARCHIVE_NAME);
                    feeds::update(&dir, &tag).await
                }
            };
            match result {
                Ok(i) => println!(
                    "installed {} feed files from {} into {} (sha256 {})",
                    i.feeds,
                    i.tag,
                    i.dir.display(),
                    i.sha256
                ),
                Err(e) => {
                    eprintln!("feeds update failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}

async fn serve(args: cli::ServeArgs) {
    let oob_server: Option<Arc<OobServer>> = if args.oob {
        let srv = OobServer::new(args.oob_host.clone(), args.oob_port);
        if let Err(e) = srv.clone().start().await {
            eprintln!("OOB server failed to start: {e}");
            std::process::exit(1);
        }
        Some(srv)
    } else {
        None
    };

    let feeds_dir = feeds::resolve_dir(args.feeds_dir);
    match &feeds_dir {
        Some(d) if !d.is_dir() => tracing::warn!(
            dir = %d.display(),
            "feeds directory missing: run `noctis feeds update`, or give scan requests paths to feeds"
        ),
        _ => {}
    }
    let manager = ScanManager::new(oob_server, feeds_dir.clone());
    let app = api::router(manager);

    let addr: SocketAddr = format!("{}:{}", args.host, args.port)
        .parse()
        .expect("invalid listen address");

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("failed to bind {addr}: {e}");
            std::process::exit(1);
        });

    // Installed before the banner: once it is printed, a stop signal is handled.
    let stop = shutdown::signal().unwrap_or_else(|e| {
        eprintln!("failed to install the signal handlers: {e}");
        std::process::exit(1);
    });

    // Printed after the bind, so it never announces a port that is already taken.
    eprintln!(
        "{}",
        cli::serve_banner(listener.local_addr().unwrap_or(addr), feeds_dir.as_deref())
    );

    tokio::select! {
        result = axum::serve(listener, app) => {
            result.unwrap_or_else(|e| eprintln!("server error: {e}"));
        }
        () = stop => {
            // Not eprintln!: it panics when stderr is a pipe that Ctrl+C closed too.
            let _ = writeln!(std::io::stderr(), "stopping, scans in progress are dropped");
            // Returning would make the runtime wait for blocking probes (SSH…).
            std::process::exit(0);
        }
    }
}

fn init_logging(verbosity: u8) {
    let level = match verbosity {
        0 => Level::WARN,
        1 => Level::INFO,
        2 => Level::DEBUG,
        _ => Level::TRACE,
    };

    use std::io::IsTerminal;

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env().add_directive(level.into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .with_target(false)
        .init();
}
