//! The czlmail JMAP gateway: connects users' IMAP, Gmail and Microsoft mailboxes and
//! serves them to czlmail as one JMAP server.
//!
//! ```text
//! gateway              run the server
//! gateway rotate-key   re-encrypt stored secrets (GATEWAY_OLD_MASTER_KEY → GATEWAY_MASTER_KEY)
//! gateway version      print the version
//! ```

use std::process::ExitCode;

use czlmail_gateway::config::Config;
use czlmail_gateway::{database, initapp};
use rust_web_utils::bootutil::Boot;
use tokio_util::sync::CancellationToken;

/// Set at build time: `GATEWAY_VERSION=2026.12.0 cargo build --release`.
const VERSION: &str = match option_env!("GATEWAY_VERSION") {
    Some(v) => v,
    None => "dev",
};

#[tokio::main]
async fn main() -> ExitCode {
    initapp::logger::init();
    initapp::install_crypto_provider();
    let cmd = std::env::args().nth(1).unwrap_or_default();
    if cmd == "version" {
        // Only the version on stdout, so scripts can read it.
        println!("{VERSION}");
        return ExitCode::SUCCESS;
    }
    let _ = Boot::new().apply();

    let res = match cmd.as_str() {
        "" => serve().await,
        "rotate-key" => initapp::rotate_key().await.map_err(Into::into),
        _ => {
            eprintln!("unknown command {cmd:?} (commands: rotate-key, version)");
            return ExitCode::from(2);
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(err = %format!("{e:#}"), "gateway stopped");
            ExitCode::FAILURE
        }
    }
}

async fn serve() -> anyhow::Result<()> {
    let cfg = Config::load()?;
    let db = database::open(&cfg.data_dir).await?;
    let shutdown = CancellationToken::new();
    let signal = tokio::spawn(shutdown_signal(shutdown.clone()));
    let res = initapp::serve(&cfg, db.clone(), VERSION, shutdown).await;
    signal.abort();
    db.close().await;
    Ok(res?)
}

/// Cancels `token` on Ctrl-C or SIGTERM (on Windows: Ctrl-C, Ctrl-Break, closing the
/// console or shutting down, which Go reports as os.Interrupt and SIGTERM).
async fn shutdown_signal(token: CancellationToken) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(windows)]
    let term = async {
        use tokio::signal::windows::{ctrl_break, ctrl_close, ctrl_shutdown};
        let (Ok(mut brk), Ok(mut close), Ok(mut shut)) =
            (ctrl_break(), ctrl_close(), ctrl_shutdown())
        else {
            return std::future::pending::<()>().await;
        };
        tokio::select! {
            _ = brk.recv() => {}
            _ = close.recv() => {}
            _ = shut.recv() => {}
        }
    };
    #[cfg(not(any(unix, windows)))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = term => {}
    }
    token.cancel();
}
