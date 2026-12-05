//! Standalone `dtfs-s3` Direct-BOS Standard S3 Gateway daemon.

use dtfs_s3::config::{cli_usage, load_config_from_cli};
use dtfs_s3::S3Gateway;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Caps glibc malloc arena fragmentation and returns freed 1–16 MiB streaming
/// buffers back to the OS immediately on Linux/glibc hosts.
fn tune_glibc_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        const M_TRIM_THRESHOLD: libc::c_int = -1;
        const M_MMAP_THRESHOLD: libc::c_int = -3;
        const M_ARENA_MAX: libc::c_int = -8;
        extern "C" {
            fn mallopt(param: libc::c_int, value: libc::c_int) -> libc::c_int;
        }
        unsafe {
            let _ = mallopt(M_ARENA_MAX, 4);
            let _ = mallopt(M_MMAP_THRESHOLD, 65_536);
            let _ = mallopt(M_TRIM_THRESHOLD, 131_072);
        }
    }
}

fn main() {
    tune_glibc_allocator();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("dtfs-s3 failed to start tokio runtime: {err}");
            std::process::exit(1);
        }
    };

    if let Err(err) = runtime.block_on(run()) {
        eprintln!("dtfs-s3 fatal error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> dtfs_core::Result<()> {
    let (cli, cfg) = load_config_from_cli(std::env::args().skip(1))?;
    if cli.show_help {
        print!("{}", cli_usage());
        return Ok(());
    }

    let resolved = cfg.resolve_credentials()?;
    let listen_addr = resolved.config.listen.clone();
    let metrics_listen = resolved.config.metrics_listen.clone();
    let meta_endpoint = resolved.config.meta_endpoint.clone();
    let coherence_endpoint = resolved.coherence_stream_endpoint().to_owned();
    let region = resolved.config.region.clone();
    let root_prefix = resolved.config.root_prefix.clone();
    let cred_count = resolved.credentials.len();
    let anon_count = resolved.anonymous_rules.len();
    let alias_count = resolved.config.bucket_aliases.len();

    let gateway = S3Gateway::new(resolved)?;

    // Eagerly discover layout with brief bounded startup retries (falls back to lazy init if server starts later).
    let mut layout_ready = false;
    for attempt in 0..5 {
        match gateway.init_layout().await {
            Ok(()) => {
                layout_ready = true;
                break;
            }
            Err(err) => {
                if attempt == 0 || attempt == 4 {
                    eprintln!(
                        "dtfs-s3 layout discovery attempt {} deferred ({meta_endpoint}): {err}",
                        attempt + 1
                    );
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }

    let listener = TcpListener::bind(&listen_addr).await?;
    let bound_addr = listener.local_addr()?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let metrics_handle = if let Some(ref maddr) = metrics_listen {
        let mlistener = TcpListener::bind(maddr).await?;
        let mbound = mlistener.local_addr()?;
        eprintln!("dtfs-s3 metrics listening on {mbound}");
        let gw = Arc::clone(&gateway);
        let rx = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            let _ = gw.serve_metrics(mlistener, rx).await;
        }))
    } else {
        None
    };

    // Never log any secrets, access keys, secret keys, or bearer tokens.
    eprintln!(
        "dtfs-s3 ready: listen={bound_addr} meta={meta_endpoint} coherence={coherence_endpoint} \
         region={region} root_prefix={root_prefix} credentials={cred_count} anonymous_rules={anon_count} \
         bucket_aliases={alias_count} layout_ready={layout_ready}"
    );

    let gw_serve = Arc::clone(&gateway);
    let serve_rx = shutdown_rx.clone();
    let serve_handle = tokio::spawn(async move { gw_serve.serve(listener, serve_rx).await });

    wait_for_shutdown_signal().await;
    eprintln!("dtfs-s3 shutting down gracefully...");
    let _ = shutdown_tx.send(true);

    if let Ok(Err(err)) = serve_handle.await {
        eprintln!("dtfs-s3 server stopped with error: {err}");
    }
    if let Some(mh) = metrics_handle {
        let _ = mh.await;
    }
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => Some(s),
            Err(_) => None,
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
