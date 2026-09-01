mod assets;
mod apache;
mod config;
mod error;
mod htpasswd;
mod model;
mod security;
mod store;
mod web;

use std::sync::Arc;

use clap::Parser;
use config::Config;
use htpasswd::ProcessHtpasswd;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "davadmin=info,tower_http=info".into()),
        )
        .init();

    let config = Config::parse();
    if let Err(error) = run(config).await {
        eprintln!("davadmin: {error}");
        std::process::exit(1);
    }
}

async fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let validated = Arc::new(config.validate()?);
    let environment = apache::check_environment(&validated);
    for warning in &environment.apache.warnings {
        tracing::warn!(warning, "Apache configuration consistency check failed");
    }
    let htpasswd = Arc::new(ProcessHtpasswd::new(validated.htpasswd_path.clone()));
    let state = web::AppState::load(validated.clone(), htpasswd).await?;
    let app = web::router(state);
    let listener = tokio::net::TcpListener::bind(validated.listen).await?;
    tracing::info!(address = %validated.listen, base_path = %validated.base_path, "DavAdmin started");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async { tokio::signal::ctrl_c().await.expect("Ctrl+C handler") };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
