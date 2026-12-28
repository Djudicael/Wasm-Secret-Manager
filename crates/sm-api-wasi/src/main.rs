//! Native development server for `sm-api-wasi`.

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let bind = std::env::var("SM_BIND_ADDRESS").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("SM_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8090);

    let router = sm_api_wasi::app_router();
    let addr = format!("{bind}:{port}");
    tracing::info!(addr = %addr, "starting Enterprise WASM Secret Manager (native)");

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, router)
        .await
        .expect("server terminated with error");
}

#[cfg(target_arch = "wasm32")]
fn main() {}
