//! Native dev server for the admin UI component.

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();
    let bind = std::env::var("SM_ADMIN_BIND_ADDRESS").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = std::env::var("SM_ADMIN_PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(3009);
    let addr = format!("{bind}:{port}");
    tracing::info!(addr = %addr, "starting Secret Manager Admin UI (native)");
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    axum::serve(listener, sm_admin_wasi::app_router())
        .await
        .expect("serve");
}

#[cfg(target_arch = "wasm32")]
fn main() {}
