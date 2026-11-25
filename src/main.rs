//! Rusty is a blind storage peer. Application execution lives outside this binary.
mod hosted_relay;

use match_lighthouse::blind;
use match_lighthouse::telemetry::{Config as TelemetryConfig, Level, Telemetry};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut args = std::env::args().skip(1);
    let first = args.next().ok_or(
        "Usage: mesh-lighthouse STATE_DIR [BIND] | mesh-lighthouse serve-http STATE_DIR [BIND]",
    )?;
    let directory = if first == "serve-http" {
        args.next().ok_or("Missing storage directory")?
    } else {
        first
    };
    if directory == "join" || directory.ends_with(".json") {
        return Err("Rusty no longer accepts readable workspace invitations/configs. Re-encrypt with an authorized client into a fresh storage directory.".into());
    }
    let bind = args
        .next()
        .or_else(|| std::env::var("RUSTY_HTTP_BIND").ok())
        .unwrap_or_else(|| "0.0.0.0:8080".into());
    if args.next().is_some() {
        return Err("Too many arguments".into());
    }
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    let address = listener.local_addr()?;
    let origin = std::env::var("RUSTY_PUBLIC_ORIGIN")
        .or_else(|_| std::env::var("LIGHTHOUSE_PUBLIC_ORIGIN"))
        .unwrap_or_else(|_| format!("http://{address}"));
    let public_origin = reqwest::Url::parse(&origin)?;
    let loopback = matches!(
        public_origin.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]")
    );
    if (!public_origin.username().is_empty())
        || public_origin.password().is_some()
        || public_origin.path() != "/"
        || public_origin.query().is_some()
        || public_origin.fragment().is_some()
        || !(public_origin.scheme() == "https" || (public_origin.scheme() == "http" && loopback))
    {
        return Err("Set RUSTY_PUBLIC_ORIGIN to the external HTTPS origin; HTTP is allowed only on loopback".into());
    }
    let origin = public_origin.origin().ascii_serialization();
    let relay_origin = match std::env::var("RUSTY_IROH_RELAY_ORIGIN") {
        Ok(value) => Some(value),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let host_relay = matches!(std::env::var("RUSTY_HOST_IROH_RELAY").as_deref(), Ok("1"));
    if host_relay && relay_origin.is_some() {
        return Err("Configure a hosted or an external Iroh relay, not both".into());
    }
    let hosted_relay = if host_relay {
        Some(hosted_relay::HostedRelay::start().await?)
    } else {
        None
    };
    let relay_origin = if host_relay {
        Some(origin.clone())
    } else {
        relay_origin
    };
    let origins = std::env::var("RUSTY_CORS_ORIGINS")
        .or_else(|_| std::env::var("LIGHTHOUSE_CORS_ORIGINS"))
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let max_scope_bytes = match std::env::var("RUSTY_MAX_SCOPE_BYTES") {
        Ok(value) => value.parse::<u64>()?,
        Err(std::env::VarError::NotPresent) => 1024 * 1024 * 1024,
        Err(error) => return Err(error.into()),
    };
    let telemetry = Telemetry::start_optional(TelemetryConfig::from_env());
    let store = blind::BlindStore::open_with_scope_limit(directory.into(), max_scope_bytes)?;
    match std::env::var("RUSTY_IDENTITY_AUTHORITY_ENFORCEMENT") {
        Ok(mode) if mode == "strict" => store.enable_identity_authority_enforcement()?,
        Ok(mode) if mode == "additive" => {}
        Err(std::env::VarError::NotPresent) => {}
        Ok(_) => {
            return Err("RUSTY_IDENTITY_AUTHORITY_ENFORCEMENT must be additive or strict".into());
        }
        Err(error) => return Err(error.into()),
    }
    let store = store.with_telemetry(telemetry.clone());
    println!(
        "Rusty blind storage listening on {address}; public key {}",
        store.public_key()?
    );
    telemetry.emit(
        Level::Info,
        "service.started",
        "start",
        "ok",
        "",
        0.0,
        serde_json::json!({
            "scope_limit_bytes": max_scope_bytes,
            "identity_authority_enforcement": store.identity_authority_enforcement(),
        }),
    );
    let relay_router = hosted_relay
        .as_ref()
        .map(|relay| relay.router(&origins))
        .transpose()?;
    let app = blind::router_with_relay(
        store,
        origin,
        origins,
        telemetry.clone(),
        relay_origin.as_deref(),
    )?;
    let app = if let Some(relay_router) = relay_router {
        app.merge(relay_router)
    } else {
        app
    };
    let server = axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    if let Some(relay) = hosted_relay {
        relay.shutdown().await;
    }
    telemetry.shutdown();
    server?;
    Ok(())
}
