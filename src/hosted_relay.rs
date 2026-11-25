use std::{
    net::{Ipv4Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use iroh_relay::server::{
    AccessConfig, ClientRateLimit, Limits, RelayConfig, Server, ServerConfig,
};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};
use tower_http::cors::CorsLayer;

pub(crate) struct HostedRelay {
    server: Server,
    address: SocketAddr,
}

#[derive(Clone)]
struct RelayProxy {
    address: SocketAddr,
    origins: Vec<HeaderValue>,
    connections: Arc<Semaphore>,
}

impl HostedRelay {
    pub(crate) async fn start() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let server = Server::spawn(ServerConfig::<(), ()> {
            relay: Some(RelayConfig {
                http_bind_addr: (Ipv4Addr::LOCALHOST, 0).into(),
                tls: None,
                limits: Limits {
                    client_rx: Some(ClientRateLimit {
                        bytes_per_second: NonZeroU32::new(1_048_576).ok_or("Invalid relay rate")?,
                        max_burst_bytes: NonZeroU32::new(2_097_152),
                    }),
                    ..Default::default()
                },
                key_cache_capacity: Some(1024),
                access: AccessConfig::Everyone,
            }),
            quic: None,
            metrics_addr: None,
        })
        .await?;
        let address = server
            .http_addr()
            .ok_or("Iroh relay has no loopback listener")?;
        Ok(Self { server, address })
    }

    pub(crate) fn router(
        &self,
        origins: &[String],
    ) -> Result<Router, axum::http::header::InvalidHeaderValue> {
        let origins = origins
            .iter()
            .map(|origin| HeaderValue::from_str(origin))
            .collect::<Result<Vec<_>, _>>()?;
        let proxy = RelayProxy {
            address: self.address,
            origins: origins.clone(),
            connections: Arc::new(Semaphore::new(256)),
        };
        Ok(Router::new()
            .route("/ping", get(ping))
            .route("/relay", get(upgrade))
            .layer(
                CorsLayer::new()
                    .allow_origin(origins)
                    .allow_methods([axum::http::Method::GET]),
            )
            .with_state(proxy))
    }

    pub(crate) async fn shutdown(self) {
        let _ = self.server.shutdown().await;
    }
}

async fn ping(State(proxy): State<RelayProxy>) -> Response {
    match timeout(
        Duration::from_secs(3),
        proxy.request(Uri::from_static("/ping"), HeaderMap::new()),
    )
    .await
    {
        Ok(Ok(reply)) => reply.map(Body::new),
        _ => StatusCode::BAD_GATEWAY.into_response(),
    }
}

async fn upgrade(State(proxy): State<RelayProxy>, mut request: Request) -> Response {
    if !request
        .headers()
        .get(header::ORIGIN)
        .is_some_and(|origin| proxy.origins.contains(origin))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(permit) = proxy.connections.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let reply = timeout(
        Duration::from_secs(5),
        proxy.request(Uri::from_static("/relay"), relay_headers(request.headers())),
    )
    .await;
    let Ok(Ok(mut reply)) = reply else {
        return StatusCode::BAD_GATEWAY.into_response();
    };
    if reply.status() != StatusCode::SWITCHING_PROTOCOLS {
        return reply.map(Body::new);
    }
    let client = hyper::upgrade::on(&mut request);
    let upstream = hyper::upgrade::on(&mut reply);
    tokio::spawn(async move {
        let _permit = permit;
        if let Ok((client, upstream)) = tokio::try_join!(client, upstream) {
            let _ = tokio::io::copy_bidirectional(
                &mut TokioIo::new(client),
                &mut TokioIo::new(upstream),
            )
            .await;
        }
    });
    reply.map(|_| Body::empty())
}

impl RelayProxy {
    async fn request(
        &self,
        path: Uri,
        mut headers: HeaderMap,
    ) -> Result<axum::http::Response<hyper::body::Incoming>, Box<dyn std::error::Error + Send + Sync>>
    {
        let socket = TcpStream::connect(self.address).await?;
        let (mut client, driver) = http1::handshake(TokioIo::new(socket)).await?;
        tokio::spawn(driver.with_upgrades());
        headers.insert(
            header::HOST,
            HeaderValue::from_str(&self.address.to_string())?,
        );
        let mut request = Request::builder().uri(path).body(Body::empty())?;
        *request.headers_mut() = headers;
        Ok(client.send_request(request).await?)
    }
}

fn relay_headers(incoming: &HeaderMap) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for name in [
        header::CONNECTION,
        header::UPGRADE,
        header::ORIGIN,
        header::SEC_WEBSOCKET_KEY,
        header::SEC_WEBSOCKET_VERSION,
        header::SEC_WEBSOCKET_PROTOCOL,
        header::SEC_WEBSOCKET_EXTENSIONS,
        iroh_relay::http::CLIENT_AUTH_HEADER,
    ] {
        if let Some(value) = incoming.get(&name) {
            headers.insert(name, value.clone());
        }
    }
    headers
}
