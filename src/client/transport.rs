// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! gRPC channel construction for every supported auth mode.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use tonic::body::Body;
use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::service::Interceptor;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::{Request, Status, Streaming};
use tower::{Service, ServiceExt};

use super::auth::{OAuthTokenHolder, TokenProvider};
use super::config::{AuthMode, Config};
use super::spiffe::{
    certs_to_pem, der_to_pem, next_x509_svid, JwtSvidSource, WorkloadClient, X509svid, X509svidResponse,
};
use crate::error::{Error, Result};

/// The channel type used by all service clients.
pub type GrpcChannel = InterceptedService<DirChannel, AuthInterceptor>;

/// A gRPC channel whose connection settings can change while clients hold it.
///
/// In x509 mode it follows the SPIFFE Workload API: when SPIRE rotates the
/// X.509-SVID or the trust bundle, new connections use the new one. Requests
/// already in flight finish on the connection they started on.
#[derive(Clone)]
pub struct DirChannel {
    current: Arc<RwLock<Channel>>,
    _updates: Option<Arc<UpdateTask>>,
}

/// The task that keeps a [`DirChannel`] current; it stops with the last clone.
struct UpdateTask(tokio::task::JoinHandle<()>);

impl Drop for UpdateTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl DirChannel {
    fn fixed(channel: Channel) -> Self {
        Self {
            current: Arc::new(RwLock::new(channel)),
            _updates: None,
        }
    }

    fn current(&self) -> Channel {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Service<http::Request<Body>> for DirChannel {
    type Response = http::Response<Body>;
    type Error = tonic::transport::Error;
    type Future = Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        // Readiness belongs to the channel that serves the call, checked in `call`.
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let channel = self.current();
        Box::pin(channel.oneshot(request))
    }
}

/// Attaches `authorization: Bearer <token>` to outgoing requests when a
/// token provider is configured.
#[derive(Clone, Default)]
pub struct AuthInterceptor {
    provider: Option<Arc<dyn TokenProvider>>,
}

impl AuthInterceptor {
    pub fn none() -> Self {
        Self { provider: None }
    }

    pub fn bearer(provider: Arc<dyn TokenProvider>) -> Self {
        Self {
            provider: Some(provider),
        }
    }
}

impl Interceptor for AuthInterceptor {
    fn call(&mut self, mut req: Request<()>) -> std::result::Result<Request<()>, Status> {
        if let Some(provider) = &self.provider {
            let token = provider
                .access_token()
                .map_err(|e| Status::unauthenticated(e.to_string()))?;
            let value: MetadataValue<_> = format!("Bearer {token}")
                .parse()
                .map_err(|_| Status::unauthenticated("access token contains invalid characters"))?;
            req.metadata_mut().insert("authorization", value);
        }
        Ok(req)
    }
}

fn read_file(path: &str, what: &str) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| Error::Config(format!("Failed to read {what} {path}: {e}")))
}

fn base_tls(config: &Config) -> ClientTlsConfig {
    let sn = config.tls_server_name.trim();
    let tls = ClientTlsConfig::new();
    if sn.is_empty() {
        tls
    } else {
        tls.domain_name(sn)
    }
}

/// TLS config trusting `ca_pem`, or the system roots when `None`.
fn tls_with_roots(config: &Config, ca_pem: Option<String>) -> ClientTlsConfig {
    match ca_pem {
        Some(pem) => base_tls(config).ca_certificate(Certificate::from_pem(pem)),
        None => base_tls(config).with_native_roots(),
    }
}

fn endpoint(config: &Config, tls: Option<ClientTlsConfig>) -> Result<Endpoint> {
    let url = config.server_url();
    let mut ep = Endpoint::from_shared(url.clone())
        .map_err(|e| Error::Config(format!("invalid server address {url:?}: {e}")))?;
    // An explicit https:// address needs TLS even in the default mode.
    let tls = tls.or_else(|| url.starts_with("https://").then(|| tls_with_roots(config, None)));
    if let Some(tls) = tls {
        ep = ep.tls_config(tls)?;
    }
    Ok(ep)
}

fn finish(ep: Endpoint, auth: AuthInterceptor) -> GrpcChannel {
    InterceptedService::new(DirChannel::fixed(ep.connect_lazy()), auth)
}

/// A channel that authenticates with `svid` and trusts its bundle.
fn x509_channel(config: &Config, svid: &X509svid) -> Result<Channel> {
    let ca = certs_to_pem(&svid.bundle)?;
    let chain = certs_to_pem(&svid.x509_svid)?;
    let key = der_to_pem(&svid.x509_svid_key, "PRIVATE KEY");
    let tls = tls_with_roots(config, Some(ca)).identity(Identity::from_pem(chain, key));
    Ok(endpoint(config, Some(tls))?.connect_lazy())
}

/// Opens the X.509-SVID stream and reads the first SVID, retrying until
/// `timeout`: right after a workload starts, the agent's socket may not be
/// mounted yet, or SPIRE answers "no identity issued".
async fn first_x509_svid(
    socket: &str,
    timeout: Duration,
) -> Result<(WorkloadClient, Streaming<X509svidResponse>, X509svid)> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_millis(200);
    loop {
        let attempt = async {
            let client = WorkloadClient::connect(socket).await?;
            let mut updates = client.x509_svid_updates().await?;
            let svid = next_x509_svid(&mut updates).await?;
            Ok::<_, Error>((client, updates, svid))
        };
        let error = match tokio::time::timeout_at(deadline, attempt).await {
            Ok(Ok(first)) => return Ok(first),
            Ok(Err(e)) => e,
            Err(_) => Error::Auth("timed out".into()),
        };
        if tokio::time::Instant::now() + delay >= deadline {
            return Err(Error::Auth(format!(
                "no X.509-SVID from SPIRE within {}s: {error}",
                timeout.as_secs_f64()
            )));
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(2));
    }
}

/// Replaces the channel with every SVID the agent sends, and reopens the
/// stream when it ends, for example after the agent restarts.
async fn follow_x509_svids(
    config: Config,
    workload: WorkloadClient,
    mut updates: Streaming<X509svidResponse>,
    current: Arc<RwLock<Channel>>,
) {
    let mut delay = Duration::from_secs(1);
    loop {
        while let Ok(svid) = next_x509_svid(&mut updates).await {
            if let Ok(channel) = x509_channel(&config, &svid) {
                *current.write().unwrap_or_else(|e| e.into_inner()) = channel;
            }
            delay = Duration::from_secs(1);
        }
        loop {
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(30));
            if let Ok(reopened) = workload.x509_svid_updates().await {
                updates = reopened;
                break;
            }
        }
    }
}

fn spiffe_socket<'a>(config: &'a Config, mode: &str) -> Result<&'a str> {
    match config.spiffe_endpoint_socket.as_str() {
        "" => Err(Error::Config(format!(
            "SPIFFE socket path is required for {mode} authentication"
        ))),
        s => Ok(s),
    }
}

/// Creates the gRPC channel for `config.auth_mode`.
///
/// The connection is established lazily on first use. `oidc_holder` must be
/// supplied for [`AuthMode::Oidc`].
pub async fn create_channel(config: &Config, oidc_holder: Option<&OAuthTokenHolder>) -> Result<GrpcChannel> {
    match config.auth_mode {
        AuthMode::Insecure => Ok(finish(endpoint(config, None)?, AuthInterceptor::none())),

        AuthMode::Tls => {
            for (v, what) in [
                (&config.tls_ca_file, "TLS CA file"),
                (&config.tls_cert_file, "TLS certificate file"),
                (&config.tls_key_file, "TLS key file"),
            ] {
                if v.is_empty() {
                    return Err(Error::Config(format!("{what} is required for TLS authentication")));
                }
            }
            let ca = read_file(&config.tls_ca_file, "TLS CA file")?;
            let cert = read_file(&config.tls_cert_file, "TLS certificate file")?;
            let key = read_file(&config.tls_key_file, "TLS key file")?;
            let tls = tls_with_roots(config, Some(ca)).identity(Identity::from_pem(cert, key));
            Ok(finish(endpoint(config, Some(tls))?, AuthInterceptor::none()))
        }

        AuthMode::Oidc => {
            let holder = oidc_holder.ok_or_else(|| Error::Auth("OAuth token holder not initialized".into()))?;
            let ca = (!config.tls_ca_file.is_empty())
                .then(|| read_file(&config.tls_ca_file, "TLS CA file"))
                .transpose()?;
            let tls = tls_with_roots(config, ca);
            Ok(finish(
                endpoint(config, Some(tls))?,
                AuthInterceptor::bearer(Arc::new(holder.clone())),
            ))
        }

        AuthMode::X509 => {
            let socket = spiffe_socket(config, "X.509")?;
            let timeout = Duration::from_secs_f64(config.spiffe_svid_timeout.max(0.0));
            let (workload, updates, svid) = first_x509_svid(socket, timeout).await?;
            let current = Arc::new(RwLock::new(x509_channel(config, &svid)?));
            let task = tokio::spawn(follow_x509_svids(config.clone(), workload, updates, current.clone()));
            let channel = DirChannel {
                current,
                _updates: Some(Arc::new(UpdateTask(task))),
            };
            Ok(InterceptedService::new(channel, AuthInterceptor::none()))
        }

        AuthMode::Jwt => {
            let socket = spiffe_socket(config, "JWT")?;
            if config.jwt_audience.is_empty() {
                return Err(Error::Config("JWT audience is required for JWT authentication".into()));
            }
            let client = WorkloadClient::connect(socket).await?;
            let bundle = client
                .fetch_x509_bundles()
                .await?
                .into_values()
                .find(|b| !b.is_empty())
                .ok_or_else(|| Error::Auth("Failed to fetch X.509 bundle from SPIRE: no bundles returned".into()))?;
            let tls = tls_with_roots(config, Some(certs_to_pem(&bundle)?));
            let source = JwtSvidSource::start(client, config.jwt_audience.clone()).await?;
            Ok(finish(
                endpoint(config, Some(tls))?,
                AuthInterceptor::bearer(Arc::new(source)),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(&'static str);
    impl TokenProvider for Fixed {
        fn access_token(&self) -> Result<String> {
            Ok(self.0.to_string())
        }
    }

    #[test]
    fn interceptor_sets_bearer_header() {
        let mut i = AuthInterceptor::bearer(Arc::new(Fixed("abc")));
        let req = i.call(Request::new(())).unwrap();
        assert_eq!(req.metadata().get("authorization").unwrap(), "Bearer abc");
    }

    #[test]
    fn interceptor_without_provider_is_a_noop() {
        let req = AuthInterceptor::none().call(Request::new(())).unwrap();
        assert!(req.metadata().get("authorization").is_none());
    }

    #[test]
    fn missing_token_is_unauthenticated() {
        let holder = OAuthTokenHolder::new();
        let mut i = AuthInterceptor::bearer(Arc::new(holder));
        assert_eq!(
            i.call(Request::new(())).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }

    #[tokio::test]
    async fn config_errors() {
        let cfg = |mode| Config {
            auth_mode: mode,
            ..Config::default()
        };
        assert!(create_channel(&cfg(AuthMode::Tls), None).await.is_err());
        assert!(create_channel(&cfg(AuthMode::X509), None).await.is_err());
        assert!(create_channel(&cfg(AuthMode::Jwt), None).await.is_err());
        assert!(create_channel(&cfg(AuthMode::Oidc), None).await.is_err());
    }

    #[tokio::test]
    async fn insecure_channel_is_lazy() {
        assert!(create_channel(&Config::default(), None).await.is_ok());
    }
}
