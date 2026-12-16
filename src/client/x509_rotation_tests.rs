// Copyright AGNTCY Contributors (https://github.com/agntcy)
// SPDX-License-Identifier: Apache-2.0

//! x509 mode against a stand-in SPIRE agent and a stand-in Directory over
//! mutual TLS: the client waits for its first X.509-SVID and follows rotations
//! without being recreated. Without SPIFFE, the client works as before.

use std::convert::Infallible;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair, SanType};
use tokio::sync::watch;
use tokio_stream::wrappers::{TcpListenerStream, UnixListenerStream, WatchStream};
use tokio_stream::{Stream, StreamExt};
use tonic::body::Body;
use tonic::server::NamedService;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tower::Service;

use super::config::{AuthMode, Config};
use super::spiffe::{X509svid, X509svidRequest, X509svidResponse};
use super::Client;
use crate::models::core_v1::NamedRecordRef;
use crate::models::identity_v1::identity_service_server::{IdentityService, IdentityServiceServer};
use crate::models::identity_v1::{
    GetIdentityStatusRequest, GetIdentityStatusResponse, ResolveRequest, ResolveResponse,
};

const SPIFFE_ID: &str = "spiffe://example.org/explorer";

fn ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// An X.509-SVID for `SPIFFE_ID`, as the Workload API delivers it.
fn svid(ca: &CertifiedIssuer<'static, KeyPair>) -> X509svid {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![SanType::URI(SPIFFE_ID.to_string().try_into().unwrap())];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    X509svid {
        spiffe_id: SPIFFE_ID.into(),
        x509_svid: cert.der().to_vec(),
        x509_svid_key: key.serialize_der(),
        bundle: ca.der().to_vec(),
    }
}

/// A stand-in SPIRE agent: answers "no identity issued" until an SVID is set,
/// then streams the current SVID and every later one.
#[derive(Clone)]
struct Agent(watch::Receiver<Option<X509svid>>);

impl NamedService for Agent {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

impl Service<http::Request<Body>> for Agent {
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let svids = self.0.clone();
        Box::pin(async move {
            let mut grpc =
                tonic::server::Grpc::new(tonic_prost::ProstCodec::<X509svidResponse, X509svidRequest>::default());
            Ok(grpc.server_streaming(FetchX509Svid(svids), request).await)
        })
    }
}

type SvidStream = Pin<Box<dyn Stream<Item = Result<X509svidResponse, tonic::Status>> + Send>>;

struct FetchX509Svid(watch::Receiver<Option<X509svid>>);

impl tonic::server::ServerStreamingService<X509svidRequest> for FetchX509Svid {
    type Response = X509svidResponse;
    type ResponseStream = SvidStream;
    type Future = Pin<Box<dyn Future<Output = Result<tonic::Response<SvidStream>, tonic::Status>> + Send>>;

    fn call(&mut self, _: tonic::Request<X509svidRequest>) -> Self::Future {
        let svids = self.0.clone();
        Box::pin(async move {
            if svids.borrow().is_none() {
                return Err(tonic::Status::permission_denied("no identity issued"));
            }
            let updates =
                WatchStream::new(svids).filter_map(|svid| svid.map(|svid| Ok(X509svidResponse { svids: vec![svid] })));
            Ok(tonic::Response::new(Box::pin(updates) as SvidStream))
        })
    }
}

async fn start_agent(dir: &Path, svids: watch::Receiver<Option<X509svid>>) -> String {
    let path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(
        Server::builder()
            .add_service(Agent(svids))
            .serve_with_incoming(UnixListenerStream::new(listener)),
    );
    format!("unix://{}", path.display())
}

/// A stand-in Directory requiring a client certificate from the CA. `Resolve`
/// answers with the certificate the connection presented, base64-encoded.
struct Directory;

#[tonic::async_trait]
impl IdentityService for Directory {
    async fn get_identity_status(
        &self,
        _: tonic::Request<GetIdentityStatusRequest>,
    ) -> Result<tonic::Response<GetIdentityStatusResponse>, tonic::Status> {
        Err(tonic::Status::unimplemented("not used"))
    }

    async fn resolve(
        &self,
        request: tonic::Request<ResolveRequest>,
    ) -> Result<tonic::Response<ResolveResponse>, tonic::Status> {
        let presented = request
            .peer_certs()
            .and_then(|certs| certs.first().map(|cert| STANDARD.encode(cert.as_ref())))
            .unwrap_or_default();
        Ok(tonic::Response::new(ResolveResponse {
            records: vec![NamedRecordRef {
                name: "client".into(),
                version: String::new(),
                cid: presented,
            }],
        }))
    }
}

async fn start_directory(ca: &CertifiedIssuer<'static, KeyPair>) -> u16 {
    // tonic's TLS server asks rustls for the process-wide provider, and both ring
    // and aws-lc-rs are compiled in. The SDK's client side picks its own.
    // The ring provider is deprecated upstream (no PQ support); acceptable for a test server.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.install_default();

    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(cert.pem(), key.serialize_pem()))
        .client_ca_root(Certificate::from_pem(ca.pem()));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(IdentityServiceServer::new(Directory))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );
    port
}

fn config(socket: &str, port: u16, svid_timeout: f64) -> Config {
    Config {
        server_address: format!("https://127.0.0.1:{port}"),
        auth_mode: AuthMode::X509,
        spiffe_endpoint_socket: socket.into(),
        spiffe_svid_timeout: svid_timeout,
        tls_server_name: "localhost".into(),
        ..Config::default()
    }
}

/// The client certificate the Directory saw on this call.
async fn presented(client: &Client) -> String {
    let response = client
        .resolve(ResolveRequest {
            name: "agent".into(),
            version: None,
        })
        .await
        .unwrap();
    response.records[0].cid.clone()
}

#[tokio::test]
async fn x509_client_follows_svid_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let ca = ca();
    let (first, second) = (svid(&ca), svid(&ca));
    let (agent, svids) = watch::channel(Some(first.clone()));
    let socket = start_agent(dir.path(), svids).await;
    let port = start_directory(&ca).await;

    let client = Client::new(config(&socket, port, 5.0)).await.unwrap();
    assert_eq!(presented(&client).await, STANDARD.encode(&first.x509_svid));

    // SPIRE rotates the SVID; the same client must present the new one.
    agent.send(Some(second.clone())).unwrap();
    let rotated = STANDARD.encode(&second.x509_svid);
    for _ in 0..50 {
        if presented(&client).await == rotated {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the client still presents the first SVID after the agent rotated it");
}

#[tokio::test]
async fn x509_client_waits_for_the_first_svid() {
    let dir = tempfile::tempdir().unwrap();
    let ca = ca();
    let first = svid(&ca);
    let (agent, svids) = watch::channel(None);
    let socket = start_agent(dir.path(), svids).await;
    let port = start_directory(&ca).await;

    // SPIRE issues the identity shortly after the workload starts.
    let issued = first.clone();
    let issuer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        agent.send(Some(issued)).unwrap();
        agent
    });

    let client = Client::new(config(&socket, port, 5.0)).await.unwrap();
    assert_eq!(presented(&client).await, STANDARD.encode(&first.x509_svid));
    drop(issuer.await.unwrap());
}

#[tokio::test]
async fn x509_client_gives_up_after_the_svid_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let ca = ca();
    let (_agent, svids) = watch::channel(None);
    let socket = start_agent(dir.path(), svids).await;
    let port = start_directory(&ca).await;

    let started = tokio::time::Instant::now();
    let error = Client::new(config(&socket, port, 0.5))
        .await
        .err()
        .expect("no SVID was issued");
    assert!(
        error.to_string().contains("no X.509-SVID from SPIRE within 0.5s"),
        "{error}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
}

/// Without SPIFFE or SPIRE the client connects as before, here in the default
/// insecure mode to a plain server.
#[tokio::test]
async fn insecure_client_works_without_spiffe() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(
        Server::builder()
            .add_service(IdentityServiceServer::new(Directory))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );

    let client = Client::new(Config {
        server_address: format!("127.0.0.1:{port}"),
        ..Config::default()
    })
    .await
    .unwrap();
    assert_eq!(presented(&client).await, "", "no client certificate over plain gRPC");
}
