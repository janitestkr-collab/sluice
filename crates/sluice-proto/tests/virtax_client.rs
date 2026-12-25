use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use http::HeaderMap;
use sluice_proto::pb::virtax::cluster::Control;
use sluice_proto::pb::virtax::control::cluster::cluster_server::{Cluster, ClusterServer};
use sluice_proto::pb::virtax::control::cluster::{
    LeadershipAnswer, LeadershipRequest, VersionAnswer, VersionRequest,
};
use sluice_proto::{
    AUTH_HEADER, AUTH_SCHEME, Api, AuthInterceptor, AuthProof, CONTROL_API_PORT, NO_LEADER_DETAIL,
    OPEN_RPC_PATHS, VirtaxClient, is_no_leader_headers,
};
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::codegen::BoxStream;
use tonic::service::Interceptor as _;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

#[test]
fn api_parser_enforces_portless_7400_and_https_rules() {
    assert_eq!(CONTROL_API_PORT, 7400);
    assert_eq!(AUTH_HEADER, "authorization");
    assert_eq!(AUTH_SCHEME, "Bearer ");
    assert!(OPEN_RPC_PATHS.contains(&"/virtax.control.cluster.Cluster/Leadership"));

    let ip: Api = "10.20.63.10".parse().expect("IPv4 without port");
    assert_eq!(ip.to_string(), "10.20.63.10");

    let dns: Api = "api.example.com".parse().expect("DNS without port");
    assert_eq!(dns.to_string(), "api.example.com");

    let outside: Api = "https://api.example.com/".parse().expect("outside https");
    assert_eq!(outside.to_string(), "https://api.example.com");

    for bad in [
        "10.20.63.10:7400",
        "api.example.com:7400",
        "http://api.example.com",
        "https://api.example.com:7443",
        "https://10.20.63.10",
        "https://api.example.com/v1",
        "",
    ] {
        assert!(bad.parse::<Api>().is_err(), "expected error for {bad:?}");
    }
}

#[test]
fn auth_proof_sets_sensitive_bearer_authorization_header() {
    let proof: AuthProof = "vx_test_secret_123".parse().expect("valid secret");
    assert!(proof.header_value().is_sensitive());
    assert_eq!(
        proof.header_value().to_str().unwrap(),
        "Bearer vx_test_secret_123"
    );
    assert!(
        !format!("{proof:?}").contains("vx_test_secret_123"),
        "Debug formatting must never leak secret"
    );

    let mut interceptor = AuthInterceptor::new(Some(proof));
    let req = interceptor
        .call(Request::new(()))
        .expect("interceptor succeeds");
    let header = req
        .metadata()
        .get(AUTH_HEADER)
        .expect("authorization metadata present");
    assert!(header.is_sensitive());
    assert_eq!(header.to_str().unwrap(), "Bearer vx_test_secret_123");

    for invalid in ["", "has space", "line\nbreak", "tab\there"] {
        assert!(
            invalid.parse::<AuthProof>().is_err(),
            "expected invalid proof for {invalid:?}"
        );
    }
}

#[test]
fn detects_virtax_no_leader_grpc_status_details() {
    #[derive(Clone, PartialEq, prost::Message)]
    struct Any {
        #[prost(string, tag = "1")]
        type_url: String,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    struct RpcStatus {
        #[prost(message, repeated, tag = "3")]
        details: Vec<Any>,
    }

    let make_headers = |code: &str, detail: Option<&str>| {
        let mut map = HeaderMap::new();
        map.insert("grpc-status", code.parse().unwrap());
        if let Some(name) = detail {
            let encoded = prost::Message::encode_to_vec(&RpcStatus {
                details: vec![Any {
                    type_url: format!("type.googleapis.com/{name}"),
                }],
            });
            let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(encoded);
            map.insert("grpc-status-details-bin", b64.parse().unwrap());
        }
        map
    };

    assert!(is_no_leader_headers(&make_headers(
        "14",
        Some(NO_LEADER_DETAIL)
    )));
    assert!(!is_no_leader_headers(&make_headers("14", None)));
    assert!(!is_no_leader_headers(&make_headers(
        "9",
        Some(NO_LEADER_DETAIL)
    )));
    assert!(!is_no_leader_headers(&make_headers(
        "14",
        Some("virtax.cluster.OutcomeUnknown")
    )));
}

#[derive(Clone)]
struct MockClusterNode {
    node_name: String,
    leader: Control,
    seen_auth: Arc<Mutex<Vec<Option<String>>>>,
    version_hits: Arc<Mutex<usize>>,
}

#[tonic::async_trait]
impl Cluster for MockClusterNode {
    async fn leadership(
        &self,
        _request: Request<LeadershipRequest>,
    ) -> Result<Response<BoxStream<LeadershipAnswer>>, Status> {
        let leader = self.leader.clone();
        let stream = tokio_stream::iter(vec![Ok(LeadershipAnswer {
            leader: Some(leader),
        })]);
        Ok(Response::new(Box::pin(stream)))
    }

    async fn version(
        &self,
        request: Request<VersionRequest>,
    ) -> Result<Response<VersionAnswer>, Status> {
        let auth = request
            .metadata()
            .get(AUTH_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        self.seen_auth.lock().unwrap().push(auth.clone());
        if auth.as_deref() != Some("Bearer unit-test-key") {
            return Err(Status::permission_denied(
                "the call does not prove who is calling",
            ));
        }
        *self.version_hits.lock().unwrap() += 1;
        Ok(Response::new(VersionAnswer {
            build: self.node_name.clone(),
            differing: vec![],
            rules: 9,
            raise: None,
        }))
    }
}

async fn spawn_mock_node(node: MockClusterNode) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let incoming = TcpListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(ClusterServer::new(node))
            .serve_with_incoming(incoming)
            .await;
    });
    (addr, handle)
}

#[tokio::test]
async fn virtax_client_follows_leadership_redirect_and_carries_bearer_auth() {
    let leader_auth = Arc::new(Mutex::new(Vec::new()));
    let leader_hits = Arc::new(Mutex::new(0));
    let leader_node = MockClusterNode {
        node_name: "ctl-leader".to_owned(),
        leader: Control {
            name: "ctl-leader".to_owned(),
            at: "127.0.0.1".to_owned(),
            ..Default::default()
        },
        seen_auth: Arc::clone(&leader_auth),
        version_hits: Arc::clone(&leader_hits),
    };
    let (leader_addr, leader_task) = spawn_mock_node(leader_node).await;

    let follower_auth = Arc::new(Mutex::new(Vec::new()));
    let follower_hits = Arc::new(Mutex::new(0));
    let follower_node = MockClusterNode {
        node_name: "ctl-follower".to_owned(),
        leader: Control {
            name: "ctl-leader".to_owned(),
            at: "127.0.0.1".to_owned(),
            ..Default::default()
        },
        seen_auth: Arc::clone(&follower_auth),
        version_hits: Arc::clone(&follower_hits),
    };
    let (follower_addr, follower_task) = spawn_mock_node(follower_node).await;

    let proof: AuthProof = "unit-test-key".parse().unwrap();
    let client = VirtaxClient::connect_addresses_with_port(
        vec![follower_addr],
        Some(proof),
        leader_addr.port(),
    );

    let elected = client
        .wait_for_leader(Duration::from_secs(3))
        .await
        .expect("client should learn leader via Cluster.Leadership");
    assert_eq!(elected.name, "ctl-leader");

    let mut cluster = client.cluster();
    let answer = cluster
        .version(VersionRequest {})
        .await
        .expect("Version RPC should succeed against redirected leader")
        .into_inner();
    assert_eq!(answer.build, "ctl-leader");
    assert_eq!(*leader_hits.lock().unwrap(), 1);
    assert_eq!(*follower_hits.lock().unwrap(), 0);
    assert_eq!(
        leader_auth.lock().unwrap().as_slice(),
        &[Some("Bearer unit-test-key".to_owned())]
    );
    assert_eq!(client.known(), &[follower_addr]);
    assert_eq!(client.leading().unwrap().name, "ctl-leader");

    // Verify missing auth header triggers PermissionDenied just like Virtax gate.rs
    let unauthed =
        VirtaxClient::connect_addresses_with_port(vec![leader_addr], None, leader_addr.port());
    let _ = unauthed.wait_for_leader(Duration::from_secs(2)).await;
    let err = unauthed
        .cluster()
        .version(VersionRequest {})
        .await
        .expect_err("missing Bearer token must be refused");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    leader_task.abort();
    follower_task.abort();
}
