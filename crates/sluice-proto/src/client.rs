use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use http::{HeaderMap, Request, Response, Uri};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tonic::Status;
use tonic::body::Body;
use tonic::codegen::{BoxFuture, Service, StdError};
use tonic::metadata::AsciiMetadataValue;
use tonic::service::Interceptor;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};

use crate::pb::virtax::cluster::Control;
use crate::pb::virtax::control::{
    cluster::{LeadershipAnswer, LeadershipRequest, cluster_client::ClusterClient},
    disk::disk_client::DiskClient,
    fs::fs_client::FsClient,
    host::host_client::HostClient,
    inside::inside_client::InsideClient,
    machine::machine_client::MachineClient,
    network::network_client::NetworkClient,
    point::point_client::PointClient,
    port::port_client::PortClient,
};

pub const CONTROL_API_PORT: u16 = 7400;
pub const OUTSIDE_PORT: u16 = 443;
pub const AUTH_HEADER: &str = "authorization";
pub const AUTH_SCHEME: &str = "Bearer ";
pub const NO_LEADER_DETAIL: &str = "virtax.cluster.NoLeader";

const HTTPS_PREFIX: &str = "https://";
const UNAVAILABLE_GRPC_STATUS: &str = "14";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const LEADER_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const FIRST_RETRY_PAUSE: Duration = Duration::from_millis(250);
const MAX_RETRY_PAUSE: Duration = Duration::from_secs(30);

const BASE64_INDIFFERENT: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// RPC paths accepted by Virtax `control/bin/src/gate.rs` without `authorization: Bearer <secret>`.
pub const OPEN_RPC_PATHS: [&str; 6] = [
    "/virtax.control.cluster.Cluster/Leadership",
    "/virtax.control.access.Access/Provider",
    "/virtax.control.access.Access/Begin",
    "/virtax.control.access.Access/Finish",
    "/virtax.control.access.Access/Pair",
    "/virtax.control.access.Access/Paired",
];

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{name:?} is not a DNS name or IP address written without a port")]
pub struct InvalidApiName {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ApiName(String);

impl ApiName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for ApiName {
    type Err = InvalidApiName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if name.parse::<IpAddr>().is_ok() || is_dns_name(name) {
            Ok(Self(name.to_owned()))
        } else {
            Err(InvalidApiName {
                name: name.to_owned(),
            })
        }
    }
}

fn is_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    (1..=253).contains(&name.len()) && name.split('.').all(is_dns_label)
}

fn is_dns_label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl fmt::Display for ApiName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{name:?} is not https:// and a DNS name written without a port or path")]
pub struct InvalidOutsideApi {
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct OutsideApi(String);

impl OutsideApi {
    pub fn host(&self) -> &str {
        &self.0
    }
}

impl FromStr for OutsideApi {
    type Err = InvalidOutsideApi;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        name.strip_prefix(HTTPS_PREFIX)
            .map(|host| host.strip_suffix('/').unwrap_or(host))
            .filter(|host| host.parse::<IpAddr>().is_err() && is_dns_name(host))
            .map(|host| Self(host.to_owned()))
            .ok_or_else(|| InvalidOutsideApi {
                name: name.to_owned(),
            })
    }
}

impl fmt::Display for OutsideApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{HTTPS_PREFIX}{}", self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Api {
    Own(ApiName),
    Outside(OutsideApi),
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InvalidApi {
    #[error(transparent)]
    Own(#[from] InvalidApiName),
    #[error(transparent)]
    Outside(#[from] InvalidOutsideApi),
}

impl FromStr for Api {
    type Err = InvalidApi;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if name.starts_with(HTTPS_PREFIX) {
            Ok(Self::Outside(name.parse()?))
        } else {
            Ok(Self::Own(name.parse()?))
        }
    }
}

impl fmt::Display for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Own(api) => api.fmt(f),
            Self::Outside(api) => api.fmt(f),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("a session token or API key secret must be one or more visible ASCII characters")]
pub struct InvalidProof;

/// Sensitive gRPC `authorization: Bearer <secret>` metadata credential matching Virtax `gate.rs`.
#[derive(Clone)]
pub struct AuthProof(AsciiMetadataValue);

impl AuthProof {
    pub fn header_value(&self) -> &AsciiMetadataValue {
        &self.0
    }
}

impl FromStr for AuthProof {
    type Err = InvalidProof;

    fn from_str(secret: &str) -> Result<Self, Self::Err> {
        if secret.is_empty() || !secret.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InvalidProof);
        }
        let mut bearer: AsciiMetadataValue = format!("{AUTH_SCHEME}{secret}")
            .parse()
            .map_err(|_| InvalidProof)?;
        bearer.set_sensitive(true);
        Ok(Self(bearer))
    }
}

impl fmt::Debug for AuthProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthProof").finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct AuthInterceptor(Option<AuthProof>);

impl AuthInterceptor {
    pub fn new(proof: Option<AuthProof>) -> Self {
        Self(proof)
    }
}

impl Interceptor for AuthInterceptor {
    fn call(&mut self, mut request: tonic::Request<()>) -> Result<tonic::Request<()>, Status> {
        if let Some(AuthProof(bearer)) = &self.0 {
            request.metadata_mut().insert(AUTH_HEADER, bearer.clone());
        }
        Ok(request)
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatusAny {
    #[prost(string, tag = "1")]
    type_url: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatusDetails {
    #[prost(message, repeated, tag = "3")]
    details: Vec<RpcStatusAny>,
}

/// Returns `true` when gRPC response headers carry `UNAVAILABLE (14)` with `virtax.cluster.NoLeader`.
pub fn is_no_leader_headers(headers: &HeaderMap) -> bool {
    let unavailable = headers
        .get("grpc-status")
        .is_some_and(|status| status.as_bytes() == UNAVAILABLE_GRPC_STATUS.as_bytes());
    if !unavailable {
        return false;
    }
    let decoded = headers
        .get("grpc-status-details-bin")
        .and_then(|val| BASE64_INDIFFERENT.decode(val.as_bytes()).ok())
        .and_then(|bytes| <RpcStatusDetails as prost::Message>::decode(bytes.as_slice()).ok());
    decoded.is_some_and(|status| {
        status
            .details
            .iter()
            .any(|any| any.type_url.rsplit('/').next() == Some(NO_LEADER_DETAIL))
    })
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("VIRTAX_API is not set in the environment")]
    MissingApiEnv,
    #[error("invalid VIRTAX_API: {0}")]
    InvalidApi(#[from] InvalidApi),
    #[error("invalid VIRTAX_API_KEY: {0}")]
    InvalidProof(#[from] InvalidProof),
    #[error("cannot resolve {api}: {source}")]
    Lookup {
        api: Api,
        #[source]
        source: io::Error,
    },
    #[error("{api} resolved to no addresses")]
    NoAddresses { api: Api },
    #[error("TLS configuration failed for {api}: {source}")]
    Tls {
        api: Api,
        #[source]
        source: tonic::transport::Error,
    },
}

pub type AuthedLink = InterceptedService<LeaderRoute, AuthInterceptor>;

#[derive(Clone)]
pub struct VirtaxClient {
    route: LeaderRoute,
    auth: AuthInterceptor,
}

impl VirtaxClient {
    pub async fn from_env() -> Result<Self, ClientError> {
        let raw_api = std::env::var("VIRTAX_API").map_err(|_| ClientError::MissingApiEnv)?;
        let api: Api = raw_api.trim().parse()?;
        let proof = match std::env::var("VIRTAX_API_KEY") {
            Ok(raw) if !raw.trim().is_empty() => Some(raw.trim().parse::<AuthProof>()?),
            _ => None,
        };
        Self::connect(&api, proof).await
    }

    pub async fn connect(api: &Api, proof: Option<AuthProof>) -> Result<Self, ClientError> {
        match api {
            Api::Own(own) => {
                let found = tokio::net::lookup_host((own.as_str(), CONTROL_API_PORT))
                    .await
                    .map_err(|source| ClientError::Lookup {
                        api: api.clone(),
                        source,
                    })?;
                let mut known = Vec::new();
                for addr in found {
                    if !known.contains(&addr) {
                        known.push(addr);
                    }
                }
                if known.is_empty() {
                    return Err(ClientError::NoAddresses { api: api.clone() });
                }
                Ok(Self::connect_addresses(known, proof))
            }
            Api::Outside(outside) => {
                let found = tokio::net::lookup_host((outside.host(), OUTSIDE_PORT))
                    .await
                    .map_err(|source| ClientError::Lookup {
                        api: api.clone(),
                        source,
                    })?
                    .next();
                if found.is_none() {
                    return Err(ClientError::NoAddresses { api: api.clone() });
                }
                let tls = ClientTlsConfig::new()
                    .with_native_roots()
                    .domain_name(outside.host());
                let uri = format!("{HTTPS_PREFIX}{}", outside.host());
                let endpoint = Endpoint::from_shared(uri)
                    .and_then(|ep| ep.tls_config(tls))
                    .map_err(|source| ClientError::Tls {
                        api: api.clone(),
                        source,
                    })?
                    .connect_timeout(CONNECT_TIMEOUT);
                let channel = wide_windows(endpoint).connect_lazy();
                let auth = AuthInterceptor::new(proof);
                Ok(Self {
                    route: LeaderRoute::outside(outside.clone(), channel),
                    auth,
                })
            }
        }
    }

    pub fn connect_addresses(known: Vec<SocketAddr>, proof: Option<AuthProof>) -> Self {
        Self::connect_addresses_with_port(known, proof, CONTROL_API_PORT)
    }

    pub fn connect_addresses_with_port(
        known: Vec<SocketAddr>,
        proof: Option<AuthProof>,
        leader_port: u16,
    ) -> Self {
        let auth = AuthInterceptor::new(proof);
        let route = LeaderRoute::follow(known, leader_port, &auth);
        Self { route, auth }
    }

    pub fn known(&self) -> &[SocketAddr] {
        self.route.known()
    }

    pub fn leading(&self) -> Option<Control> {
        self.route.leading()
    }

    pub async fn wait_for_leader(&self, timeout: Duration) -> Option<Control> {
        self.route.wait_for_leader(timeout).await
    }

    fn link(&self) -> AuthedLink {
        InterceptedService::new(self.route.clone(), self.auth.clone())
    }

    pub fn cluster(&self) -> ClusterClient<AuthedLink> {
        ClusterClient::new(self.link())
    }

    pub fn machine(&self) -> MachineClient<AuthedLink> {
        MachineClient::new(self.link())
    }

    pub fn point(&self) -> PointClient<AuthedLink> {
        PointClient::new(self.link())
    }

    pub fn disk(&self) -> DiskClient<AuthedLink> {
        DiskClient::new(self.link())
    }

    pub fn network(&self) -> NetworkClient<AuthedLink> {
        NetworkClient::new(self.link())
    }

    pub fn inside(&self) -> InsideClient<AuthedLink> {
        InsideClient::new(self.link())
    }

    pub fn fs(&self) -> FsClient<AuthedLink> {
        FsClient::new(self.link())
    }

    pub fn port(&self) -> PortClient<AuthedLink> {
        PortClient::new(self.link())
    }

    pub fn host(&self) -> HostClient<AuthedLink> {
        HostClient::new(self.link())
    }
}

#[derive(Clone)]
pub struct LeaderRoute {
    reaching: Reaching,
}

#[derive(Clone)]
enum Reaching {
    Following(Following),
    Outside(OutsideApi, Channel),
}

#[derive(Clone)]
struct Following {
    shared: Arc<Shared>,
    _followers: Arc<Followers>,
}

struct Shared {
    known: Vec<SocketAddr>,
    leader_port: u16,
    state: Mutex<RouteState>,
    way: watch::Sender<Way>,
}

struct RouteState {
    nodes: Vec<(SocketAddr, NodeState)>,
    leading: Option<Leading>,
}

enum NodeState {
    Trying,
    Silent,
    Answering(Channel),
}

struct Leading {
    leader: Control,
    at: SocketAddr,
    channel: Channel,
}

#[derive(Clone)]
enum Way {
    Searching,
    Silent,
    Node(Channel),
    Leader(Channel),
}

struct Followers(Vec<AbortHandle>);

impl Drop for Followers {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort();
        }
    }
}

impl LeaderRoute {
    fn follow(known: Vec<SocketAddr>, leader_port: u16, auth: &AuthInterceptor) -> Self {
        let state = RouteState {
            nodes: known.iter().map(|&at| (at, NodeState::Trying)).collect(),
            leading: None,
        };
        let (way, _) = watch::channel(state.way());
        let shared = Arc::new(Shared {
            known,
            leader_port,
            state: Mutex::new(state),
            way,
        });
        let handles = shared
            .known
            .iter()
            .map(|&at| {
                tokio::spawn(follow_node(Arc::clone(&shared), at, auth.clone())).abort_handle()
            })
            .collect();
        Self {
            reaching: Reaching::Following(Following {
                shared,
                _followers: Arc::new(Followers(handles)),
            }),
        }
    }

    fn outside(api: OutsideApi, channel: Channel) -> Self {
        Self {
            reaching: Reaching::Outside(api, channel),
        }
    }

    fn known(&self) -> &[SocketAddr] {
        match &self.reaching {
            Reaching::Following(following) => &following.shared.known,
            Reaching::Outside(..) => &[],
        }
    }

    fn leading(&self) -> Option<Control> {
        match &self.reaching {
            Reaching::Following(following) => following
                .shared
                .lock()
                .leading
                .as_ref()
                .map(|l| l.leader.clone()),
            Reaching::Outside(..) => None,
        }
    }

    async fn wait_for_leader(&self, timeout: Duration) -> Option<Control> {
        let Reaching::Following(following) = &self.reaching else {
            return None;
        };
        let mut rx = following.shared.way.subscribe();
        let waited = tokio::time::timeout(timeout, async {
            loop {
                if let Some(leader) = self.leading() {
                    return Some(leader);
                }
                if rx.changed().await.is_err() {
                    return self.leading();
                }
            }
        })
        .await;
        waited.ok().flatten()
    }
}

impl fmt::Debug for LeaderRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.reaching {
            Reaching::Following(following) => f
                .debug_struct("LeaderRoute")
                .field("known", &following.shared.known)
                .field("leading", &self.leading())
                .finish(),
            Reaching::Outside(api, _) => {
                f.debug_struct("LeaderRoute").field("outside", api).finish()
            }
        }
    }
}

impl Service<Request<Body>> for LeaderRoute {
    type Response = Response<Body>;
    type Error = StdError;
    type Future = BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let reaching = self.reaching.clone();
        Box::pin(async move {
            let mut channel = match reaching {
                Reaching::Outside(_, channel) => channel,
                Reaching::Following(following) => following
                    .shared
                    .way
                    .subscribe()
                    .wait_for(|way| !matches!(way, Way::Searching))
                    .await?
                    .channel()
                    .ok_or_else(|| Status::unavailable("no control node of the API answers"))?,
            };
            poll_fn(|cx| channel.poll_ready(cx)).await?;
            Ok(channel.call(request).await?)
        })
    }
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, RouteState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn update(&self, f: impl FnOnce(&mut RouteState)) {
        let mut state = self.lock();
        f(&mut state);
        self.way.send_replace(state.way());
    }
}

impl RouteState {
    fn way(&self) -> Way {
        if let Some(leading) = &self.leading {
            return Way::Leader(leading.channel.clone());
        }
        if let Some(channel) = self.nodes.iter().find_map(|(_, node)| node.answering()) {
            return Way::Node(channel);
        }
        if self
            .nodes
            .iter()
            .all(|(_, node)| matches!(node, NodeState::Silent))
        {
            Way::Silent
        } else {
            Way::Searching
        }
    }

    fn set_node(&mut self, at: SocketAddr, next: NodeState) {
        if !matches!(next, NodeState::Answering(_))
            && self.leading.as_ref().is_some_and(|l| l.at == at)
        {
            self.leading = None;
        }
        if let Some((_, slot)) = self.nodes.iter_mut().find(|(addr, _)| *addr == at) {
            *slot = next;
        }
    }

    fn clear_leader_at(&mut self, at: SocketAddr) {
        if self.leading.as_ref().is_some_and(|l| l.at == at) {
            self.leading = None;
        }
    }

    fn answering_at(&self, at: SocketAddr) -> Option<Channel> {
        self.nodes
            .iter()
            .find(|(addr, _)| *addr == at)
            .and_then(|(_, node)| node.answering())
    }

    fn set_leader(&mut self, leader: Control, at: SocketAddr, channel: Channel) {
        if self
            .leading
            .as_ref()
            .is_some_and(|cur| cur.leader == leader && cur.at == at)
        {
            return;
        }
        self.leading = Some(Leading {
            leader,
            at,
            channel,
        });
    }
}

impl NodeState {
    fn answering(&self) -> Option<Channel> {
        match self {
            Self::Answering(ch) => Some(ch.clone()),
            Self::Trying | Self::Silent => None,
        }
    }
}

impl Way {
    fn channel(&self) -> Option<Channel> {
        match self {
            Self::Leader(ch) | Self::Node(ch) => Some(ch.clone()),
            Self::Searching | Self::Silent => None,
        }
    }
}

fn plain_endpoint(at: SocketAddr) -> Endpoint {
    let uri = Uri::builder()
        .scheme("http")
        .authority(at.to_string())
        .path_and_query("/")
        .build()
        .expect("socket address is a valid HTTP authority");
    wide_windows(Endpoint::from(uri))
}

fn wide_windows(endpoint: Endpoint) -> Endpoint {
    endpoint
        .initial_stream_window_size(Some(8 << 20))
        .initial_connection_window_size(Some(16 << 20))
}

async fn follow_node(shared: Arc<Shared>, at: SocketAddr, auth: AuthInterceptor) {
    let endpoint = plain_endpoint(at).connect_timeout(CONNECT_TIMEOUT);
    let mut pause = FIRST_RETRY_PAUSE;
    loop {
        match endpoint.connect().await {
            Ok(channel) => {
                shared.update(|st| st.set_node(at, NodeState::Answering(channel.clone())));
                listen_leadership(&shared, channel, auth.clone(), &mut pause).await;
                shared.update(|st| st.clear_leader_at(at));
            }
            Err(error) => {
                tracing::debug!(%at, %error, "control node did not answer");
                shared.update(|st| st.set_node(at, NodeState::Silent));
            }
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(MAX_RETRY_PAUSE);
    }
}

async fn listen_leadership(
    shared: &Shared,
    channel: Channel,
    auth: AuthInterceptor,
    pause: &mut Duration,
) {
    let mut cluster = ClusterClient::with_interceptor(channel, auth);
    let mut stream = match cluster.leadership(LeadershipRequest {}).await {
        Ok(resp) => resp.into_inner(),
        Err(status) => {
            tracing::debug!(%status, "Cluster.Leadership stream failed");
            return;
        }
    };
    while let Ok(Some(LeadershipAnswer { leader })) = stream.message().await {
        if let Some(leader) = leader {
            *pause = FIRST_RETRY_PAUSE;
            adopt_leader(shared, leader).await;
        }
    }
}

async fn adopt_leader(shared: &Shared, leader: Control) {
    let target = match tokio::net::lookup_host((leader.at.as_str(), shared.leader_port))
        .await
        .map(|mut it| it.next())
    {
        Ok(Some(addr)) => addr,
        Ok(None) => {
            tracing::debug!(at = %leader.at, "leader address resolved to no sockets");
            return;
        }
        Err(error) => {
            tracing::debug!(at = %leader.at, %error, "leader address lookup failed");
            return;
        }
    };

    let existing = shared.lock().answering_at(target);
    let channel = match existing {
        Some(ch) => ch,
        None => match plain_endpoint(target)
            .connect_timeout(LEADER_CONNECT_TIMEOUT)
            .connect()
            .await
        {
            Ok(ch) => ch,
            Err(error) => {
                tracing::debug!(%target, %error, "leader unreachable directly; staying on answering node");
                return;
            }
        },
    };
    shared.update(|st| st.set_leader(leader, target, channel));
}
