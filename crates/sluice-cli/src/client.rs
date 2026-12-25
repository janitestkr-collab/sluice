use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, HeaderName, HeaderValue};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Error)]
pub enum HttpClientError {
    #[error("invalid URL {url:?}: {detail}")]
    InvalidUrl { url: String, detail: String },

    #[error("unsupported URL scheme {scheme:?}; only http:// and https:// are supported by this client")]
    UnsupportedScheme { scheme: String },

    #[error("TLS configuration or handshake failed: {0}")]
    Tls(String),

    #[error("connection to {addr} failed: {source}")]
    Connect {
        addr: String,
        #[source]
        source: std::io::Error,
    },

    #[error("request to {url} timed out after {timeout_ms}ms")]
    Timeout { url: String, timeout_ms: u64 },

    #[error("HTTP protocol error: {0}")]
    Http(String),

    #[error("API returned HTTP {status}: {body}")]
    ApiStatus { status: u16, body: String },

    #[error("failed to parse JSON response: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct HttpResponseData {
    pub status: StatusCode,
    pub body: Bytes,
}

#[derive(Debug, Clone)]
pub struct SluicedHttpClient {
    base_url: String,
    bearer_token: Option<String>,
    timeout: Duration,
    ca_cert_pem: Option<Vec<u8>>,
}

impl SluicedHttpClient {
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
    ) -> Result<Self, HttpClientError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_owned();
        parse_http_target(&format!("{trimmed}/v1/health"))?;
        Ok(Self {
            base_url: trimmed,
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
            timeout: Duration::from_secs(30),
            ca_cert_pem: None,
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_ca_cert_pem(mut self, pem: Vec<u8>) -> Self {
        self.ca_cert_pem = Some(pem);
        self
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn ca_cert_pem(&self) -> Option<&[u8]> {
        self.ca_cert_pem.as_deref()
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, HttpClientError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = send_http_request_with_options(
            Method::GET,
            &url,
            self.bearer_token.as_deref(),
            &[],
            None,
            self.timeout,
            self.ca_cert_pem.as_deref(),
        )
        .await?;
        decode_json_response(resp)
    }

    pub async fn put_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T, HttpClientError> {
        let url = format!("{}{}", self.base_url, path);
        let payload = serde_json::to_vec(body)?;
        let resp = send_http_request_with_options(
            Method::PUT,
            &url,
            self.bearer_token.as_deref(),
            &[],
            Some(Bytes::from(payload)),
            self.timeout,
            self.ca_cert_pem.as_deref(),
        )
        .await?;
        decode_json_response(resp)
    }

    pub async fn post_json<B: Serialize, T: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
    ) -> Result<T, HttpClientError> {
        let url = format!("{}{}", self.base_url, path);
        let payload = match body {
            Some(b) => Some(Bytes::from(serde_json::to_vec(b)?)),
            None => None,
        };
        let resp = send_http_request_with_options(
            Method::POST,
            &url,
            self.bearer_token.as_deref(),
            &[],
            payload,
            self.timeout,
            self.ca_cert_pem.as_deref(),
        )
        .await?;
        decode_json_response(resp)
    }
}

fn decode_json_response<T: DeserializeOwned>(resp: HttpResponseData) -> Result<T, HttpClientError> {
    if !resp.status.is_success() {
        let text = String::from_utf8_lossy(&resp.body).into_owned();
        return Err(HttpClientError::ApiStatus {
            status: resp.status.as_u16(),
            body: text,
        });
    }
    Ok(serde_json::from_slice(&resp.body)?)
}

struct ParsedTarget {
    is_tls: bool,
    host_raw: String,
    host_header: String,
    connect_addr: String,
    path_and_query: String,
}

fn parse_http_target(url: &str) -> Result<ParsedTarget, HttpClientError> {
    let uri: Uri = url.parse().map_err(|e| HttpClientError::InvalidUrl {
        url: url.to_owned(),
        detail: format!("{e}"),
    })?;
    let scheme = uri.scheme_str().unwrap_or("http");
    let is_tls = match scheme {
        "http" => false,
        "https" => true,
        other => {
            return Err(HttpClientError::UnsupportedScheme {
                scheme: other.to_owned(),
            });
        }
    };
    let host = uri.host().ok_or_else(|| HttpClientError::InvalidUrl {
        url: url.to_owned(),
        detail: "missing host".to_owned(),
    })?;
    let default_port = if is_tls { 443 } else { 80 };
    let port = uri.port_u16().unwrap_or(default_port);
    let host_unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let connect_addr = if host_unbracketed.contains(':') {
        format!("[{host_unbracketed}]:{port}")
    } else {
        format!("{host_unbracketed}:{port}")
    };
    let host_header = match uri.port_u16() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/".to_owned());

    Ok(ParsedTarget {
        is_tls,
        host_raw: host_unbracketed.to_owned(),
        host_header,
        connect_addr,
        path_and_query,
    })
}

fn decode_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, HttpClientError> {
    let text = std::str::from_utf8(pem_bytes)
        .map_err(|e| HttpClientError::Tls(format!("CA cert PEM is not UTF-8: {e}")))?;
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut b64_buf = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64_buf.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if in_block {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b64_buf.as_bytes())
                    .map_err(|e| HttpClientError::Tls(format!("invalid PEM base64: {e}")))?;
                certs.push(CertificateDer::from(der));
                in_block = false;
                b64_buf.clear();
            }
        } else if in_block {
            b64_buf.push_str(line);
        }
    }
    if certs.is_empty() {
        return Err(HttpClientError::Tls(
            "no PEM CERTIFICATE blocks found in custom CA bundle".to_owned(),
        ));
    }
    Ok(certs)
}

fn build_tls_connector(ca_cert_pem: Option<&[u8]>) -> Result<TlsConnector, HttpClientError> {
    let mut roots = RootCertStore::empty();
    if let Some(pem) = ca_cert_pem {
        for cert in decode_pem_certificates(pem)? {
            roots
                .add(cert)
                .map_err(|e| HttpClientError::Tls(format!("add custom CA cert: {e}")))?;
        }
    }
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(HttpClientError::Tls(
            "no trusted root certificates loaded (pass --ca-cert)".to_owned(),
        ));
    }
    let provider = if let Some(installed) = rustls::crypto::CryptoProvider::get_default() {
        Arc::clone(installed)
    } else {
        // Workspace tonic transport enables `tls-ring`, so `ring` is the compiled provider.
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| HttpClientError::Tls(format!("TLS protocol config: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

fn parse_server_name(host: &str) -> Result<ServerName<'static>, HttpClientError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_owned())
        .map_err(|e| HttpClientError::Tls(format!("invalid TLS server name {host:?}: {e}")))
}

async fn send_over_http1<IO>(
    io: IO,
    req: Request<Full<Bytes>>,
) -> Result<HttpResponseData, HttpClientError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| HttpClientError::Http(e.to_string()))?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let res = sender
        .send_request(req)
        .await
        .map_err(|e| HttpClientError::Http(e.to_string()))?;

    let status = res.status();
    let collected = res
        .into_body()
        .collect()
        .await
        .map_err(|e| HttpClientError::Http(e.to_string()))?;
    conn_task.abort();

    Ok(HttpResponseData {
        status,
        body: collected.to_bytes(),
    })
}

/// Sends a single HTTP/1.1 or HTTPS/1.1 request with bounded timeout and returns status + body bytes.
pub async fn send_http_request(
    method: Method,
    url: &str,
    bearer_token: Option<&str>,
    json_body: Option<Bytes>,
    timeout: Duration,
) -> Result<HttpResponseData, HttpClientError> {
    send_http_request_with_options(method, url, bearer_token, &[], json_body, timeout, None).await
}

/// Sends a single HTTP/1.1 or HTTPS/1.1 request with custom headers and optional custom CA PEM bundle.
pub async fn send_http_request_with_options(
    method: Method,
    url: &str,
    bearer_token: Option<&str>,
    extra_headers: &[(String, String)],
    json_body: Option<Bytes>,
    timeout: Duration,
    ca_cert_pem: Option<&[u8]>,
) -> Result<HttpResponseData, HttpClientError> {
    let target = parse_http_target(url)?;
    let timeout_ms = timeout.as_millis() as u64;

    let mut builder = Request::builder()
        .method(method)
        .uri(&target.path_and_query)
        .header(HOST, &target.host_header)
        .header(ACCEPT, "application/json");

    if let Some(tok) = bearer_token {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        let name = HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|e| HttpClientError::Http(format!("invalid header name {k:?}: {e}")))?;
        let val = HeaderValue::from_str(v.trim())
            .map_err(|e| HttpClientError::Http(format!("invalid header value for {k:?}: {e}")))?;
        builder = builder.header(name, val);
    }
    let body = if let Some(bytes) = json_body {
        builder = builder.header(CONTENT_TYPE, "application/json");
        Full::new(bytes)
    } else {
        Full::new(Bytes::new())
    };
    let req = builder
        .body(body)
        .map_err(|e| HttpClientError::Http(e.to_string()))?;

    let tls_connector = if target.is_tls {
        Some(build_tls_connector(ca_cert_pem)?)
    } else {
        None
    };

    let fut = async move {
        let stream = TcpStream::connect(&target.connect_addr)
            .await
            .map_err(|source| HttpClientError::Connect {
                addr: target.connect_addr.clone(),
                source,
            })?;
        let _ = stream.set_nodelay(true);

        if let Some(connector) = tls_connector {
            let server_name = parse_server_name(&target.host_raw)?;
            let tls_stream = connector
                .connect(server_name, stream)
                .await
                .map_err(|e| HttpClientError::Tls(format!("TLS handshake failed: {e}")))?;
            send_over_http1(tls_stream, req).await
        } else {
            send_over_http1(stream, req).await
        }
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| HttpClientError::Timeout {
            url: url.to_owned(),
            timeout_ms,
        })?
}
