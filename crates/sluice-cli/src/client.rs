use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::net::TcpStream;

#[derive(Debug, Error)]
pub enum HttpClientError {
    #[error("invalid URL {url:?}: {detail}")]
    InvalidUrl { url: String, detail: String },

    #[error("unsupported URL scheme {scheme:?}; only http:// is supported by this client")]
    UnsupportedScheme { scheme: String },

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
}

impl SluicedHttpClient {
    pub fn new(base_url: impl Into<String>, bearer_token: Option<String>) -> Result<Self, HttpClientError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_owned();
        parse_http_target(&format!("{trimmed}/v1/health"))?;
        Ok(Self {
            base_url: trimmed,
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
            timeout: Duration::from_secs(30),
        })
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub async fn get_json<T: DeserializeOwned>(&self, path: &str) -> Result<T, HttpClientError> {
        let url = format!("{}{}", self.base_url, path);
        let resp = send_http_request(
            Method::GET,
            &url,
            self.bearer_token.as_deref(),
            None,
            self.timeout,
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
        let resp = send_http_request(
            Method::PUT,
            &url,
            self.bearer_token.as_deref(),
            Some(Bytes::from(payload)),
            self.timeout,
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
        let resp = send_http_request(
            Method::POST,
            &url,
            self.bearer_token.as_deref(),
            payload,
            self.timeout,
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
    if scheme != "http" {
        return Err(HttpClientError::UnsupportedScheme {
            scheme: scheme.to_owned(),
        });
    }
    let host = uri.host().ok_or_else(|| HttpClientError::InvalidUrl {
        url: url.to_owned(),
        detail: "missing host".to_owned(),
    })?;
    let port = uri.port_u16().unwrap_or(80);
    let connect_addr = if host.starts_with('[') && host.ends_with(']') {
        format!("{host}:{port}")
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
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
        host_header,
        connect_addr,
        path_and_query,
    })
}

/// Sends a single HTTP/1.1 request with bounded timeout and returns status + response body bytes.
pub async fn send_http_request(
    method: Method,
    url: &str,
    bearer_token: Option<&str>,
    json_body: Option<Bytes>,
    timeout: Duration,
) -> Result<HttpResponseData, HttpClientError> {
    let target = parse_http_target(url)?;
    let timeout_ms = timeout.as_millis() as u64;

    let fut = async move {
        let stream = TcpStream::connect(&target.connect_addr)
            .await
            .map_err(|source| HttpClientError::Connect {
                addr: target.connect_addr.clone(),
                source,
            })?;
        let _ = stream.set_nodelay(true);
        let io = TokioIo::new(stream);

        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| HttpClientError::Http(e.to_string()))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(&target.path_and_query)
            .header(HOST, &target.host_header)
            .header(ACCEPT, "application/json");

        if let Some(tok) = bearer_token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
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

        Ok(HttpResponseData {
            status,
            body: collected.to_bytes(),
        })
    };

    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| HttpClientError::Timeout {
            url: url.to_owned(),
            timeout_ms,
        })?
}
