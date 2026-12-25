use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};
use pin_project_lite::pin_project;

use crate::drain::StreamGuard;

/// Outcome observed when a tracked response body completes, errors, or is abruptly cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamOutcome {
    pub status_code: u16,
    pub grpc_status: Option<i32>,
    pub latency_us: u64,
    pub stream_error: bool,
    pub cancelled: bool,
}

/// Completion callback invoked exactly once when a `TrackedBody` terminates or drops.
pub type StreamCompletion = Box<dyn FnOnce(StreamOutcome) + Send + Sync + 'static>;

/// Parses an HTTP/2 or gRPC `grpc-status` header/trailer value into its integer status code.
pub fn parse_grpc_status(headers: &HeaderMap) -> Option<i32> {
    headers
        .get("grpc-status")
        .and_then(|val| val.to_str().ok())
        .and_then(|s| s.trim().parse::<i32>().ok())
}

pin_project! {
    /// RAII body wrapper that holds a `StreamGuard` (or shared `Arc<StreamGuard>`) for the
    /// complete lifetime of a proxied HTTP/1.1, HTTP/2, gRPC, or SSE response stream.
    ///
    /// Releases the guard immediately upon clean EOF, HTTP/2 `TRAILERS` completion, stream error,
    /// or abrupt client cancellation (`Drop`).
    #[project = TrackedBodyProj]
    pub struct TrackedBody<B, G = StreamGuard>
    where
        B: Body,
    {
        #[pin]
        inner: B,
        guard: Option<G>,
        completion: Option<StreamCompletion>,
        status_code: u16,
        grpc_status: Option<i32>,
        started_at: Instant,
        finished: bool,
    }

    impl<B, G> PinnedDrop for TrackedBody<B, G>
    where
        B: Body,
    {
        fn drop(this: Pin<&mut Self>) {
            let this = this.project();
            if !*this.finished {
                *this.finished = true;
                let ended = this.inner.is_end_stream();
                if let Some(cb) = this.completion.take() {
                    cb(StreamOutcome {
                        status_code: *this.status_code,
                        grpc_status: *this.grpc_status,
                        latency_us: this.started_at.elapsed().as_micros() as u64,
                        stream_error: false,
                        cancelled: !ended,
                    });
                }
                let _ = this.guard.take();
            }
        }
    }
}

impl<B, G> TrackedBody<B, G>
where
    B: Body,
{
    pub fn new(
        inner: B,
        guard: G,
        status_code: u16,
        initial_grpc_status: Option<i32>,
        started_at: Instant,
        completion: Option<StreamCompletion>,
    ) -> Self {
        Self {
            inner,
            guard: Some(guard),
            completion,
            status_code,
            grpc_status: initial_grpc_status,
            started_at,
            finished: false,
        }
    }
}

impl<B, G> Body for TrackedBody<B, G>
where
    B: Body,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        match this.inner.poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(trailers) = frame.trailers_ref()
                    && let Some(code) = parse_grpc_status(trailers)
                {
                    *this.grpc_status = Some(code);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                if !*this.finished {
                    *this.finished = true;
                    if let Some(cb) = this.completion.take() {
                        cb(StreamOutcome {
                            status_code: *this.status_code,
                            grpc_status: *this.grpc_status,
                            latency_us: this.started_at.elapsed().as_micros() as u64,
                            stream_error: true,
                            cancelled: false,
                        });
                    }
                    let _ = this.guard.take();
                }
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                if !*this.finished {
                    *this.finished = true;
                    if let Some(cb) = this.completion.take() {
                        cb(StreamOutcome {
                            status_code: *this.status_code,
                            grpc_status: *this.grpc_status,
                            latency_us: this.started_at.elapsed().as_micros() as u64,
                            stream_error: false,
                            cancelled: false,
                        });
                    }
                    let _ = this.guard.take();
                }
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pin_project! {
    /// RAII request-body wrapper that retains a shared guard while a client-streaming
    /// or bidirectional gRPC request body is still open.
    #[project = TrackedRequestBodyProj]
    pub struct TrackedRequestBody<B, G> {
        #[pin]
        inner: B,
        guard: Option<G>,
    }
}

impl<B, G> TrackedRequestBody<B, G> {
    pub fn new(inner: B, guard: G) -> Self {
        Self {
            inner,
            guard: Some(guard),
        }
    }
}

impl<B, G> Body for TrackedRequestBody<B, G>
where
    B: Body,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let polled = this.inner.poll_frame(cx);
        if matches!(polled, Poll::Ready(None) | Poll::Ready(Some(Err(_)))) {
            let _ = this.guard.take();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
