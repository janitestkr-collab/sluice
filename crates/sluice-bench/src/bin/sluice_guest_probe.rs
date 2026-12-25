#![forbid(unsafe_code)]

//! Minimal static-musl in-VM traffic and readiness-beacon probe (`sluice-guest-probe`).
//!
//! Embedded alongside `/sluice-demo-app` in `infra/docker/Dockerfile.demo-app` and invoked
//! over Virtax `Inside.Exec` for zero-mock KVM proofs:
//! - `stock-p1`: drives live HTTP/1.1, `h2c` gRPC bidi, and RFC 6455 WebSocket streams from
//!   a helper VM through Virtax `handed_across -> vx-ingress -> PublicPort`, asserting baseline
//!   HTTP 200 + gRPC + WS continuity before any `Port.Point` flip.
//! - `post-ready`: posts a `ReadyBeaconRequest` from inside a guest VM (`vm_b`) directly to
//!   `sluice-hostd` (`10.64.255.205:7490/v1/ready`) so `Hosted/WhoIs` verifies the live VM IP.

use std::io::{BufRead as _, Write as _};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use http::{Method, StatusCode, Uri};
use serde_json::{Value, json};
use sluice_bench::traffic::{
    http1_request, run_grpc_bidi_stream, run_websocket_stream, wait_http_health,
};
use sluice_proto::ReadyBeaconRequest;

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

async fn run_post_ready(args: &[String]) -> Result<(), String> {
    let mut url: Option<String> = None;
    let mut claimed: Option<String> = None;
    let mut port: u16 = 8080;
    let mut restored_why = "point".to_owned();
    let mut restored_seq: u64 = 1;
    let mut app_ready = true;

    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--url" => url = Some(next_arg(args, &mut idx, "--url")?.to_owned()),
            "--claimed" => claimed = Some(next_arg(args, &mut idx, "--claimed")?.to_owned()),
            "--port" => {
                port = next_arg(args, &mut idx, "--port")?
                    .parse()
                    .map_err(|e| format!("invalid --port: {e}"))?;
            }
            "--why" => restored_why = next_arg(args, &mut idx, "--why")?.to_owned(),
            "--seq" => {
                restored_seq = next_arg(args, &mut idx, "--seq")?
                    .parse()
                    .map_err(|e| format!("invalid --seq: {e}"))?;
            }
            "--app-ready" => {
                app_ready = next_arg(args, &mut idx, "--app-ready")?
                    .parse()
                    .map_err(|e| format!("invalid --app-ready: {e}"))?;
            }
            other => return Err(format!("unknown flag {other:?}")),
        }
        idx += 1;
    }

    let url = url.ok_or_else(|| "missing --url".to_owned())?;
    let claimed_machine = claimed.unwrap_or_default();
    let uri: Uri = url.parse().map_err(|e| format!("invalid --url {url:?}: {e}"))?;
    let host = uri.host().ok_or_else(|| format!("missing host in {url:?}"))?;
    let ip: IpAddr = host
        .parse()
        .map_err(|e| format!("--url host must be an IP literal ({host:?}): {e}"))?;
    let dst_port = uri.port_u16().unwrap_or(80);
    let path = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| "/v1/ready".to_owned());

    let payload = serde_json::to_vec(&ReadyBeaconRequest {
        claimed_machine,
        restored_seq,
        restored_why,
        app_port: port,
        app_ready,
    })
    .map_err(|e| format!("serialize ReadyBeaconRequest: {e}"))?;

    let resp = http1_request(
        SocketAddr::new(ip, dst_port),
        Method::POST,
        &path,
        Some(payload),
        Duration::from_secs(5),
    )
    .await
    .map_err(|e| format!("POST {url} failed: {e}"))?;

    let body_val: Value = serde_json::from_slice(&resp.body)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&resp.body).into_owned()));

    println!(
        "{}",
        json!({
            "status": resp.status.as_u16(),
            "body": body_val,
        })
    );
    Ok(())
}

async fn run_stock_p1(args: &[String]) -> Result<(), String> {
    let mut target_raw: Option<String> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--target" => target_raw = Some(next_arg(args, &mut idx, "--target")?.to_owned()),
            other => return Err(format!("unknown flag {other:?}")),
        }
        idx += 1;
    }
    let target_raw = target_raw.ok_or_else(|| "missing --target <ip:port>".to_owned())?;
    let target: SocketAddr = target_raw
        .parse()
        .map_err(|e| format!("invalid --target {target_raw:?}: {e}"))?;

    // 1. Pre-flip baseline assertion: prove handed_across -> vx-ingress -> target VM returns
    // HTTP 200, h2c gRPC echo, and RFC 6455 WebSocket echo BEFORE any Port.Point flip occurs.
    wait_http_health(target, Duration::from_secs(12))
        .await
        .map_err(|e| format!("pre-flip HTTP /health 200 check failed: {e}"))?;

    let pre_http = http1_request(
        target,
        Method::GET,
        "/work",
        None,
        Duration::from_secs(3),
    )
    .await
    .map_err(|e| format!("pre-flip HTTP /work failed: {e}"))?;
    if pre_http.status != StatusCode::OK {
        return Err(format!(
            "pre-flip HTTP /work returned {}",
            pre_http.status.as_u16()
        ));
    }

    let never_stop = Arc::new(AtomicBool::new(false));
    let pre_grpc =
        run_grpc_bidi_stream(target, Arc::clone(&never_stop), Duration::from_millis(10), 1).await;
    if !pre_grpc.completed_cleanly || pre_grpc.frames_echoed < 1 || pre_grpc.resets > 0 {
        return Err(format!(
            "pre-flip gRPC BidiEcho check failed: {:?}",
            pre_grpc.last_error
        ));
    }

    let pre_ws =
        run_websocket_stream(target, Arc::clone(&never_stop), Duration::from_millis(10), 1).await;
    if !pre_ws.completed_cleanly || pre_ws.frames_echoed < 1 || pre_ws.drops > 0 {
        return Err(format!(
            "pre-flip WebSocket echo check failed: {:?}",
            pre_ws.last_error
        ));
    }

    // 2. Start continuous HTTP/1.1 /slow, persistent h2c gRPC bidi, and persistent WebSocket streams.
    let stop = Arc::new(AtomicBool::new(false));
    let http_ok = Arc::new(AtomicU64::new(0));
    let http_errors = Arc::new(AtomicU64::new(0));

    let grpc_task = tokio::spawn(run_grpc_bidi_stream(
        target,
        Arc::clone(&stop),
        Duration::from_millis(35),
        250,
    ));
    let ws_task = tokio::spawn(run_websocket_stream(
        target,
        Arc::clone(&stop),
        Duration::from_millis(35),
        250,
    ));

    let mut http_tasks = Vec::new();
    for _ in 0..2usize {
        let stop = Arc::clone(&stop);
        let ok = Arc::clone(&http_ok);
        let errs = Arc::clone(&http_errors);
        http_tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Acquire) {
                match http1_request(
                    target,
                    Method::GET,
                    "/slow?delay_ms=120",
                    None,
                    Duration::from_secs(2),
                )
                .await
                {
                    Ok(resp) if resp.status == StatusCode::OK => {
                        ok.fetch_add(1, Ordering::AcqRel);
                    }
                    _ => {
                        errs.fetch_add(1, Ordering::AcqRel);
                    }
                }
            }
        }));
    }

    // Allow persistent gRPC/WS/HTTP streams to settle on the initial backend before signaling READY.
    tokio::time::sleep(Duration::from_millis(150)).await;
    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(
            out,
            "READY {}",
            json!({
                "pre_flip_http_200": 2,
                "pre_flip_grpc_frames": pre_grpc.frames_echoed,
                "pre_flip_ws_frames": pre_ws.frames_echoed,
            })
        );
        let _ = out.flush();
    }

    // 3. Read host control lines ("mark" or "stop") over stdin until stop/EOF.
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(text) => {
                    let trimmed = text.trim().to_owned();
                    let is_stop = trimmed == "stop";
                    let _ = cmd_tx.send(trimmed);
                    if is_stop {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let hard_deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        let remaining = hard_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, cmd_rx.recv()).await {
            Ok(Some(cmd)) if cmd == "mark" => {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(
                    out,
                    "MARK {}",
                    json!({
                        "http_ok": http_ok.load(Ordering::Acquire),
                        "http_errors": http_errors.load(Ordering::Acquire),
                    })
                );
                let _ = out.flush();
            }
            Ok(Some(cmd)) if cmd == "stop" => break,
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }

    stop.store(true, Ordering::Release);
    let grpc_res = grpc_task.await.unwrap_or_default();
    let ws_res = ws_task.await.unwrap_or_default();
    for task in http_tasks {
        let _ = task.await;
    }

    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "RESULT {}",
        json!({
            "pre_flip_http_200": 2,
            "pre_flip_grpc_frames": pre_grpc.frames_echoed,
            "pre_flip_ws_frames": pre_ws.frames_echoed,
            "http_ok": http_ok.load(Ordering::Acquire),
            "http_errors": http_errors.load(Ordering::Acquire),
            "grpc_frames_echoed": grpc_res.frames_echoed,
            "grpc_resets": grpc_res.resets,
            "ws_frames_echoed": ws_res.frames_echoed,
            "ws_drops": ws_res.drops,
        })
    );
    let _ = out.flush();
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((subcmd, rest)) = args.split_first() else {
        eprintln!("usage: sluice-guest-probe <post-ready|stock-p1> [args...]");
        std::process::exit(2);
    };

    let result = match subcmd.as_str() {
        "post-ready" => run_post_ready(rest).await,
        "stock-p1" => run_stock_p1(rest).await,
        other => Err(format!("unknown subcommand {other:?}")),
    };

    if let Err(err) = result {
        eprintln!("sluice-guest-probe error: {err}");
        std::process::exit(1);
    }
}
