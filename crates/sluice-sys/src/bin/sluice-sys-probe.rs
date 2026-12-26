use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use sluice_proto::BeaconEvent;
use sluice_sys::abi::read_cow_snapshot;
use sluice_sys::beacon::{
    DEFAULT_MAX_CLOCK_SKEW_MS, HmacBeaconAuth, LoopbackBeaconServer, send_loopback_beacon,
};
use sluice_sys::ebpf::read_virtax_drops;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    let rc = match cmd {
        "cow" => run_cow(),
        "drops" => run_drops(),
        "beacon-self-test" => {
            let uds_path = args.get(1).map(String::as_str);
            run_beacon_self_test(uds_path).await
        }
        _ => {
            eprintln!("usage: sluice-sys-probe <cow|drops|beacon-self-test [uds_path]>");
            2
        }
    };
    std::process::exit(rc);
}

fn run_cow() -> i32 {
    match read_cow_snapshot() {
        Ok(snap) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).expect("serialize CowSnapshot")
            );
            0
        }
        Err(err) => {
            eprintln!("cow probe failed: {err}");
            1
        }
    }
}

fn run_drops() -> i32 {
    match read_virtax_drops() {
        Ok(snap) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).expect("serialize DropsSnapshot")
            );
            0
        }
        Err(err) => {
            eprintln!("drops probe failed: {err}");
            1
        }
    }
}

async fn run_beacon_self_test(uds_path: Option<&str>) -> i32 {
    let event = BeaconEvent {
        machine_id: "mch_spike_probe".to_owned(),
        overlay_ip: Ipv4Addr::new(10, 64, 0, 10),
        app_port: 8080,
        app_ready: true,
        restored_seq: 1,
        restored_why: "point".to_owned(),
        labels: BTreeMap::from([("sluice.probe".to_owned(), "assumption-3".to_owned())]),
        verified_at_ns: (now_ms() as u128 * 1_000_000) as u64,
    };

    let auth = match HmacBeaconAuth::new(b"sluice-assumption-3-loopback-key") {
        Ok(a) => a,
        Err(e) => {
            eprintln!("hmac init failed: {e}");
            return 1;
        }
    };
    let bad_auth = HmacBeaconAuth::new(b"sluice-wrong-key-must-fail-32byt").unwrap();

    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let (lb_server, mut lb_rx) =
        match LoopbackBeaconServer::bind(bind_addr, auth.clone(), DEFAULT_MAX_CLOCK_SKEW_MS).await {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("loopback bind failed: {e}");
                return 1;
            }
        };
    let lb_addr = lb_server.local_addr();
    let forged_rejected = send_loopback_beacon(lb_addr, &bad_auth, &event, now_ms())
        .await
        .is_err();

    let lb_start = Instant::now();
    if let Err(e) = send_loopback_beacon(lb_addr, &auth, &event, now_ms()).await {
        eprintln!("loopback send failed: {e}");
        return 1;
    }
    let lb_got = tokio::time::timeout(Duration::from_secs(2), lb_rx.recv())
        .await
        .ok()
        .flatten();
    let lb_rtt_us = lb_start.elapsed().as_micros() as u64;
    lb_server.shutdown();

    let loopback_ok = forged_rejected && lb_got.as_ref() == Some(&event);

    #[cfg(target_os = "linux")]
    let (uds_ok, uds_result) = {
        use sluice_sys::beacon::PeerUidPolicy;
        use sluice_sys::beacon::uds::{UdsBeaconServer, send_uds_beacon};

        let sock_path = uds_path.unwrap_or("/run/sluice/beacons-spike.sock");
        // SAFETY: `geteuid` has no preconditions.
        let my_uid = unsafe { libc::geteuid() };

        let deny_policy = PeerUidPolicy::from_uids([my_uid.wrapping_add(1)]);
        let deny_ok = match UdsBeaconServer::bind(sock_path, deny_policy).await {
            Ok((srv, _rx)) => {
                let rejected = send_uds_beacon(srv.path(), &event).await.is_err();
                srv.shutdown();
                rejected
            }
            Err(_) => false,
        };

        let allow_policy = PeerUidPolicy::from_uids([my_uid]);
        match UdsBeaconServer::bind(sock_path, allow_policy).await {
            Ok((srv, mut rx)) => {
                let t0 = Instant::now();
                let sent = send_uds_beacon(srv.path(), &event).await.is_ok();
                let got = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .ok()
                    .flatten();
                let rtt_us = t0.elapsed().as_micros() as u64;
                srv.shutdown();
                let authorized_ok = sent && got.as_ref() == Some(&event);
                (
                    deny_ok && authorized_ok,
                    json!({
                        "supported": true,
                        "path": sock_path,
                        "uid": my_uid,
                        "unauthorized_rejected": deny_ok,
                        "authorized_ok": authorized_ok,
                        "rtt_us": rtt_us,
                    }),
                )
            }
            Err(err) => (
                false,
                json!({
                    "supported": true,
                    "path": sock_path,
                    "error": err.to_string(),
                    "authorized_ok": false,
                }),
            ),
        }
    };

    #[cfg(not(target_os = "linux"))]
    let (uds_ok, uds_result) = {
        let _ = uds_path;
        (
            true,
            json!({
                "supported": false,
                "reason": "SO_PEERCRED UDS requires Linux"
            }),
        )
    };

    let out = json!({
        "loopback_hmac": {
            "forged_rejected": forged_rejected,
            "verified_ok": loopback_ok,
            "rtt_us": lb_rtt_us,
        },
        "uds_peercred": uds_result,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());

    if loopback_ok && uds_ok { 0 } else { 1 }
}
