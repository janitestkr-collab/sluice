use std::collections::BTreeMap;
use std::mem::{align_of, size_of};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sluice_proto::BeaconEvent;
use sluice_sys::SysError;
use sluice_sys::abi::{
    ABI_VERSION, Held, Holds, IOCTL_HELD, IOCTL_REGIONS, Layer, Listed, MAX_REGION_PAGES, Open,
    PAGE_SIZE, Pages, Region, Regions, Release, Runs, Take, Written, build_cow_snapshot,
    c_name_to_string, collect_region_pages, cow_physical_delta, extract_machine_id, name_from_str,
    parse_abi_version,
};
use sluice_sys::beacon::{
    DEFAULT_MAX_CLOCK_SKEW_MS, HmacBeaconAuth, LoopbackBeaconServer, MIN_HMAC_SECRET_BYTES,
    PeerUidPolicy, send_loopback_beacon, send_signed_loopback_frame,
};
use sluice_sys::ebpf::{
    BPF_MAP_TYPE_PERCPU_ARRAY, BpfAttrGetId, BpfAttrGetInfo, BpfAttrLookup, BpfMapInfo,
    VIRTAX_DROPS_MAP_NAME, VIRTAX_DROPS_MAX_ENTRIES, aggregate_per_cpu_drops,
    is_virtax_drops_map_info, parse_cpu_range_list, reason,
};
use tokio::io::AsyncReadExt as _;
use tokio::net::TcpStream;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn sample_beacon() -> BeaconEvent {
    BeaconEvent {
        machine_id: "mch_01ready".to_owned(),
        overlay_ip: Ipv4Addr::new(10, 64, 0, 25),
        app_port: 8080,
        app_ready: true,
        restored_seq: 3,
        restored_why: "point".to_owned(),
        labels: BTreeMap::from([("sluice.service".to_owned(), "api".to_owned())]),
        verified_at_ns: 1_798_185_600_123_456_789,
    }
}

#[test]
fn abi_v2_struct_sizes_and_ioctl_codes_match_virtax_kernel() {
    assert_eq!(ABI_VERSION, 2);
    assert_eq!(size_of::<Held>(), 40);
    assert_eq!(align_of::<Held>(), 8);
    assert_eq!(size_of::<Listed>(), 224);
    assert_eq!(align_of::<Listed>(), 8);
    assert_eq!(size_of::<Regions>(), 40);
    assert_eq!(align_of::<Regions>(), 8);
    assert_eq!(size_of::<Layer>(), 72);
    assert_eq!(size_of::<Region>(), 4688);
    assert_eq!(size_of::<Pages>(), 16);
    assert_eq!(size_of::<Holds>(), 96);
    assert_eq!(size_of::<Open>(), 80);
    assert_eq!(size_of::<Runs>(), 24);
    assert_eq!(size_of::<Take>(), 80);
    assert_eq!(size_of::<Release>(), 24);
    assert_eq!(size_of::<Written>(), 112);

    assert_eq!(IOCTL_HELD, 0xC028_780C);
    assert_eq!(IOCTL_REGIONS, 0xC028_7810);
}

#[test]
fn abi_parsers_and_cow_snapshot_builder_work_cross_platform() {
    assert_eq!(parse_abi_version("2\n").unwrap(), 2);
    assert_eq!(parse_abi_version("  2  ").unwrap(), 2);
    assert!(matches!(
        parse_abi_version("1\n"),
        Err(SysError::AbiMismatch {
            expected: 2,
            found: 1
        })
    ));
    assert!(matches!(
        parse_abi_version("not-a-number"),
        Err(SysError::InvalidAbiValue(_))
    ));

    assert_eq!(
        extract_machine_id("virtax-mch_01abc"),
        Some("mch_01abc".to_owned())
    );
    assert_eq!(extract_machine_id("mch_01abc"), Some("mch_01abc".to_owned()));
    assert_eq!(extract_machine_id("virtax-point-xyz"), None);

    let name = name_from_str("virtax-mch_01abc");
    assert_eq!(c_name_to_string(&name), "virtax-mch_01abc");

    let held = Held {
        in_memory: 96 * 1024 * 1024,
        put_away: 0,
        room: 512 * 1024 * 1024,
        layers: 5,
        regions: 2,
    };
    // Listed.held and Listed.away are 4 KiB page counts per Virtax ABI v2 (control.rs:416-418).
    let twelve_mib_pages = (12 * 1024 * 1024) / PAGE_SIZE;
    let one_mib_pages = (1024 * 1024) / PAGE_SIZE;
    let listed = vec![
        Listed {
            region: name_from_str("reg_a"),
            own: name_from_str("lyr_a"),
            memory: name_from_str("virtax-mch_01a"),
            size: 64 * 1024 * 1024,
            held: twelve_mib_pages,
            away: one_mib_pages,
            taken: 1,
            mapped: 1,
        },
        Listed {
            region: name_from_str("reg_b"),
            own: name_from_str("lyr_b"),
            memory: name_from_str("virtax-mch_02b"),
            size: 64 * 1024 * 1024,
            held: twelve_mib_pages,
            away: 0,
            taken: 1,
            mapped: 1,
        },
    ];

    let snap = build_cow_snapshot(2, &held, &listed, 1_798_185_600_000);
    assert_eq!(snap.abi_version, 2);
    assert_eq!(snap.in_memory_bytes, 96 * 1024 * 1024);
    assert_eq!(snap.regions.len(), 2);
    assert_eq!(snap.regions[0].machine_id.as_deref(), Some("mch_01a"));
    assert_eq!(snap.regions[0].held_bytes, 12 * 1024 * 1024);
    assert_eq!(snap.regions[0].away_bytes, 1024 * 1024);
    assert_eq!(snap.regions[1].machine_id.as_deref(), Some("mch_02b"));
    assert_eq!(snap.regions[1].held_bytes, 12 * 1024 * 1024);
    assert!((snap.shared_ratio_for_machines(&["mch_01a", "mch_02b"]) - 0.8125).abs() < 1e-9);

    // Physical delta helper compares Held.in_memory growth against unshared cold baseline.
    let baseline = build_cow_snapshot(
        2,
        &Held {
            in_memory: 16 * 1024 * 1024,
            put_away: 0,
            room: 512 * 1024 * 1024,
            layers: 1,
            regions: 0,
        },
        &[],
        1_798_185_599_000,
    );
    let phys = cow_physical_delta(
        &snap,
        &baseline,
        &["mch_01a", "mch_02b"],
        Some(64 * 1024 * 1024),
    );
    assert_eq!(phys.in_memory_delta_bytes, 80 * 1024 * 1024);
    assert_eq!(phys.private_held_bytes, 24 * 1024 * 1024);
    // 2 cold VMs = 128 MiB; actual physical growth = 80 MiB -> 37.5% physical savings.
    assert!((phys.physical_savings_ratio.unwrap() - 0.375).abs() < 1e-9);
}

#[test]
fn cpu_range_list_and_virtax_drops_per_cpu_aggregation() {
    assert_eq!(parse_cpu_range_list("0\n").unwrap(), 1);
    assert_eq!(parse_cpu_range_list("0-3\n").unwrap(), 4);
    assert_eq!(parse_cpu_range_list("0-1,4-7").unwrap(), 8);
    assert_eq!(parse_cpu_range_list("4-7,0-1").unwrap(), 8);
    assert_eq!(parse_cpu_range_list("0,2,5-6").unwrap(), 7);
    assert!(parse_cpu_range_list("").is_err());
    assert!(parse_cpu_range_list("0-1,").is_err());
    assert!(parse_cpu_range_list("5-2").is_err());
    assert!(parse_cpu_range_list("abc").is_err());

    let mut name_buf = [0u8; 16];
    name_buf[..VIRTAX_DROPS_MAP_NAME.len()].copy_from_slice(VIRTAX_DROPS_MAP_NAME.as_bytes());
    assert!(is_virtax_drops_map_info(
        &name_buf,
        BPF_MAP_TYPE_PERCPU_ARRAY,
        4,
        8,
        VIRTAX_DROPS_MAX_ENTRIES,
    ));
    assert!(!is_virtax_drops_map_info(
        b"VIRTAX_TRACE\0\0\0\0",
        BPF_MAP_TYPE_PERCPU_ARRAY,
        4,
        8,
        VIRTAX_DROPS_MAX_ENTRIES,
    ));
    assert!(!is_virtax_drops_map_info(
        &name_buf,
        2, // Array, not PerCpuArray
        4,
        8,
        VIRTAX_DROPS_MAX_ENTRIES,
    ));

    // Simulate 2 VIRTAX_DROPS maps (worker-0 and ingress-0) across 4 CPUs.
    let mut worker_map = vec![vec![0u64; 4]; 32];
    worker_map[reason::EGRESS as usize] = vec![1, 2, 0, 4]; // sum = 7
    worker_map[reason::NODE as usize] = vec![0, 1, 1, 0]; // sum = 2

    let mut ingress_map = vec![vec![0u64; 4]; 32];
    ingress_map[reason::EGRESS as usize] = vec![0, 0, 1, 0]; // sum = 1 -> combined 8
    ingress_map[reason::SPOOFED as usize] = vec![3, 0, 0, 0]; // sum = 3

    let snap = aggregate_per_cpu_drops(&[(101, worker_map), (202, ingress_map)], 4, 99_000)
        .expect("aggregate drops");
    assert_eq!(snap.num_possible_cpus, 4);
    assert_eq!(snap.map_ids, vec![101, 202]);
    assert_eq!(snap.egress_drops(), 8);
    assert_eq!(snap.node_drops(), 2);
    assert_eq!(snap.spoofed_drops(), 3);
    assert_eq!(snap.by_reason.get("egress"), Some(&8));
    assert_eq!(snap.by_reason.get("node"), Some(&2));
    assert_eq!(snap.by_reason.get("spoofed"), Some(&3));
    assert_eq!(reason::name(reason::EGRESS), "egress");
    assert_eq!(reason::name(reason::NODE), "node");
}

#[test]
fn peer_uid_policy_and_hmac_beacon_verification() {
    let policy = PeerUidPolicy::from_uids([0, 998]);
    assert!(policy.is_allowed(0));
    assert!(policy.is_allowed(998));
    assert!(!policy.is_allowed(1000));
    assert!(policy.verify(998).is_ok());
    assert!(matches!(
        policy.verify(1000),
        Err(SysError::UnauthorizedPeerUid { uid: 1000 })
    ));

    assert!(HmacBeaconAuth::new(Vec::new()).is_err());

    let auth = HmacBeaconAuth::new(b"test-beacon-secret-32-bytes-key!").unwrap();
    let other_auth = HmacBeaconAuth::new(b"wrong-beacon-secret-32-bytes-key").unwrap();
    let ev = sample_beacon();
    let ts = 1_798_185_600_000;

    let frame = auth.sign(&ev, ts).expect("sign");
    let verified = auth
        .verify(&frame, ts + 250, DEFAULT_MAX_CLOCK_SKEW_MS)
        .expect("valid beacon verifies");
    assert_eq!(verified, ev);

    assert!(matches!(
        other_auth.verify(&frame, ts + 250, DEFAULT_MAX_CLOCK_SKEW_MS),
        Err(SysError::InvalidSignature)
    ));

    let mut tampered = frame.clone();
    tampered.payload_json = tampered.payload_json.replace("mch_01ready", "mch_spoofed");
    assert!(matches!(
        auth.verify(&tampered, ts + 250, DEFAULT_MAX_CLOCK_SKEW_MS),
        Err(SysError::InvalidSignature)
    ));

    assert!(matches!(
        auth.verify(
            &frame,
            ts + (DEFAULT_MAX_CLOCK_SKEW_MS as u64) + 1,
            DEFAULT_MAX_CLOCK_SKEW_MS
        ),
        Err(SysError::TimestampOutOfWindow { .. })
    ));

    // Replaying the exact signed frame within the 60s window must be rejected!
    assert!(matches!(
        auth.verify(&frame, ts + 500, DEFAULT_MAX_CLOCK_SKEW_MS),
        Err(SysError::ReplayDetected)
    ));

    // Fresh sign() generates a distinct nonce and verifies cleanly.
    let frame2 = auth.sign(&ev, ts + 500).expect("sign second frame");
    assert_ne!(frame.nonce, frame2.nonce);
    assert_eq!(
        auth.verify(&frame2, ts + 600, DEFAULT_MAX_CLOCK_SKEW_MS)
            .expect("fresh nonce verifies"),
        ev
    );
}

#[test]
fn peer_uid_policy_with_usernames_dynamically_reresolves_on_miss() {
    let user_created = Arc::new(AtomicBool::new(false));
    let lookups = Arc::new(AtomicUsize::new(0));
    let created_flag = Arc::clone(&user_created);
    let lookup_count = Arc::clone(&lookups);

    // At startup, `virtax-sluice-hostd` does not exist yet (returns None).
    let policy = PeerUidPolicy::from_uids([0])
        .with_usernames(["virtax-sluice-hostd"])
        .with_refresh_cooldown(Duration::ZERO)
        .with_resolver(move |name| {
            lookup_count.fetch_add(1, Ordering::SeqCst);
            if name == "virtax-sluice-hostd" && created_flag.load(Ordering::Acquire) {
                Some(997)
            } else {
                None
            }
        });

    assert!(policy.is_allowed(0));
    assert!(!policy.is_allowed(997));

    // Simulate `virtax-worker` asynchronously creating `virtax-sluice-hostd` (UID 997).
    user_created.store(true, Ordering::Release);
    assert!(
        policy.is_allowed(997),
        "cache miss must dynamically re-resolve username"
    );
    let after_first_hit = lookups.load(Ordering::SeqCst);
    // Subsequent checks for 997 hit the resolved cache without re-running getpwnam_r.
    assert!(policy.is_allowed(997));
    assert_eq!(lookups.load(Ordering::SeqCst), after_first_hit);
    // Unrelated UID still rejected.
    assert!(!policy.is_allowed(1000));
}

#[tokio::test]
async fn loopback_beacon_rejects_replay_and_enforces_read_timeout() {
    let auth = HmacBeaconAuth::new(b"loopback-replay-timeout-key-32b!").unwrap();
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let (server, mut rx) = LoopbackBeaconServer::bind_with_limits(
        bind_addr,
        auth.clone(),
        DEFAULT_MAX_CLOCK_SKEW_MS,
        Duration::from_millis(80),
        4,
    )
    .await
    .expect("bind loopback server with limits");
    let addr = server.local_addr();

    let ev = sample_beacon();
    let frame = auth.sign(&ev, now_ms()).expect("sign frame");

    // 1. First delivery succeeds.
    send_signed_loopback_frame(addr, &frame)
        .await
        .expect("initial frame accepted");
    let got = tokio::time::timeout(Duration::from_secs(1), rx.recv())
        .await
        .expect("recv timeout")
        .expect("channel open");
    assert_eq!(got, ev);

    // 2. Exact wire replay within 60s is rejected with ReplayDetected and never forwarded.
    let err = send_signed_loopback_frame(addr, &frame)
        .await
        .expect_err("replayed frame must be rejected");
    assert!(matches!(err, SysError::ReplayDetected));
    assert!(
        tokio::time::timeout(Duration::from_millis(60), rx.recv())
            .await
            .is_err(),
        "replayed beacon must not be forwarded"
    );

    // 3. Stalled Slowloris TCP connection is closed after read timeout.
    let mut slow_stream = TcpStream::connect(addr).await.expect("connect slow");
    let mut reply = String::new();
    let read_res = tokio::time::timeout(
        Duration::from_secs(1),
        slow_stream.read_to_string(&mut reply),
    )
    .await
    .expect("slow client must be closed promptly");
    assert!(read_res.is_ok());
    assert_eq!(reply.trim(), "ERR timeout");

    server.shutdown();
}

#[tokio::test]
async fn loopback_hmac_beacon_server_accepts_valid_and_rejects_forged() {
    let auth = HmacBeaconAuth::new(b"loopback-server-hmac-secret-key!").unwrap();
    let bad_auth = HmacBeaconAuth::new(b"forged-hmac-secret-key-000000000").unwrap();
    let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();

    let (server, mut rx) =
        LoopbackBeaconServer::bind(bind_addr, auth.clone(), DEFAULT_MAX_CLOCK_SKEW_MS)
            .await
            .expect("bind loopback beacon server");
    let addr = server.local_addr();

    let ev = sample_beacon();
    let ts = now_ms();

    // Forged signature must fail and must not deliver a BeaconEvent.
    let err = send_loopback_beacon(addr, &bad_auth, &ev, ts)
        .await
        .expect_err("forged beacon must be rejected");
    assert!(matches!(err, SysError::InvalidSignature | SysError::MalformedBeacon(_)));

    // Valid signature must succeed and deliver exact BeaconEvent.
    send_loopback_beacon(addr, &auth, &ev, ts)
        .await
        .expect("valid beacon accepted");

    let received = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("timed out waiting for beacon")
        .expect("channel open");
    assert_eq!(received, ev);

    server.shutdown();
}

#[test]
fn ebpf_uapi_layouts_and_per_cpu_error_guards() {
    assert_eq!(size_of::<BpfMapInfo>(), 88);
    assert_eq!(size_of::<BpfAttrGetId>(), 16);
    assert_eq!(size_of::<BpfAttrGetInfo>(), 16);
    assert_eq!(size_of::<BpfAttrLookup>(), 32);

    // Reject 0 CPUs
    assert!(matches!(
        aggregate_per_cpu_drops(&[], 0, 1),
        Err(SysError::InvalidCpuSpec(_))
    ));

    // Reject wrong slot count (must be 32)
    let bad_slots = vec![vec![0u64; 4]; 16];
    assert!(matches!(
        aggregate_per_cpu_drops(&[(1, bad_slots)], 4, 1),
        Err(SysError::InvalidPerCpuData {
            expected_cpus: 32,
            got_len: 16
        })
    ));

    // Reject wrong per-CPU vector length
    let mut bad_cpus = vec![vec![0u64; 4]; 32];
    bad_cpus[9] = vec![1, 2];
    assert!(matches!(
        aggregate_per_cpu_drops(&[(1, bad_cpus)], 4, 1),
        Err(SysError::InvalidPerCpuData {
            expected_cpus: 4,
            got_len: 2
        })
    ));

    // Verify embedded NUL truncation in fixed 64-byte ABI Name
    let mut raw = [b'z'; 64];
    raw[..6].copy_from_slice(b"mch_01");
    raw[6] = 0;
    assert_eq!(c_name_to_string(&raw), "mch_01");
}

#[test]
fn hmac_beacon_rejects_clock_skew_replay_across_entire_validity_window() {
    let auth = HmacBeaconAuth::new(b"clock-skew-replay-guard-key-32b!").unwrap();
    let ev = sample_beacon();
    let base_ts = 1_800_000_000_000u64;
    let skew_ms = DEFAULT_MAX_CLOCK_SKEW_MS; // 60_000ms

    // Frame timestamp skewed +50s ahead of verifier clock (still within +-60s skew window).
    let frame_ts = base_ts + 50_000;
    let frame = auth.sign(&ev, frame_ts).expect("sign future-skewed frame");

    // 1. Accepted on first delivery at base_ts.
    assert_eq!(auth.verify(&frame, base_ts, skew_ms).unwrap(), ev);

    // 2. Also insert a past-skewed frame to exercise out-of-order ReplayCache expiry heap.
    let past_frame = auth.sign(&ev, base_ts - 40_000).expect("sign past frame");
    assert_eq!(auth.verify(&past_frame, base_ts, skew_ms).unwrap(), ev);

    // 3. At base_ts + 65_000 (past old 60s TTL, still within frame_ts + 60s), replay MUST fail!
    assert!(matches!(
        auth.verify(&frame, base_ts + 65_000, skew_ms),
        Err(SysError::ReplayDetected)
    ));

    // 4. At the exact final millisecond of the skew window (frame_ts + 60_000 = base_ts + 110_000),
    // replay MUST STILL be rejected by ReplayCache!
    assert!(matches!(
        auth.verify(&frame, frame_ts + (skew_ms as u64), skew_ms),
        Err(SysError::ReplayDetected)
    ));

    // 5. One millisecond past the skew window, timestamp check rejects it cleanly.
    assert!(matches!(
        auth.verify(&frame, frame_ts + (skew_ms as u64) + 1, skew_ms),
        Err(SysError::TimestampOutOfWindow { .. })
    ));
}

#[test]
fn hmac_beacon_enforces_32_byte_minimum_key_and_csprng_nonces() {
    assert_eq!(MIN_HMAC_SECRET_BYTES, 32);
    assert!(HmacBeaconAuth::new(b"".as_slice()).is_err());
    assert!(HmacBeaconAuth::new(b"x".as_slice()).is_err());
    assert!(HmacBeaconAuth::new(vec![b'k'; 31]).is_err());

    let auth = HmacBeaconAuth::new(vec![b'k'; 32]).expect("32-byte key must be accepted");
    let _auth64 = HmacBeaconAuth::new(vec![b'k'; 64]).expect("64-byte key must be accepted");

    let ev = sample_beacon();
    let mut nonces = std::collections::HashSet::new();
    for i in 0..64u64 {
        let frame = auth.sign(&ev, 1_800_000_000_000 + i).expect("sign");
        assert_eq!(frame.nonce.len(), 32, "16-byte CSPRNG nonce encodes to 32 hex chars");
        assert!(frame.nonce.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(nonces.insert(frame.nonce), "CSPRNG nonces must be unique");
    }
}

#[tokio::test]
async fn loopback_beacon_server_rejects_non_loopback_bind_addresses() {
    let auth = HmacBeaconAuth::new(b"loopback-bind-guard-key-32-byte!").unwrap();

    for non_loopback in ["0.0.0.0:0", "192.0.2.10:9481", "[::]:0"] {
        let addr: SocketAddr = non_loopback.parse().unwrap();
        let err = match LoopbackBeaconServer::bind(addr, auth.clone(), DEFAULT_MAX_CLOCK_SKEW_MS)
            .await
        {
            Ok(_) => panic!("non-loopback bind {non_loopback} must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, SysError::Io { .. }),
            "expected SysError::Io for non-loopback bind {non_loopback}, got {err:?}"
        );
    }

    let (srv, _rx) = LoopbackBeaconServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        auth,
        DEFAULT_MAX_CLOCK_SKEW_MS,
    )
    .await
    .expect("127.0.0.1 loopback bind must succeed");
    assert!(srv.local_addr().ip().is_loopback());
    srv.shutdown();
}

#[tokio::test]
async fn peer_uid_policy_enforces_refresh_cooldown_and_async_spawn_blocking() {
    let user_created = Arc::new(AtomicBool::new(false));
    let lookups = Arc::new(AtomicUsize::new(0));
    let created_flag = Arc::clone(&user_created);
    let lookup_count = Arc::clone(&lookups);

    let policy = PeerUidPolicy::from_uids([0])
        .with_usernames(["virtax-sluice-hostd"])
        .with_refresh_cooldown(Duration::from_millis(120))
        .with_resolver(move |name| {
            lookup_count.fetch_add(1, Ordering::SeqCst);
            if name == "virtax-sluice-hostd" && created_flag.load(Ordering::Acquire) {
                Some(998)
            } else {
                None
            }
        });

    let baseline_lookups = lookups.load(Ordering::SeqCst);

    // Rapid unauthorized misses inside the cooldown window must trigger at most 1 refresh.
    for _ in 0..10 {
        assert!(policy.verify_async(12345).await.is_err());
    }
    assert_eq!(
        lookups.load(Ordering::SeqCst),
        baseline_lookups + 1,
        "cooldown must rate-limit miss-triggered getpwnam_r refreshes"
    );

    // Wait for cooldown to expire, then verify newly created account resolves via spawn_blocking.
    user_created.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        policy.verify_async(998).await.is_ok(),
        "post-cooldown async verify must resolve newly created UID"
    );
}

#[test]
fn collect_region_pages_enforces_max_region_pages_cap() {
    assert_eq!(MAX_REGION_PAGES, 1024);

    // Normal 2-page pagination succeeds.
    let mut calls = 0usize;
    let ok = collect_region_pages(|from, page| {
        calls += 1;
        if from == 0 {
            page[0].size = 4096;
            page[1].size = 8192;
            Ok((2, 3))
        } else {
            page[0].size = 16384;
            Ok((1, 3))
        }
    })
    .expect("bounded 2-page snapshot succeeds");
    assert_eq!(calls, 2);
    assert_eq!(ok.len(), 3);

    // Anomalous kernel response where `total` keeps growing terminates at MAX_REGION_PAGES.
    let mut rogue_calls = 0usize;
    let err = collect_region_pages(|from, _page| {
        rogue_calls += 1;
        Ok((1, from.saturating_add(100)))
    })
    .expect_err("unbounded pagination must fail closed at MAX_REGION_PAGES");
    assert_eq!(rogue_calls, MAX_REGION_PAGES);
    assert!(matches!(
        err,
        SysError::IoctlFailed {
            name: "VIRTAX_CONTROL_REGIONS",
            ..
        }
    ));
}
