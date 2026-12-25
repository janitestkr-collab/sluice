use std::collections::BTreeMap;
use std::mem::{align_of, size_of};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sluice_proto::BeaconEvent;
use sluice_sys::SysError;
use sluice_sys::abi::{
    ABI_VERSION, Held, Holds, IOCTL_HELD, IOCTL_REGIONS, Layer, Listed, Open, Pages, Region,
    Regions, Release, Runs, Take, Written, build_cow_snapshot, c_name_to_string,
    extract_machine_id, name_from_str, parse_abi_version,
};
use sluice_sys::beacon::{
    DEFAULT_MAX_CLOCK_SKEW_MS, HmacBeaconAuth, LoopbackBeaconServer, PeerUidPolicy,
    send_loopback_beacon,
};
use sluice_sys::ebpf::{
    BPF_MAP_TYPE_PERCPU_ARRAY, BpfAttrGetId, BpfAttrGetInfo, BpfAttrLookup, BpfMapInfo,
    VIRTAX_DROPS_MAP_NAME, VIRTAX_DROPS_MAX_ENTRIES, aggregate_per_cpu_drops,
    is_virtax_drops_map_info, parse_cpu_range_list, reason,
};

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
    let listed = vec![
        Listed {
            region: name_from_str("reg_a"),
            own: name_from_str("lyr_a"),
            memory: name_from_str("virtax-mch_01a"),
            size: 64 * 1024 * 1024,
            held: 12 * 1024 * 1024,
            away: 0,
            taken: 1,
            mapped: 1,
        },
        Listed {
            region: name_from_str("reg_b"),
            own: name_from_str("lyr_b"),
            memory: name_from_str("virtax-mch_02b"),
            size: 64 * 1024 * 1024,
            held: 12 * 1024 * 1024,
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
    assert_eq!(snap.regions[1].machine_id.as_deref(), Some("mch_02b"));
    assert!((snap.shared_ratio_for_machines(&["mch_01a", "mch_02b"]) - 0.8125).abs() < 1e-9);
}

#[test]
fn cpu_range_list_and_virtax_drops_per_cpu_aggregation() {
    assert_eq!(parse_cpu_range_list("0\n").unwrap(), 1);
    assert_eq!(parse_cpu_range_list("0-3\n").unwrap(), 4);
    assert_eq!(parse_cpu_range_list("0-1,4-7").unwrap(), 6);
    assert_eq!(parse_cpu_range_list("0,2,5-6").unwrap(), 4);
    assert!(parse_cpu_range_list("").is_err());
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
