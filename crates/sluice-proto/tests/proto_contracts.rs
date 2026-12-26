use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use prost::Message as _;
use serde_json::json;
use sluice_proto::pb::sluice::probe::{QuiesceReply, QuiesceRequest, StatusReply};
use sluice_proto::pb::virtax::cluster::Placed;
use sluice_proto::pb::virtax::control::machine::CreateRequest;
use sluice_proto::pb::virtax::machine::{FromPoint, Start, start};
use sluice_proto::{
    BeaconEvent, CowRegionEntry, CowSnapshot, DrainPolicy, DropsSnapshot, EgressPolicy, EgressRule,
    MatchRule, PROOF_SCHEMA_VERSION, ProbeKind, ProbeSpec, ProofCheck, ProofEnvironment,
    ProofReport, ReadyBeaconRequest, ReceiptEvent, ReceiptEventKind, ReplicaPhase, ScalePolicy,
    ServiceSpec, SloPolicy, SpecError, TransportMode, UpstreamProtocol, VIRTAX_DROPS_SLOTS,
};

fn sample_service_spec() -> ServiceSpec {
    ServiceSpec {
        name: "payments-grpc".to_owned(),
        match_rule: MatchRule::Host {
            host: "payments.internal".to_owned(),
        },
        protocol: UpstreamProtocol::H2cGrpc,
        app_port: 50051,
        network_id: "net_01abc".to_owned(),
        egress_mode: EgressPolicy::None,
        health_probe: ProbeSpec {
            probe: ProbeKind::Grpc {
                service: "sluice.probe.Probe".to_owned(),
            },
            interval_ms: 1000,
            timeout_ms: 500,
        },
        drain: DrainPolicy::default(),
        scale: ScalePolicy::default(),
        canary_slo: SloPolicy::default(),
        max_retained_points: 3,
        transport: TransportMode::DirectOverlay,
    }
}

#[test]
fn service_spec_json_and_toml_round_trip_and_validate() {
    let spec = sample_service_spec();
    spec.validate().expect("valid spec must pass validation");

    let json_text = serde_json::to_string_pretty(&spec).expect("serialize json");
    let from_json: ServiceSpec = serde_json::from_str(&json_text).expect("deserialize json");
    assert_eq!(from_json, spec);

    let toml_text = toml::to_string(&spec).expect("serialize toml");
    let from_toml: ServiceSpec = toml::from_str(&toml_text).expect("deserialize toml");
    assert_eq!(from_toml, spec);
}

#[test]
fn service_spec_rejects_removed_mirror_field() {
    let mut val = serde_json::to_value(sample_service_spec()).expect("to_value");
    val.as_object_mut()
        .expect("object")
        .insert("mirror".to_owned(), json!({"percent": 10}));

    let err = serde_json::from_value::<ServiceSpec>(val)
        .expect_err("mirror field must be rejected by schema");
    assert!(
        err.to_string().contains("mirror"),
        "expected unknown-field error mentioning mirror, got: {err}"
    );
}

#[test]
fn service_spec_validation_enforces_invariants() {
    let mut bad = sample_service_spec();
    bad.name.clear();
    assert_eq!(bad.validate(), Err(SpecError::EmptyName));

    let mut bad = sample_service_spec();
    bad.app_port = 0;
    assert_eq!(bad.validate(), Err(SpecError::ZeroAppPort));

    let mut bad = sample_service_spec();
    bad.scale.min_replicas = 4;
    bad.scale.max_replicas = 2;
    assert_eq!(
        bad.validate(),
        Err(SpecError::InvalidReplicaBounds { min: 4, max: 2 })
    );

    let mut bad = sample_service_spec();
    bad.max_retained_points = 4;
    assert_eq!(bad.validate(), Err(SpecError::InvalidRetainedPoints(4)));

    let mut bad = sample_service_spec();
    bad.canary_slo.max_5xx_ratio = 1.5;
    assert_eq!(bad.validate(), Err(SpecError::InvalidErrorRatio));

    // EgressRule port ranges: 0..=0 (all ports) and valid 1..=65535 ranges pass;
    // partial-zero and inverted ranges must be rejected.
    let mut valid_egress = sample_service_spec();
    valid_egress.egress_mode = EgressPolicy::Rules {
        rules: vec![
            EgressRule {
                cidr: "10.0.0.0/8".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 0,
                port_end: 0,
                allow: true,
            },
            EgressRule {
                cidr: "1.1.1.1/32".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            },
            EgressRule {
                cidr: "10.64.0.0/16".to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 8000,
                port_end: 8080,
                allow: true,
            },
        ],
    };
    valid_egress
        .validate()
        .expect("0..=0 and 1..=65535 ranges must pass");

    for (port_start, port_end) in [(0, 443), (443, 0), (8080, 8000)] {
        let mut bad = sample_service_spec();
        bad.egress_mode = EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: "10.0.0.0/8".to_owned(),
                protocol: "tcp".to_owned(),
                port_start,
                port_end,
                allow: true,
            }],
        };
        assert_eq!(
            bad.validate(),
            Err(SpecError::InvalidEgressPortRange {
                port_start,
                port_end
            })
        );
    }
}

#[test]
fn replica_phase_u8_and_serde_round_trip() {
    let all = [
        (ReplicaPhase::Warming, 0u8, false),
        (ReplicaPhase::Healthy, 1u8, true),
        (ReplicaPhase::Draining, 2u8, false),
        (ReplicaPhase::Quiesced, 3u8, false),
        (ReplicaPhase::Hibernated, 4u8, false),
        (ReplicaPhase::Faulted, 5u8, false),
    ];
    for (phase, code, accepts) in all {
        assert_eq!(phase.as_u8(), code);
        assert_eq!(ReplicaPhase::from_u8(code), Some(phase));
        assert_eq!(phase.accepts_new_traffic(), accepts);
        let serialized = serde_json::to_string(&phase).expect("serialize");
        let parsed: ReplicaPhase = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(parsed, phase);
    }
    assert_eq!(ReplicaPhase::from_u8(6), None);
    assert_eq!(ReplicaPhase::from_u8(255), None);
}

#[test]
fn beacon_receipt_cow_drops_and_proof_report_round_trip() {
    let req = ReadyBeaconRequest {
        claimed_machine: "mch_01abc".to_owned(),
        restored_seq: 2,
        restored_why: "point".to_owned(),
        app_port: 8080,
        app_ready: true,
    };
    let req_round: ReadyBeaconRequest =
        serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
    assert_eq!(req_round, req);

    let beacon = BeaconEvent {
        machine_id: "mch_01abc".to_owned(),
        overlay_ip: Ipv4Addr::new(10, 64, 0, 12),
        app_port: 8080,
        app_ready: true,
        restored_seq: 2,
        restored_why: "point".to_owned(),
        labels: BTreeMap::from([("sluice.service".to_owned(), "payments-grpc".to_owned())]),
        verified_at_ns: 1_798_185_600_000_000_000,
    };
    let beacon_round: BeaconEvent =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(beacon_round, beacon);

    let cow = CowSnapshot {
        abi_version: 2,
        captured_at_ms: 1_798_185_601_000,
        in_memory_bytes: 128 * 1024 * 1024,
        put_away_bytes: 0,
        room_bytes: 1024 * 1024 * 1024,
        layers: 4,
        regions_total: 2,
        regions: vec![
            CowRegionEntry {
                region: "reg_1".to_owned(),
                own_layer: "lyr_1".to_owned(),
                memory: "virtax-mch_01abc".to_owned(),
                machine_id: Some("mch_01abc".to_owned()),
                size_bytes: 64 * 1024 * 1024,
                held_bytes: 8 * 1024 * 1024,
                away_bytes: 0,
                taken: true,
                mapped: true,
            },
            CowRegionEntry {
                region: "reg_2".to_owned(),
                own_layer: "lyr_2".to_owned(),
                memory: "virtax-mch_02def".to_owned(),
                machine_id: Some("mch_02def".to_owned()),
                size_bytes: 64 * 1024 * 1024,
                held_bytes: 8 * 1024 * 1024,
                away_bytes: 0,
                taken: true,
                mapped: true,
            },
        ],
    };
    let ids = ["mch_01abc", "mch_02def"];
    assert_eq!(cow.logical_bytes_for_machines(&ids), 128 * 1024 * 1024);
    assert_eq!(cow.private_held_bytes_for_machines(&ids), 16 * 1024 * 1024);
    assert!((cow.shared_ratio_for_machines(&ids) - 0.875).abs() < 1e-9);

    let baseline_cow = CowSnapshot {
        abi_version: 2,
        captured_at_ms: 1_798_185_600_000,
        in_memory_bytes: 32 * 1024 * 1024,
        put_away_bytes: 0,
        room_bytes: 1024 * 1024 * 1024,
        layers: 1,
        regions_total: 0,
        regions: vec![],
    };
    let delta = cow.physical_delta_since(&baseline_cow, &ids, Some(80 * 1024 * 1024));
    assert_eq!(delta.in_memory_delta_bytes, 96 * 1024 * 1024);
    assert_eq!(delta.private_held_bytes, 16 * 1024 * 1024);
    assert_eq!(delta.machine_count, 2);
    // 2 cold VMs = 160 MiB; actual physical growth = 96 MiB -> 40% physical CoW savings.
    assert!((delta.physical_savings_ratio.unwrap() - 0.4).abs() < 1e-9);

    let mut before_slots = [0u64; VIRTAX_DROPS_SLOTS];
    before_slots[9] = 3;
    before_slots[19] = 1;
    let before = DropsSnapshot {
        captured_at_ms: 1_798_185_600_000,
        num_possible_cpus: 4,
        map_ids: vec![42],
        slots: before_slots,
        by_reason: BTreeMap::from([("egress".to_owned(), 3), ("node".to_owned(), 1)]),
    };

    let mut after_slots = before_slots;
    after_slots[9] = 8;
    after_slots[4] = 2;
    let after = DropsSnapshot {
        captured_at_ms: 1_798_185_605_000,
        num_possible_cpus: 4,
        map_ids: vec![42],
        slots: after_slots,
        by_reason: BTreeMap::from([
            ("egress".to_owned(), 8),
            ("node".to_owned(), 1),
            ("spoofed".to_owned(), 2),
        ]),
    };

    assert_eq!(after.egress_drops(), 8);
    assert_eq!(after.node_drops(), 1);
    let delta = after.delta_since(&before);
    assert_eq!(delta.egress, 5);
    assert_eq!(delta.node, 0);
    assert_eq!(delta.spoofed, 2);

    let event = ReceiptEvent {
        seq: 1,
        timestamp_ms: 1_798_185_605_000,
        service: "payments-grpc".to_owned(),
        kind: ReceiptEventKind::BeaconVerified,
        machine_id: Some("mch_01abc".to_owned()),
        revision_id: Some("rev_v2".to_owned()),
        detail: json!({"restored_seq": 2}),
    };

    let report = ProofReport {
        schema_version: PROOF_SCHEMA_VERSION.to_owned(),
        suite: "P2".to_owned(),
        passed: true,
        generated_at_rfc3339: "2026-12-25T15:00:00Z".to_owned(),
        environment: ProofEnvironment {
            virtax_version: "0.1.20".to_owned(),
            kernel_release: "7.0.0-1024-azure".to_owned(),
            cpu_count: 4,
            memory_bytes: 16 * 1024 * 1024 * 1024,
            commit_sha: "deadbeef".to_owned(),
            gha_run_id: Some("123456".to_owned()),
        },
        summary: BTreeMap::from([("shared_ratio".to_owned(), json!(0.875))]),
        checks: vec![ProofCheck {
            name: "cow_shared_ratio".to_owned(),
            passed: true,
            observed: json!(0.875),
            expected: json!(">= 0.70"),
            notes: None,
        }],
        cow_snapshots: vec![cow],
        drops_snapshots: vec![before, after],
        events: vec![event],
    };

    let report_json = serde_json::to_string_pretty(&report).expect("serialize report");
    let parsed: ProofReport = serde_json::from_str(&report_json).expect("deserialize report");
    assert_eq!(parsed, report);
}

#[test]
fn vendored_and_sluice_proto_messages_encode_decode_round_trip() {
    let probe = StatusReply {
        machine_id: "mch_01abc".to_owned(),
        restored_seq: 7,
        restored_why: "point".to_owned(),
        app_listening: true,
        hook_count: 3,
    };
    let bytes = probe.encode_to_vec();
    let decoded = StatusReply::decode(bytes.as_slice()).expect("decode StatusReply");
    assert_eq!(decoded, probe);

    let quiesce_req = QuiesceRequest { timeout_ms: 2500 };
    assert_eq!(
        QuiesceRequest::decode(quiesce_req.encode_to_vec().as_slice()).unwrap(),
        quiesce_req
    );
    let quiesce_rep = QuiesceReply {
        ready_for_capture: true,
    };
    assert_eq!(
        QuiesceReply::decode(quiesce_rep.encode_to_vec().as_slice()).unwrap(),
        quiesce_rep
    );

    let create = CreateRequest {
        start: Some(Start {
            from: Some(start::From::Point(FromPoint {
                point: "pnt_01xyz".to_owned(),
                disk: "dsk_01bank".to_owned(),
            })),
        }),
        described: None,
        devices: vec![],
        on: Some("worker-0".to_owned()),
    };
    let decoded_create =
        CreateRequest::decode(create.encode_to_vec().as_slice()).expect("decode CreateRequest");
    assert_eq!(decoded_create, create);

    let placed = Placed {
        id: "mch_01abc".to_owned(),
        name: "payments-v2".to_owned(),
        ..Default::default()
    };
    let decoded_placed = Placed::decode(placed.encode_to_vec().as_slice()).expect("decode Placed");
    assert_eq!(decoded_placed, placed);
}

#[test]
fn service_spec_validation_enforces_security_bounds_name_and_egress_strictness() {
    use sluice_proto::{
        MAX_CONCURRENT_FORKS_CAP, MAX_DISK_BANK_SIZE, MAX_HELD_REQUESTS_CAP, MAX_SCALE_REPLICAS,
        MAX_SERVICE_NAME_LEN,
    };

    // Valid name boundaries: 1 char, 63 chars, mixed [a-zA-Z0-9._-].
    for valid_name in [
        "a".to_owned(),
        "Svc_01.prod-eu".to_owned(),
        "a".repeat(MAX_SERVICE_NAME_LEN),
    ] {
        let mut spec = sample_service_spec();
        spec.name = valid_name;
        spec.validate().expect("valid service name must pass");
    }

    // Invalid names: >63 chars, bad leading char, path traversal, whitespace, non-ASCII.
    for bad_name in [
        "a".repeat(MAX_SERVICE_NAME_LEN + 1),
        "-leading-dash".to_owned(),
        ".leading-dot".to_owned(),
        "_leading-underscore".to_owned(),
        "../escape".to_owned(),
        "svc/path".to_owned(),
        "svc space".to_owned(),
        "svc\nnewline".to_owned(),
        "svc-café".to_owned(),
    ] {
        let mut spec = sample_service_spec();
        spec.name = bad_name.clone();
        assert_eq!(spec.validate(), Err(SpecError::InvalidName(bad_name)));
    }

    // Scale policy upper caps (exact boundary passes, +1 and MAX fail).
    let mut at_cap = sample_service_spec();
    at_cap.scale.max_replicas = MAX_SCALE_REPLICAS;
    at_cap.scale.disk_bank_size = MAX_DISK_BANK_SIZE;
    at_cap.scale.max_held_requests = MAX_HELD_REQUESTS_CAP;
    at_cap.scale.max_concurrent_forks = MAX_CONCURRENT_FORKS_CAP;
    at_cap.validate().expect("exact caps must pass");

    let mut bad = sample_service_spec();
    bad.scale.max_replicas = MAX_SCALE_REPLICAS + 1;
    assert_eq!(
        bad.validate(),
        Err(SpecError::MaxReplicasExceeded {
            max_replicas: MAX_SCALE_REPLICAS + 1,
            limit: MAX_SCALE_REPLICAS,
        })
    );

    let mut bad = sample_service_spec();
    bad.scale.disk_bank_size = MAX_DISK_BANK_SIZE + 1;
    assert_eq!(
        bad.validate(),
        Err(SpecError::DiskBankSizeExceeded {
            disk_bank_size: MAX_DISK_BANK_SIZE + 1,
            limit: MAX_DISK_BANK_SIZE,
        })
    );

    let mut bad = sample_service_spec();
    bad.scale.max_held_requests = MAX_HELD_REQUESTS_CAP + 1;
    assert_eq!(
        bad.validate(),
        Err(SpecError::MaxHeldRequestsExceeded {
            max_held_requests: MAX_HELD_REQUESTS_CAP + 1,
            limit: MAX_HELD_REQUESTS_CAP,
        })
    );

    let mut bad = sample_service_spec();
    bad.scale.max_concurrent_forks = MAX_CONCURRENT_FORKS_CAP + 1;
    assert_eq!(
        bad.validate(),
        Err(SpecError::MaxConcurrentForksExceeded {
            max_concurrent_forks: MAX_CONCURRENT_FORKS_CAP + 1,
            limit: MAX_CONCURRENT_FORKS_CAP,
        })
    );

    // SEC-08: EgressPolicy::Rules([]) must be rejected (use EgressPolicy::None for deny-all).
    let mut bad = sample_service_spec();
    bad.egress_mode = EgressPolicy::Rules { rules: vec![] };
    assert_eq!(bad.validate(), Err(SpecError::EmptyEgressRules));

    // SEC-08: Allowed protocols ("" | "any" | "tcp" | "udp" | "icmp") + IPv4/IPv6 CIDRs pass.
    for (cidr, protocol) in [
        ("0.0.0.0/0", ""),
        ("10.0.0.0/8", "any"),
        ("192.168.1.1/32", "tcp"),
        ("172.16.0.0/12", "TCP"),
        ("2001:db8::/32", "udp"),
        ("::1/128", "icmp"),
        ("::/0", "ANY"),
    ] {
        let mut ok_spec = sample_service_spec();
        ok_spec.egress_mode = EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: cidr.to_owned(),
                protocol: protocol.to_owned(),
                port_start: 0,
                port_end: 0,
                allow: true,
            }],
        };
        ok_spec
            .validate()
            .unwrap_or_else(|e| panic!("cidr={cidr:?} proto={protocol:?} should pass: {e}"));
    }

    // SEC-08: Unknown or whitespace-padded protocol strings must be rejected.
    for bad_proto in ["tcp ", " tcp", "http", "https", "sctp", "all", "*"] {
        let mut bad = sample_service_spec();
        bad.egress_mode = EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: "10.0.0.0/8".to_owned(),
                protocol: bad_proto.to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            }],
        };
        assert_eq!(
            bad.validate(),
            Err(SpecError::InvalidEgressProtocol(bad_proto.to_owned()))
        );
    }

    // SEC-08: Invalid CIDRs must be rejected.
    for bad_cidr in [
        "",
        "10.0.0.1",
        "10.0.0.0/",
        "10.0.0.0/33",
        "10.0.0.0/08",
        "10.0.0.0/+8",
        "10.0.0.0/-1",
        "10.0.0.0/8/16",
        " 10.0.0.0/8",
        "10.0.0.0/8 ",
        "::1/129",
        "not-an-ip/24",
    ] {
        let mut bad = sample_service_spec();
        bad.egress_mode = EgressPolicy::Rules {
            rules: vec![EgressRule {
                cidr: bad_cidr.to_owned(),
                protocol: "tcp".to_owned(),
                port_start: 443,
                port_end: 443,
                allow: true,
            }],
        };
        assert_eq!(
            bad.validate(),
            Err(SpecError::InvalidEgressCidr(bad_cidr.to_owned()))
        );
    }
}

#[test]
fn example_manifests_and_batch_cutover_payload_validate() {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::Path;

    use serde::Deserialize;
    use sluice_proto::is_valid_service_name;

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BatchCutoverItemContract {
        service: String,
        to_revision: String,
        #[serde(default)]
        replicas: Option<u32>,
        #[serde(default)]
        image: Option<String>,
        #[serde(default)]
        registry_credential: Option<String>,
        #[serde(default)]
        disk_id: Option<String>,
        #[serde(default)]
        point_id: Option<String>,
        #[serde(default = "default_true_contract")]
        stop_old: bool,
        #[serde(default)]
        command: Vec<String>,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        guest_service: Option<String>,
    }

    const fn default_true_contract() -> bool {
        true
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BatchCutoverPayloadContract {
        items: Vec<BatchCutoverItemContract>,
        #[serde(default)]
        max_concurrency: Option<usize>,
    }

    let examples_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    assert!(
        examples_dir.is_dir(),
        "examples directory must exist at {}",
        examples_dir.display()
    );

    let mut toml_files = Vec::new();
    for entry in fs::read_dir(&examples_dir).expect("read examples dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("toml") {
            toml_files.push(path);
        }
    }
    toml_files.sort();
    assert!(
        toml_files.len() >= 3,
        "expected at least 3 example TOML manifests, found {}",
        toml_files.len()
    );

    let mut parsed_specs = BTreeMap::new();
    let mut parsed_filenames = BTreeSet::new();
    for path in &toml_files {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("utf-8 filename")
            .to_owned();
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let spec: ServiceSpec = toml::from_str(&raw)
            .unwrap_or_else(|e| panic!("failed to parse {} as ServiceSpec: {e}", path.display()));
        spec.validate()
            .unwrap_or_else(|e| panic!("{} failed ServiceSpec::validate(): {e}", path.display()));
        parsed_filenames.insert(filename);
        parsed_specs.insert(spec.name.clone(), spec);
    }

    for expected in [
        "payments-grpc.toml",
        "nginx-blue-green.toml",
        "zero-egress-api.toml",
    ] {
        assert!(
            parsed_filenames.contains(expected),
            "missing required example manifest examples/{expected}"
        );
    }

    let payments = parsed_specs
        .get("payments-grpc")
        .expect("payments-grpc spec");
    assert_eq!(payments.protocol, UpstreamProtocol::H2cGrpc);
    assert_eq!(payments.egress_mode, EgressPolicy::None);
    assert!(payments.scale.disk_bank_size > 0);
    assert!(payments.canary_slo.auto_rollback);

    let nginx = parsed_specs
        .get("nginx-blue-green")
        .expect("nginx-blue-green spec");
    assert_eq!(nginx.egress_mode, EgressPolicy::None);
    assert_eq!(nginx.app_port, 80);

    let zero_egress = parsed_specs
        .get("zero-egress-api")
        .expect("zero-egress-api spec");
    assert!(matches!(zero_egress.egress_mode, EgressPolicy::Rules { .. }));
    assert_eq!(zero_egress.scale.min_replicas, 0);
    assert!(zero_egress.scale.idle_hibernate_after_s > 0);
    assert!(zero_egress.scale.max_held_requests > 0);

    let batch_path = examples_dir.join("batch-cutover.json");
    let batch_raw = fs::read_to_string(&batch_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", batch_path.display()));
    let batch: BatchCutoverPayloadContract = serde_json::from_str(&batch_raw)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", batch_path.display()));

    assert!(
        !batch.items.is_empty() && batch.items.len() <= 64,
        "batch-cutover.json items count must be in 1..=64"
    );
    if let Some(conc) = batch.max_concurrency {
        assert!(
            (1..=32).contains(&conc),
            "batch-cutover.json max_concurrency must be in 1..=32 (got {conc})"
        );
    }

    let mut seen_services = BTreeSet::new();
    for item in &batch.items {
        assert!(
            is_valid_service_name(&item.service),
            "invalid service name {:?} in batch-cutover.json",
            item.service
        );
        assert!(
            seen_services.insert(item.service.clone()),
            "duplicate service {:?} in batch-cutover.json",
            item.service
        );
        assert!(
            !item.to_revision.trim().is_empty(),
            "empty to_revision for service {:?} in batch-cutover.json",
            item.service
        );
        let spec = parsed_specs.get(&item.service).unwrap_or_else(|| {
            panic!(
                "batch-cutover.json references service {:?} without a matching examples/*.toml",
                item.service
            )
        });
        if let Some(replicas) = item.replicas {
            assert!(
                replicas >= 1 && replicas <= spec.scale.max_replicas,
                "batch-cutover.json replicas ({replicas}) for {:?} outside 1..={}",
                item.service,
                spec.scale.max_replicas
            );
        }
        // Touch optional fields so deny_unknown_fields schema stays exercised without dead_code warnings.
        let _ = (
            &item.image,
            &item.registry_credential,
            &item.disk_id,
            &item.point_id,
            item.stop_old,
            &item.command,
            &item.args,
            &item.guest_service,
        );
    }
}
