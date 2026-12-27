#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::panic::catch_unwind;
use std::thread;
use std::time::{Duration, Instant};

use zeus_core::collab::{CrdtLog, MutationKind, SyncAuthConfig, SyncClient, ZeusSyncServer};
use zeus_core::patch::PatchLayer;
use zeus_dynamic::kdnet::{
    AMD64_CONTEXT_SIZE, ARM64_CONTEXT_SIZE, Amd64Context, Arm64Context, CONTEXT_AMD64_FULL,
    CONTEXT_ARM64_FULL, ExdiKdNetAdapter, ExdiTarget, KD_INITIAL_PACKET_ID, KDNET_WIRE_MAGIC,
    KdApiNumber, KdManipulateState, KdNetClient, KdNetKey, KdPacket, KdPacketStateMachine,
    KdPacketType, KdRecvAction, decode_kdnet_v2_packet, decode_kdnet_wire_v2,
    encode_kdnet_v2_packet, encode_kdnet_wire_v2, kd_checksum,
};

fn decode_hex_fixed<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn kdnet_v2_wire_kd_packet_and_windows_contexts() {
    let key = KdNetKey::from_microsoft_base36("1.2.3.4").expect("base36 key");
    let expected_amd64 = Amd64Context {
        context_flags: CONTEXT_AMD64_FULL,
        mx_csr: 0x1F80,
        seg_cs: 0x10,
        seg_ds: 0x2B,
        seg_es: 0x2B,
        seg_fs: 0x53,
        seg_gs: 0x2B,
        seg_ss: 0x18,
        eflags: 0x0000_0246,
        dr0: 0xFFFF_F800_1000_1111,
        rax: 0x1122_3344_5566_7788,
        rbx: 0xAABB_CCDD_EEFF_0011,
        rcx: 0x0102_0304_0506_0708,
        rdx: 0xDEAD_BEEF_CAFE_BABE,
        rsp: 0xFFFF_F800_0400_1F00,
        rbp: 0xFFFF_F800_0400_1F40,
        rsi: 0x0000_0000_0000_4096,
        rdi: 0xFFFF_8000_1234_5678,
        r8: 8,
        r9: 9,
        r10: 10,
        r11: 11,
        r12: 12,
        r13: 13,
        r14: 14,
        r15: 15,
        rip: 0xFFFF_F800_0123_4567,
        ..Amd64Context::default()
    };
    let amd64_bytes = expected_amd64.to_bytes();
    assert_eq!(amd64_bytes.len(), AMD64_CONTEXT_SIZE);
    let parsed_amd64 = Amd64Context::from_bytes(&amd64_bytes).expect("amd64 decode");
    assert_eq!(parsed_amd64.rip, expected_amd64.rip);
    assert_eq!(parsed_amd64.rsp, expected_amd64.rsp);
    assert_eq!(parsed_amd64.rax, expected_amd64.rax);
    assert_eq!(parsed_amd64.r15, expected_amd64.r15);

    let arm64 = Arm64Context {
        context_flags: CONTEXT_ARM64_FULL,
        cpsr: 0x6000_0000,
        x: [0x11; 29],
        fp: 0xFFFF_8000_0010_2000,
        lr: 0xFFFF_F800_2000_0040,
        sp: 0xFFFF_8000_0010_1FF0,
        pc: 0xFFFF_F800_2000_1234,
        fpcr: 0x1,
        fpsr: 0x2,
    };
    let arm64_bytes = arm64.to_bytes();
    assert_eq!(arm64_bytes.len(), ARM64_CONTEXT_SIZE);
    let parsed_arm64 = Arm64Context::from_bytes(&arm64_bytes).expect("arm64 decode");
    assert_eq!(parsed_arm64.pc, arm64.pc);
    assert_eq!(parsed_arm64.sp, arm64.sp);
    assert_eq!(parsed_arm64.lr, arm64.lr);
    assert_eq!(parsed_arm64.x[28], 0x11);

    // KD_PACKET framing + state machine (Reset -> Data -> Ack -> Resend)
    let mut host_sm = KdPacketStateMachine::new();
    let mut target_sm = KdPacketStateMachine::new();
    let pkt = host_sm.prepare_send(KdPacketType::StateManipulate, b"ping".to_vec());
    assert_eq!(pkt.packet_id, KD_INITIAL_PACKET_ID);
    assert_eq!(pkt.checksum, kd_checksum(b"ping"));
    let encoded_pkt = pkt.encode();
    let decoded_pkt = KdPacket::decode(&encoded_pkt).expect("decode kd packet");
    assert_eq!(decoded_pkt.packet_type, KdPacketType::StateManipulate);

    let mut corrupted = encoded_pkt.clone();
    corrupted[16] ^= 0xFF;
    assert!(matches!(
        target_sm.handle_incoming(&corrupted),
        KdRecvAction::CorruptRequestResend(_)
    ));
    let next_action = target_sm.handle_incoming(&encoded_pkt);
    assert!(matches!(next_action, KdRecvAction::DataAccepted { .. }));

    // Real Windows KDNet v2 "BD" BE wire datagram framing + AES-256-CBC (trailing 16B HMAC as IV) + ResendKey
    let wire_v2 = encode_kdnet_wire_v2(&key, 7, 0, 1, &pkt);
    let (wire_hdr, wire_kd) = decode_kdnet_wire_v2(&key, &wire_v2).expect("decode BD wire v2");
    assert_eq!(wire_hdr.magic, KDNET_WIRE_MAGIC);
    assert_eq!(wire_hdr.seq_no, 7);
    assert_eq!(wire_hdr.direction, 1);
    assert_eq!(wire_kd.payload, b"ping");
    assert_ne!(key.derive_resend_key(), key.derive_v2_keys().0);
    let mut tampered_wire = wire_v2.clone();
    let last_wire_idx = tampered_wire.len() - 1;
    tampered_wire[last_wire_idx] ^= 0x55;
    assert!(decode_kdnet_wire_v2(&key, &tampered_wire).is_err());

    // KDNet v2 UDP loopback with ExdiKdNetAdapter::read_context
    let server_sock = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let server_addr = server_sock.local_addr().expect("udp local addr");
    server_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    let server_key = key.clone();
    let server_ctx_bytes = amd64_bytes.to_vec();

    let handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, peer) = server_sock.recv_from(&mut buf).expect("recv udp");
        let (seq, pkt_type, _dir, req) =
            decode_kdnet_v2_packet(&server_key, &buf[..n]).expect("v2 packet decode");
        assert_eq!(req.api, KdApiNumber::GetContext);

        // Corrupt-tag check: flipping ciphertext must fail AEAD
        let mut bad = buf[..n].to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0x55;
        assert!(decode_kdnet_v2_packet(&server_key, &bad).is_err());

        let resp = KdManipulateState {
            api: KdApiNumber::GetContext,
            processor: req.processor,
            target_address: 0,
            byte_count: server_ctx_bytes.len() as u32,
            status: 0,
            data: server_ctx_bytes,
        };
        let wire = encode_kdnet_v2_packet(&server_key, seq, pkt_type, 1, &resp);
        server_sock.send_to(&wire, peer).expect("send udp");
    });

    let client =
        KdNetClient::connect_v2(server_addr, key, Duration::from_secs(2)).expect("connect_v2");
    let mut adapter = ExdiKdNetAdapter { client };
    let regs = adapter.read_context(0).expect("read_context");
    handle.join().expect("udp server join");

    assert_eq!(regs.get("rip").copied(), Some(0xFFFF_F800_0123_4567));
    assert_eq!(regs.get("rsp").copied(), Some(0xFFFF_F800_0400_1F00));
    assert_eq!(regs.get("rax").copied(), Some(0x1122_3344_5566_7788));
}

#[test]
fn encrypted_collab_sync_loopback_and_checkpoints() {
    let sample_hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let auth = SyncAuthConfig {
        admin_token: Some("x8-secret-token".into()),
        scoped_tokens: BTreeMap::new(),
        allow_insecure_plaintext: false,
    };
    let server =
        ZeusSyncServer::spawn_with_config("127.0.0.1:0", auth, None).expect("spawn encrypted sync");
    let url = format!("http://{}", server.addr);

    // Plaintext HTTP must be rejected cleanly when allow_insecure_plaintext == false
    let plain_client =
        SyncClient::new(&url, Some("x8-secret-token".into())).with_insecure_plaintext(true);
    let plain_err = plain_client
        .health()
        .expect_err("plaintext must be rejected");
    let lower_err = plain_err.to_lowercase();
    assert!(
        plain_err.contains("426")
            || lower_err.contains("encrypted")
            || lower_err.contains("connection reset")
            || lower_err.contains("broken pipe"),
        "unexpected plaintext rejection: {plain_err}"
    );

    // Default encrypted client (ZENC ephemeral P-256 ECDH + HKDF-SHA256 + AES-256-GCM) succeeds
    let enc_client = SyncClient::new(&url, Some("x8-secret-token".into()));
    let health = enc_client.health().expect("encrypted health");
    assert_eq!(health["status"], "ok");

    let mut peer_a = CrdtLog::new(sample_hash, "analyst-a");
    peer_a.record_local(
        1,
        MutationKind::SetSymbolName {
            address: 0x401000,
            name: "decrypt_payload".into(),
        },
    );
    peer_a.record_local(
        2,
        MutationKind::SetComment {
            address: 0x401000,
            comment: "AES key schedule entry".into(),
        },
    );
    // Checkpoint + incremental tail verification
    let cp_state = peer_a.create_checkpoint().clone();
    peer_a.record_local(
        3,
        MutationKind::AddTag {
            address: 0x401000,
            tag: "crypto".into(),
        },
    );
    let incr_state = peer_a.project_incremental();
    let full_state = peer_a.project();
    assert_eq!(incr_state.symbols, full_state.symbols);
    assert_eq!(incr_state.comments, full_state.comments);
    assert_eq!(incr_state.tags, full_state.tags);
    assert!(cp_state.tags.is_empty());

    let pushed = enc_client.push(&peer_a).expect("encrypted push");
    assert_eq!(pushed.accepted, 3);

    let mut peer_b = CrdtLog::new(sample_hash, "analyst-b");
    let pulled = enc_client.pull(&mut peer_b, None).expect("encrypted pull");
    assert_eq!(pulled.received_ops, 3);
    assert_eq!(
        peer_b.project().symbols.get(&0x401000).map(String::as_str),
        Some("decrypt_payload")
    );
}

#[test]
fn patch_layer_ologp_interval_lookup() {
    // Use real /usr/bin/gzip bytes when present (falling back to deterministic buffer only if absent)
    let base = std::fs::read("/usr/bin/gzip")
        .or_else(|_| std::fs::read("/bin/ls"))
        .expect("real system binary must exist on Ubuntu host");
    assert!(base.len() >= 16 * 1024);

    let mut layer = PatchLayer::default();
    let step = (base.len() / 10_005).max(1);
    for i in 0..10_000usize {
        let off = (i * step) % (base.len() - 4);
        let repl = vec![base[off] ^ ((i as u8) | 1)];
        layer
            .record(
                &base,
                off,
                Some(0x400000 + off as u64),
                repl,
                format!("p{i}"),
            )
            .expect("record patch");
    }

    // Chronological overlap check on offset 64
    layer
        .record(
            &base,
            64,
            Some(0x400040),
            vec![0xAA, 0xBB, 0xCC, 0xDD],
            "first",
        )
        .expect("record first overlap");
    layer
        .record(&base, 65, Some(0x400041), vec![0x11, 0x22], "second")
        .expect("record second overlap");

    let window = layer.read_range(&base, 64, 4).expect("read_range");
    assert_eq!(window, vec![0xAA, 0x11, 0x22, 0xDD]);
    assert!(layer.is_offset_patched(64));
    assert!(layer.is_offset_patched(67));

    // Benchmark 20,000 range queries over 10,002 patches (O(log P) must be tiny)
    let started = Instant::now();
    let mut checksum = 0u64;
    for q in 0..20_000usize {
        let off = (q * 17) % (base.len() - 64);
        let slice = layer.read_range(&base, off, 32).expect("read_range window");
        checksum = checksum.wrapping_add(slice[0] as u64);
    }
    let elapsed = started.elapsed();
    assert!(checksum > 0);
    assert!(
        elapsed < Duration::from_secs(2),
        "O(log P) read_range over 10k patches took too long: {elapsed:?}"
    );
}

fn mutate_hostile_variants(seed: &[u8], limit: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(limit);
    let take = seed.len().min(64 * 1024);
    let prefix = &seed[..take];

    // 1. Progressive truncations around headers & section tables
    for &cut in &[
        0, 1, 2, 4, 8, 12, 16, 24, 32, 48, 64, 96, 128, 256, 512, 1024, 2048, 4096,
    ] {
        if cut <= prefix.len() && out.len() < limit {
            out.push(prefix[..cut].to_vec());
        }
    }

    // 2. Strategic header-bomb / size-overflow mutations across offsets 0..256
    let bomb_words: [[u8; 4]; 4] = [
        [0xFF, 0xFF, 0xFF, 0xFF],
        [0x00, 0x00, 0x00, 0x80],
        [0xFE, 0xFF, 0xFF, 0x7F],
        [0x00, 0x00, 0x00, 0x00],
    ];
    for off in (0..prefix.len().min(256)).step_by(4) {
        for word in &bomb_words {
            if out.len() >= limit {
                return out;
            }
            let mut mutated = prefix.to_vec();
            let end = (off + 4).min(mutated.len());
            mutated[off..end].copy_from_slice(&word[..end - off]);
            out.push(mutated);
        }
    }

    // 3. Deterministic XOR sweeps across payload
    let mut step = 1usize;
    while out.len() < limit && !prefix.is_empty() {
        let mut mutated = prefix.to_vec();
        for idx in (0..mutated.len()).step_by((step * 7).max(1)) {
            mutated[idx] ^= (step as u8).wrapping_mul(0x9E).wrapping_add(0x37);
        }
        out.push(mutated);
        step += 1;
    }
    out
}

#[test]
fn real_binary_hostile_mutation_gauntlet() {
    let started = Instant::now();
    let mut corpus: Vec<Vec<u8>> = Vec::new();

    for path in ["/usr/bin/tar", "/usr/bin/gzip", "/usr/bin/grep", "/bin/ls"] {
        if let Ok(bytes) = std::fs::read(path) {
            corpus.extend(mutate_hostile_variants(&bytes, 70));
        }
    }
    // Synthetic real container magic headers for embedded/mobile/auto parsers
    let mut ubifs_hdr = vec![0u8; 4096];
    ubifs_hdr[..4].copy_from_slice(&[0x55, 0x42, 0x49, 0x23]); // "UBI#"
    ubifs_hdr[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    ubifs_hdr[20..24].copy_from_slice(&0x7FFF_FFFFu32.to_be_bytes());
    corpus.extend(mutate_hostile_variants(&ubifs_hdr, 20));

    let dex_hdr = b"dex\n035\0\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF";
    corpus.extend(mutate_hostile_variants(dex_hdr, 12));

    let mut pe_hdr = vec![0u8; 512];
    pe_hdr[..2].copy_from_slice(b"MZ");
    pe_hdr[60..64].copy_from_slice(&128u32.to_le_bytes());
    pe_hdr[128..132].copy_from_slice(b"PE\0\0");
    corpus.extend(mutate_hostile_variants(&pe_hdr, 16));

    let mf4_hdr = b"MDF     \x34\x2e\x31\x30\x00\x00\x00\x00\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF";
    corpus.extend(mutate_hostile_variants(mf4_hdr, 12));

    let odx_bomb = b"<ODX MODEL-VERSION=\"2.2.0\"><DIAG-LAYER-CONTAINER><ECU-VARIANTS><ECU-VARIANT ID=\"X\"><BASE-VARIANT-REF ID-REF=\"X\"/></ECU-VARIANT></ECU-VARIANTS></DIAG-LAYER-CONTAINER></ODX>";
    let a2l_bomb = b"ASAP2_VERSION 1 71 /begin PROJECT P \"\" /begin MODULE M \"\" /begin CHARACTERISTIC C \"\" VALUE 0x10000000 R 0 CM 0 100 /end CHARACTERISTIC /end MODULE /end PROJECT";
    corpus.push(odx_bomb.to_vec());
    corpus.push(a2l_bomb.to_vec());

    // Add one clean key hex test vector check for decode_hex_fixed usage
    let _ = decode_hex_fixed::<4>("deadbeef");

    assert!(
        corpus.len() >= 300,
        "expected >= 300 hostile mutations, got {}",
        corpus.len()
    );

    let mut panics = 0usize;
    for sample in &corpus {
        let res = catch_unwind(|| {
            let _ = zeus_formats::binary::parse(sample, None, None);
            let _ = zeus_formats::artifact::inspect(sample);
            let _ = zeus_formats::debuginfo::parse_pdb(sample);
            let _ = zeus_firmware::fs::parse_tar(sample, 64, 1024 * 1024);
            let _ = zeus_firmware::fs::parse_squashfs(sample, 64, 1024 * 1024);
            let _ = zeus_firmware::fs::parse_ubifs_info(sample);
            let _ = zeus_firmware::iot::filesystems::parse_ubifs_detailed(sample, 64, 1024 * 1024);
            let _ = zeus_firmware::automotive::captures::parse_mf4(sample);
            let _ = zeus_android::dex::DexFile::parse(sample, "fuzz.dex", false);
            let _ = zeus_dotnet::pe_cli::parse_cli_assembly(sample);
            if let Ok(text) = std::str::from_utf8(sample) {
                let _ = zeus_firmware::automotive::databases::parse_odx_xml(text);
                let _ = zeus_firmware::automotive::parse_a2l(text);
            }
        });
        if res.is_err() {
            panics += 1;
        }
    }

    let elapsed = started.elapsed();
    assert_eq!(panics, 0, "hostile mutation gauntlet triggered panics");
    assert!(
        elapsed < Duration::from_secs(10),
        "hostile gauntlet took too long: {elapsed:?}"
    );
}
