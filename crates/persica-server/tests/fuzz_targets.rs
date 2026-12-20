//! Deterministic stable-Rust fuzz harnesses for every untrusted parser and
//! router surface in `persica-server`.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use carozo::Timestamp;
use http::header::{COOKIE, HeaderName};
use http::{HeaderMap, HeaderValue, Method};
use persica_server::admin_grpc::{
    GrpcMethod, MAX_GRPC_TIMEOUT, decode_unary_frame, encode_unary_frame, fuzz_decode_request,
    parse_grpc_timeout, percent_encode_grpc_message,
};
use persica_server::admin_router;
use persica_server::certificate::parse_leaf_validity;
use persica_server::config::{Config, MAX_OVERRIDE_CSS_BYTES};
use persica_server::cookie;
use persica_server::mtls::{MAX_CLIENT_CERT_DER_BYTES, extract_presented_client_cert};
use persica_server::outbound_http::is_globally_routable_ip;
use persica_server::pages::{CssViolation, validate_override_css};
use persica_server::proto_wire::{
    MAX_PROTO_BYTES, MAX_PROTO_FIELDS, MAX_REPEATED_ITEMS, ProtoError, ProtoReader, WireType,
};
use persica_server::router;
use persica_server::telemetry::{SpanContext, TRACEPARENT_HEADER, parse_traceparent};
use proptest::prelude::*;

fn path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "/[a-zA-Z0-9._/%-]{0,128}",
        "/admin/v1/(clients|principals|lockouts|keys|tls|audit)/[a-zA-Z0-9._/%-]{0,64}",
        "/oauth2/[a-zA-Z0-9._/%-]{0,64}",
    ]
}

fn method_strategy() -> impl Strategy<Value = Method> {
    prop_oneof![
        Just(Method::GET),
        Just(Method::POST),
        Just(Method::DELETE),
        Just(Method::PUT),
        Just(Method::PATCH),
        Just(Method::OPTIONS),
        Just(Method::HEAD),
    ]
}

proptest! {
    #[test]
    fn fuzz_public_router_rejects_dot_segments_and_percent_encoded_paths(
        method in method_strategy(),
        path in path_strategy(),
    ) {
        let resolution = router::resolve(&method, &path);
        if path.contains("..") || path.contains('%') || path.contains("//") {
            prop_assert_eq!(resolution, router::Resolution::NotFound);
        }
    }

    #[test]
    fn fuzz_admin_router_rejects_traversal_and_percent_separators(
        method in method_strategy(),
        path in path_strategy(),
    ) {
        let resolution = admin_router::resolve(&method, &path);
        let has_dot_segment = path.split('/').any(|segment| segment == "." || segment == "..");
        if has_dot_segment || path.contains('%') || path.contains("//") {
            prop_assert_eq!(resolution, admin_router::AdminResolution::NotFound);
        }
    }

    #[test]
    fn fuzz_cookie_parser_enforces_bounds_and_never_panics(
        raw_headers in proptest::collection::vec("[ -~]{0,512}", 0..=8),
        target in prop_oneof![
            Just(cookie::CORRELATOR_COOKIE),
            Just(cookie::SESSION_COOKIE),
            Just(cookie::LOGOUT_COOKIE),
        ],
    ) {
        let mut headers = HeaderMap::new();
        for h in raw_headers {
            if let Ok(val) = HeaderValue::from_str(&h) {
                headers.append(COOKIE, val);
            }
        }
        if let Some(found) = cookie::value(&headers, target) {
            prop_assert!(!found.is_empty());
            prop_assert!(found.len() <= cookie::MAX_VALUE_BYTES);
        }
    }

    #[test]
    fn fuzz_toml_config_parser_never_panics(doc in any::<String>()) {
        let _ = Config::parse(Path::new("fuzz.toml"), &doc);
    }

    #[test]
    fn fuzz_x509_der_validity_scanner_never_panics_and_enforces_order(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        if let Ok((not_before, not_after)) = parse_leaf_validity(&bytes) {
            prop_assert!(not_before.as_millis() <= not_after.as_millis());
        }
    }

    #[test]
    fn fuzz_hybrid_tls_kx_shares(
        group_idx in 0_usize..2,
        share_mode in 0_u8..4,
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=2048),
        fill_byte in any::<u8>(),
        flip_offset in 0_usize..2048,
        flip_mask in 1_u8..=255,
    ) {
        let provider = persica_server::tls::crypto_provider();
        let group = provider.kx_groups[group_idx];
        let active = group.start().expect("hybrid TLS key exchange starts");
        let expected_client_len = active.pub_key().len();

        let peer_share: Vec<u8> = match share_mode {
            0 => raw_bytes,
            1 => {
                // Exact client-share length filled with a repeated byte (for example 0xFF).
                vec![fill_byte; expected_client_len]
            }
            2 => {
                // Valid client share with a single-byte mutation.
                let mut mutated = active.pub_key().to_vec();
                let idx = flip_offset % mutated.len();
                mutated[idx] ^= flip_mask;
                mutated
            }
            _ => {
                // Truncated valid client share.
                let mut truncated = active.pub_key().to_vec();
                truncated.truncate(flip_offset % truncated.len());
                truncated
            }
        };

        // Server-side start_and_complete must never panic on any client share.
        let _ = group.start_and_complete(&peer_share);

        // Client-side complete must never panic on any server share.
        let active_client = group.start().expect("hybrid TLS client share starts");
        let _ = active_client.complete(&peer_share);
    }

    #[test]
    fn fuzz_proto_wire_reader_never_panics_and_enforces_bounds(
        raw in proptest::collection::vec(any::<u8>(), 0..=2048),
        varint_mode in 0_u8..5,
        ld_mode in 0_u8..5,
    ) {
        fn walk_reader(mut reader: ProtoReader<'_>, varint_mode: u8, ld_mode: u8) {
            let mut count = 0_usize;
            while let Ok(Some((field, wire))) = reader.next_tag() {
                assert!(field > 0);
                count += 1;
                assert!(count <= MAX_PROTO_FIELDS);
                match wire {
                    WireType::Varint => {
                        let ok = match varint_mode {
                            0 => reader.read_varint().is_ok(),
                            1 => reader.read_u32().is_ok(),
                            2 => reader.read_i64().is_ok(),
                            3 => reader.read_i32().is_ok(),
                            _ => reader.read_bool().is_ok(),
                        };
                        if !ok {
                            break;
                        }
                    }
                    WireType::LengthDelimited => match ld_mode {
                        0 => {
                            if reader.read_bytes().is_err() {
                                break;
                            }
                        }
                        1 => {
                            if reader.read_str().is_err() {
                                break;
                            }
                        }
                        2 => {
                            if reader.read_zeroizing_string().is_err() {
                                break;
                            }
                        }
                        3 => match reader.read_packed_varints() {
                            Ok(items) => assert!(items.len() <= MAX_REPEATED_ITEMS),
                            Err(_) => break,
                        },
                        _ => match reader.read_nested() {
                            Ok(nested) => walk_reader(nested, varint_mode, ld_mode),
                            Err(_) => break,
                        },
                    },
                    WireType::Fixed64 | WireType::Fixed32 => break,
                }
            }
        }

        if let Ok(reader) = ProtoReader::new(&raw) {
            walk_reader(reader, varint_mode, ld_mode);
        }
    }

    #[test]
    fn fuzz_grpc_framing_and_timeout_parser_never_panics_and_enforces_bounds(
        frame_bytes in proptest::collection::vec(any::<u8>(), 0..=2048),
        timeout_raw in prop_oneof![
            any::<String>(),
            "[0-9]{0,12}[HMSmunX]?",
        ],
        message_raw in any::<String>(),
    ) {
        if let Ok(payload) = decode_unary_frame(&frame_bytes) {
            prop_assert!(payload.len() <= MAX_PROTO_BYTES);
            let reencoded = encode_unary_frame(payload);
            prop_assert_eq!(reencoded.as_ref(), frame_bytes.as_slice());
        }

        if let Some(duration) = parse_grpc_timeout(&timeout_raw) {
            prop_assert!(duration <= MAX_GRPC_TIMEOUT);
        }

        let encoded_msg = percent_encode_grpc_message(&message_raw);
        prop_assert!(
            encoded_msg
                .bytes()
                .all(|b| (0x20..=0x7e).contains(&b)),
            "percent-encoded grpc-message must stay within visible ASCII"
        );
        prop_assert!(HeaderValue::from_str(&encoded_msg).is_ok());
    }

    #[test]
    fn fuzz_admin_grpc_request_decoders_never_panics_across_all_methods(
        method_idx in 0_usize..GrpcMethod::COUNT,
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=1024),
        structured in proptest::collection::vec(
            (1_u32..=20, 0_u8..4, proptest::collection::vec(any::<u8>(), 0..=48)),
            0..=16,
        ),
        use_structured in any::<bool>(),
    ) {
        let method = GrpcMethod::ALL[method_idx];
        let payload: Vec<u8> = if use_structured {
            let mut buf = Vec::new();
            for (field, mode, data) in structured {
                let wire = match mode {
                    0 => 0_u8,
                    1 => 2_u8,
                    2 => 1_u8,
                    _ => 5_u8,
                };
                let tag = (field << 3) | u32::from(wire);
                buf.push((tag & 0x7f) as u8);
                if wire == 2 {
                    buf.push(data.len() as u8);
                    buf.extend_from_slice(&data);
                } else if let Some(&first) = data.first() {
                    buf.push(first & 0x7f);
                }
            }
            buf
        } else {
            raw_bytes
        };

        let result = fuzz_decode_request(method, &payload);
        if method == GrpcMethod::Unknown {
            prop_assert_eq!(result, Err(ProtoError::UnknownField));
        }
    }

    #[test]
    fn fuzz_traceparent_parser_never_panics_and_enforces_w3c_format(
        raw in prop_oneof![
            any::<String>(),
            "[ \t]{0,3}[0-9a-fA-F]{2}-[0-9a-fA-F]{32}-[0-9a-fA-F]{16}-[0-9a-fA-F]{2}[ \t]{0,3}",
            "00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}",
            Just("00-00000000000000000000000000000000-00f067aa0ba902b7-01".to_owned()),
            Just("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01".to_owned()),
            Just("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_owned()),
        ],
    ) {
        let parsed = parse_traceparent(&raw);
        if let Some(tp) = parsed {
            prop_assert_ne!(tp.trace_id, [0_u8; 16]);
            prop_assert_ne!(tp.parent_span_id, [0_u8; 8]);

            let mut canonical = String::with_capacity(55);
            canonical.push_str("00-");
            for byte in tp.trace_id {
                use core::fmt::Write as _;
                let _ = write!(&mut canonical, "{byte:02x}");
            }
            canonical.push('-');
            for byte in tp.parent_span_id {
                use core::fmt::Write as _;
                let _ = write!(&mut canonical, "{byte:02x}");
            }
            {
                use core::fmt::Write as _;
                let _ = write!(&mut canonical, "-{:02x}", tp.trace_flags);
            }
            prop_assert_eq!(canonical.as_str(), raw.trim());
            prop_assert_eq!(parse_traceparent(&canonical), Some(tp));
        }

        if let Ok(header_val) = HeaderValue::from_str(&raw) {
            let mut single = HeaderMap::new();
            single.insert(HeaderName::from_static(TRACEPARENT_HEADER), header_val.clone());
            let ctx = SpanContext::from_headers(&single);
            prop_assert_ne!(ctx.trace_id, [0_u8; 16]);
            prop_assert_ne!(ctx.span_id, [0_u8; 8]);
            if let Some(tp) = parsed {
                prop_assert_eq!(ctx.trace_id, tp.trace_id);
                prop_assert_eq!(ctx.parent_span_id, Some(tp.parent_span_id));
            } else {
                prop_assert_eq!(ctx.parent_span_id, None);
            }

            // Duplicate traceparent headers must never propagate an ambiguous parent.
            let mut duplicate = HeaderMap::new();
            duplicate.append(HeaderName::from_static(TRACEPARENT_HEADER), header_val.clone());
            duplicate.append(HeaderName::from_static(TRACEPARENT_HEADER), header_val);
            let dup_ctx = SpanContext::from_headers(&duplicate);
            prop_assert_ne!(dup_ctx.trace_id, [0_u8; 16]);
            prop_assert_ne!(dup_ctx.span_id, [0_u8; 8]);
            prop_assert_eq!(dup_ctx.parent_span_id, None);
        }
    }

    #[test]
    fn fuzz_override_css_validator_never_panics_and_enforces_bounds(
        mode in 0_u8..5,
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=2048),
        prefix in "[a-zA-Z0-9 .:#;{}\t\r\n_-]{0,128}",
        suffix in "[a-zA-Z0-9 .:#;{}\t\r\n_-]{0,128}",
        injected_token in prop_oneof![
            Just("@import"),
            Just("@ImPoRt"),
            Just("@\\69 mport"),
            Just("@\\import"),
            Just("url("),
            Just("UrL("),
            Just("\\75 rl("),
            Just("u\\rl("),
            Just("image-set("),
            Just("ImAgE-SeT("),
            Just("expression("),
            Just("ExPrEsSiOn("),
            Just("e\\xpression("),
            Just("</style"),
            Just("</StYlE"),
        ],
        ctrl_byte in prop_oneof![
            0x00_u8..0x09,
            0x0b_u8..0x0d,
            0x0e_u8..0x20,
            Just(0x7f_u8),
        ],
        oversize_delta in 1_usize..=16,
    ) {
        let candidate: Vec<u8> = match mode {
            0 => raw_bytes,
            1 => format!("{prefix}{injected_token}{suffix}").into_bytes(),
            2 => {
                let mut buf = prefix.into_bytes();
                buf.push(ctrl_byte);
                buf.extend_from_slice(suffix.as_bytes());
                buf
            }
            3 => vec![b'a'; MAX_OVERRIDE_CSS_BYTES + oversize_delta],
            _ => format!("{prefix}\n{suffix}").into_bytes(),
        };

        let verdict = validate_override_css(&candidate);
        if mode == 1 {
            prop_assert!(
                verdict.is_err(),
                "injected disallowed CSS construct or backslash escape must always be refused"
            );
        }
        if candidate.len() > MAX_OVERRIDE_CSS_BYTES {
            prop_assert_eq!(verdict, Err(CssViolation::TooLarge));
            return Ok(());
        }
        if core::str::from_utf8(&candidate).is_err() {
            prop_assert_eq!(verdict, Err(CssViolation::InvalidUtf8));
            return Ok(());
        }
        match verdict {
            Ok(()) => {
                prop_assert!(candidate.len() <= MAX_OVERRIDE_CSS_BYTES);
                prop_assert!(
                    candidate
                        .iter()
                        .all(|&b| (b >= 0x20 && b != 0x7f) || matches!(b, b'\t' | b'\n' | b'\r'))
                );
                prop_assert!(
                    !candidate.contains(&b'\\'),
                    "accepted CSS leaked a backslash escape byte"
                );
                let lowered = core::str::from_utf8(&candidate)
                    .expect("validated UTF-8")
                    .to_ascii_lowercase();
                for forbidden in ["@import", "url(", "image-set(", "expression(", "</style"] {
                    prop_assert!(
                        !lowered.contains(forbidden),
                        "accepted CSS leaked forbidden construct {forbidden}"
                    );
                }
            }
            Err(CssViolation::TooLarge) => {
                prop_assert!(candidate.len() > MAX_OVERRIDE_CSS_BYTES);
            }
            Err(CssViolation::InvalidUtf8) => {
                prop_assert!(core::str::from_utf8(&candidate).is_err());
            }
            Err(CssViolation::ControlByte) => {
                prop_assert!(
                    candidate
                        .iter()
                        .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7f)
                );
            }
            Err(CssViolation::BackslashEscape) => {
                prop_assert!(candidate.contains(&b'\\'));
            }
            Err(CssViolation::ForbiddenConstruct(token)) => {
                let lowered = core::str::from_utf8(&candidate)
                    .expect("UTF-8 checked before forbidden tokens")
                    .to_ascii_lowercase();
                prop_assert!(lowered.contains(token));
            }
        }
    }

    #[test]
    fn fuzz_x509_presented_cert_extractor_never_panics(
        der in proptest::collection::vec(any::<u8>(), 0..=2048),
        ca_verified in any::<bool>(),
        now_ms in 0_i64..2_500_000_000_000_i64,
    ) {
        let now = Timestamp::from_millis(now_ms);
        if let Ok(presented) = extract_presented_client_cert(&der, now, ca_verified, None) {
            prop_assert!(!der.is_empty());
            prop_assert!(der.len() <= MAX_CLIENT_CERT_DER_BYTES);
            prop_assert_eq!(presented.is_ca_verified(), ca_verified);
        }
    }

    #[test]
    fn fuzz_outbound_ip_ssrf_guard_denies_all_non_global(
        v4_octets in any::<[u8; 4]>(),
        v6_segments in any::<[u16; 8]>(),
    ) {
        let v4 = Ipv4Addr::from(v4_octets);
        let [a, b, c, _d] = v4_octets;
        let v4_must_deny = a == 0
            || a == 10
            || a == 127
            || (a == 100 && (64..=127).contains(&b))
            || (a == 169 && b == 254)
            || (a == 172 && (16..=31).contains(&b))
            || (a == 192 && b == 0 && (c == 0 || c == 2))
            || (a == 192 && b == 168)
            || (a == 198 && (b == 18 || b == 19))
            || (a == 198 && b == 51 && c == 100)
            || (a == 203 && b == 0 && c == 113)
            || a >= 224;
        prop_assert_eq!(is_globally_routable_ip(IpAddr::V4(v4)), !v4_must_deny);

        // IPv4-mapped IPv6 addresses must obey the exact same verdict as IPv4.
        let mapped = v4.to_ipv6_mapped();
        prop_assert_eq!(
            is_globally_routable_ip(IpAddr::V6(mapped)),
            is_globally_routable_ip(IpAddr::V4(v4))
        );

        let v6 = Ipv6Addr::from(v6_segments);
        if v6.is_loopback()
            || v6.is_unspecified()
            || v6.is_multicast()
            || (v6_segments[0] & 0xfe00) == 0xfc00
            || (v6_segments[0] & 0xffc0) == 0xfe80
            || (v6_segments[0] == 0x2001 && v6_segments[1] == 0x0db8)
        {
            prop_assert!(!is_globally_routable_ip(IpAddr::V6(v6)));
        }
    }
}
