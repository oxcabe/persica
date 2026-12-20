//! Proto3 codec for operational RPCs: signing keys, security audit queries,
//! TLS certificate metadata, and gRPC health probes.
//!
//! # Security invariant
//!
//! Serializes only non-secret signing key metadata, structured audit records,
//! TLS leaf certificate fingerprints and validity timestamps, and health
//! serving status values.

use carozo::{AuditPage, AuditRecord, KeyEntry, KeyStatus};

use super::super::GrpcCode;
use super::super::framing::RpcError;
use crate::certificate::CertificateMetadata;
use crate::keys::FileKeysSnapshot;
use crate::proto_wire::{ProtoError, ProtoReader, ProtoWriter, WireType, expect_wire_type};

/// Decoded wire fields of `QueryAuditRequest`.
pub(in crate::admin_grpc) struct DecodedQueryAudit<'a> {
    pub(in crate::admin_grpc) after_seq: Option<u64>,
    pub(in crate::admin_grpc) event: Option<&'a str>,
    pub(in crate::admin_grpc) since_ms: Option<i64>,
    pub(in crate::admin_grpc) until_ms: Option<i64>,
    pub(in crate::admin_grpc) limit: Option<u32>,
}

/// Decodes `QueryAuditRequest` (`fields 1..=5`).
pub(in crate::admin_grpc) fn decode_query_audit_request(
    payload: &[u8],
) -> Result<DecodedQueryAudit<'_>, ProtoError> {
    let mut reader = ProtoReader::new(payload)?;
    let mut after_seq: Option<u64> = None;
    let mut event: Option<&str> = None;
    let mut since_ms: Option<i64> = None;
    let mut until_ms: Option<i64> = None;
    let mut limit: Option<u32> = None;

    while let Some((field, wire_type)) = reader.next_tag()? {
        match field {
            1 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if after_seq.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                after_seq = Some(reader.read_u64()?);
            }
            2 => {
                expect_wire_type(wire_type, WireType::LengthDelimited)?;
                if event.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                event = Some(reader.read_str()?);
            }
            3 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if since_ms.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                since_ms = Some(reader.read_i64()?);
            }
            4 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if until_ms.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                until_ms = Some(reader.read_i64()?);
            }
            5 => {
                expect_wire_type(wire_type, WireType::Varint)?;
                if limit.is_some() {
                    return Err(ProtoError::DuplicateField);
                }
                limit = Some(reader.read_u32()?);
            }
            _ => return Err(ProtoError::UnknownField),
        }
    }

    Ok(DecodedQueryAudit {
        after_seq,
        event,
        since_ms,
        until_ms,
        limit,
    })
}

/// Encodes `HealthCheckResponse` (`ServingStatus`: `SERVING = 1`,
/// `NOT_SERVING = 2`).
pub(in crate::admin_grpc) fn encode_health_check_response(ready: bool) -> Vec<u8> {
    let status = if ready { 1_i32 } else { 2_i32 };
    let mut writer = ProtoWriter::with_capacity(4);
    writer.write_i32(1, status);
    writer.into_bytes()
}

/// Encodes [`FileKeysSnapshot`] into a Proto3 key ring response (`ListKeys`,
/// `StageKey`, `PromoteKey`, or `RetireKey`) matching
/// `proto/persica/admin/v1/admin.proto`.
pub(in crate::admin_grpc) fn encode_key_ring_response(snapshot: &FileKeysSnapshot) -> Vec<u8> {
    let mut writer = ProtoWriter::new();
    writer.write_string(1, snapshot.active().as_str());
    for entry in snapshot.entries() {
        writer.write_message(2, |entry_writer| {
            encode_key_entry(entry_writer, entry);
        });
    }
    writer.into_bytes()
}

fn encode_key_entry(writer: &mut ProtoWriter, entry: &KeyEntry) {
    writer.write_string(1, entry.key_id().as_str());
    writer.write_string(2, entry.algorithm().name());
    let (status_code, activated_at_ms, deactivated_at_ms, retire_at_ms, retired_at_ms) =
        match entry.status() {
            KeyStatus::Staged => (1_i32, None, None, None, None),
            KeyStatus::Active { activated_at } => {
                (2_i32, Some(activated_at.as_millis()), None, None, None)
            }
            KeyStatus::VerifyOnly {
                deactivated_at,
                retire_at,
            } => (
                3_i32,
                None,
                Some(deactivated_at.as_millis()),
                Some(retire_at.as_millis()),
                None,
            ),
            KeyStatus::Retired { retired_at } => {
                (4_i32, None, None, None, Some(retired_at.as_millis()))
            }
        };
    writer.write_i32(3, status_code);
    writer.write_i64(4, entry.created_at().as_millis());
    writer.write_optional_i64(5, activated_at_ms);
    writer.write_optional_i64(6, deactivated_at_ms);
    writer.write_optional_i64(7, retire_at_ms);
    writer.write_optional_i64(8, retired_at_ms);
}

/// Encodes [`AuditPage`] into a Proto3 `QueryAuditResponse`.
pub(in crate::admin_grpc) fn encode_audit_page_response(
    page: &AuditPage,
) -> Result<Vec<u8>, RpcError> {
    let mut writer = ProtoWriter::new();
    for record in &page.records {
        let fields_json = serde_json::to_string(&record.fields)
            .map_err(|_| RpcError::status(GrpcCode::Internal, "audit_encode_failed"))?;
        writer.write_message(1, |w| encode_audit_record(w, record, &fields_json));
    }
    writer.write_optional_u64(2, page.next_cursor);
    Ok(writer.into_bytes())
}

fn encode_audit_record(writer: &mut ProtoWriter, record: &AuditRecord, fields_json: &str) {
    writer.write_u64(1, record.seq);
    writer.write_i64(2, record.recorded_at_ms);
    writer.write_string(3, record.event);
    writer.write_string(4, fields_json);
}

/// Encodes [`CertificateMetadata`] into field `1` of
/// `GetTlsCertificateResponse` or `ReloadTlsCertificateResponse`.
pub(in crate::admin_grpc) fn encode_tls_certificate_response(
    meta: &CertificateMetadata,
) -> Vec<u8> {
    let mut writer = ProtoWriter::new();
    let chain_len = u32::try_from(meta.chain_len()).unwrap_or(u32::MAX);
    writer.write_message(1, |w| {
        w.write_string(1, meta.fingerprint_sha256());
        w.write_i64(2, meta.not_before().as_millis());
        w.write_i64(3, meta.not_after().as_millis());
        w.write_u32(4, chain_len);
    });
    writer.into_bytes()
}
