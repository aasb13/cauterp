//! TLS ClientHello fingerprinting (JA3 / JA4 / PeetPrint) and connection logging.
//!
//! This module is deliberately separate from the proxy and TLS-termination logic so the
//! fingerprint extraction can be read and audited in isolation. Every TLS connection
//! that reaches the peek stage — including ones whose SNI has no matching
//! certificate and therefore fail the handshake — passes through
//! [`log_fingerprint`], so probing/scanning traffic is fingerprinted and logged,
//! not just successful requests.
//!
//! rama provides the JA3/JA4/PeetPrint algorithms in `rama::tls::fingerprint`. All
//! three expose `compute_from_client_hello(&ClientHello, Option<ProtocolVersion>)`
//! (PeetPrint's signature drops the second arg — it doesn't take a negotiated
//! version), which we call with the negotiated version left as `None` (fall back
//! to the ClientHello's advertised version) — at peek time we haven't negotiated
//! yet.
//!
//! - JA3: md5 hash of (version, ciphers, extensions, curves, ec point formats).
//! - JA4: truncated SHA-256 with a protocol/version prefix (e.g. "t13d..._...").
//! - PeetPrint: md5 hash of a different ClientHello slice (versions, protocols,
//!   groups, signature algorithms, PSK mode, cert compression, ciphers,
//!   extensions) — inspired by TrackMe's custom fingerprint. Same input
//!   (ClientHello), same pipeline stage, same log line; purely an additional
//!   signal alongside JA3/JA4.

use rama::net::address::SocketAddress;
use rama::tls::client::ClientHello;
use rama::tls::fingerprint::{Ja3, Ja4, PeetPrint};

/// Compute and log JA3/JA4/PeetPrint (plus resolved domain and source IP) for
/// one incoming TLS connection.
///
/// `client_hello` is `None` when the peeker detected a TLS record header but could
/// not parse a full ClientHello (e.g. a truncated handshake within the peek
/// timeout). In that case there is nothing to fingerprint, but we still emit a
/// log line so the connection attempt is visible.
///
/// `resolved_domain` is `Some(sni)` only when the SNI matches a configured
/// domain. It is `None` for unknown/missing SNI — which, by default (no
/// `[default]` section), are the connections failed closed by the cert
/// resolver; with a `[default]` catch-all configured they are instead served
/// the default certificate. Either way `resolved_domain` records whether the
/// SNI named a configured domain.
pub fn log_fingerprint(
    client_hello: Option<&ClientHello>,
    source_ip: Option<&SocketAddress>,
    sni: Option<&str>,
    resolved_domain: Option<&str>,
) {
    match client_hello {
        Some(ch) => {
            // JA3: md5 hash of (version, ciphers, extensions, curves, ec point formats).
            let (ja3_raw, ja3_hash) = match Ja3::compute_from_client_hello(ch, None) {
                Ok(ja3) => (format!("{ja3}"), ja3.hash()),
                Err(e) => (format!("compute-error: {e}"), "n/a".to_string()),
            };
            // JA4: truncated SHA-256 with a protocol/version prefix (e.g. "t13d..._...").
            let (ja4_raw, ja4_hash) = match Ja4::compute_from_client_hello(ch, None) {
                Ok(ja4) => (format!("{ja4:?}"), format!("{ja4}")),
                Err(e) => (format!("compute-error: {e}"), "n/a".to_string()),
            };
            // PeetPrint: md5 hash of a different ClientHello slice (TrackMe-inspired).
            // Same Display=hash / Debug=raw convention as JA4.
            let (peet_raw, peet_hash) = match PeetPrint::compute_from_client_hello(ch) {
                Ok(peet) => (format!("{peet:?}"), format!("{peet}")),
                Err(e) => (format!("compute-error: {e}"), "n/a".to_string()),
            };
            tracing::info!(
                ja3.hash = %ja3_hash,
                ja3.raw = %ja3_raw,
                ja4.hash = %ja4_hash,
                ja4.raw = %ja4_raw,
                peet.hash = %peet_hash,
                peet.raw = %peet_raw,
                source_ip = ?source_ip,
                sni = ?sni,
                domain = ?resolved_domain,
                "tls clienthello fingerprint",
            );
        }
        None => {
            tracing::info!(
                source_ip = ?source_ip,
                sni = ?sni,
                domain = ?resolved_domain,
                ja3.hash = "n/a",
                ja4.hash = "n/a",
                peet.hash = "n/a",
                "tls connection without parseable clienthello",
            );
        }
    }
}
