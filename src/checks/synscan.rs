//! Raw TCP SYN probe via `pnet` — half-open connect to classify a port as
//! open / closed / filtered from the peer's response (SYN-ACK / RST / none).
//!
//! Requires raw-socket privileges (CAP_NET_RAW or root) at runtime. When the
//! platform denies the raw socket the probe returns `state = "unprivileged"`
//! rather than failing the scan.
//!
//! IPv4 only. The TCP checksum needs the source address the kernel will route
//! from, which we learn with a connected (no packets sent) UDP socket.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::{self, MutableTcpPacket, TcpFlags, TcpPacket};
use pnet::packet::Packet;
use pnet::transport::TransportChannelType::{Layer3, Layer4};
use pnet::transport::TransportProtocol::Ipv4;
use pnet::transport::{ipv4_packet_iter, transport_channel};
use serde::{Deserialize, Serialize};

use crate::error::{NoctisError, Result};

const TCP_HEADER_LEN: usize = 20;
const DEFAULT_WINDOW: u16 = 64240;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynResult {
    /// "open" | "closed" | "filtered" | "unprivileged" | "error"
    pub state: String,
    /// TCP flags of the reply, when one arrived (e.g. "SYN,ACK").
    pub flags: Option<String>,
    pub src_port: u16,
    /// TCP options of the reply (bytes after the 20-byte header) as hex;
    /// `None` when no reply arrived.
    pub options_hex: Option<String>,
    /// IP identification number of the reply's IP header; `None` when no reply arrived.
    pub ip_id: Option<u16>,
    /// IP TTL of the reply; `None` when no reply arrived.
    pub ttl: Option<u8>,
    pub duration_ms: u64,
}

/// Source IPv4 the kernel would use to reach `dst` (no packets are sent).
fn local_src_ip(dst: Ipv4Addr, dst_port: u16) -> Result<Ipv4Addr> {
    let sock =
        UdpSocket::bind("0.0.0.0:0").map_err(|e| NoctisError::Tcp(format!("udp bind: {e}")))?;
    sock.connect((dst, dst_port))
        .map_err(|e| NoctisError::Tcp(format!("udp connect: {e}")))?;
    match sock
        .local_addr()
        .map_err(|e| NoctisError::Tcp(format!("local_addr: {e}")))?
        .ip()
    {
        IpAddr::V4(ip) => Ok(ip),
        IpAddr::V6(_) => Err(NoctisError::Tcp("syn probe is IPv4-only".into())),
    }
}

/// Build a SYN segment into `buf` (must be >= 20 bytes) and set its checksum.
fn build_syn(
    buf: &mut [u8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    window: u16,
) -> Option<()> {
    let mut pkt = MutableTcpPacket::new(buf)?;
    pkt.set_source(src_port);
    pkt.set_destination(dst_port);
    pkt.set_sequence(0x1234_5678);
    pkt.set_acknowledgement(0);
    pkt.set_data_offset(5); // 5 * 4 = 20 bytes, no options
    pkt.set_flags(TcpFlags::SYN);
    pkt.set_window(window);
    pkt.set_urgent_ptr(0);
    pkt.set_checksum(0);
    let checksum = tcp::ipv4_checksum(&pkt.to_immutable(), &src_ip, &dst_ip);
    pkt.set_checksum(checksum);
    Some(())
}

/// TCP options of `pkt` (header bytes past the fixed 20) as lowercase hex.
fn options_hex(pkt: &TcpPacket) -> String {
    let hdr = (pkt.get_data_offset() as usize * 4).min(pkt.packet().len());
    pkt.packet()
        .get(TCP_HEADER_LEN..hdr)
        .unwrap_or(&[])
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Classify a reply by its TCP flags.
fn classify(flags: u8) -> &'static str {
    if flags & TcpFlags::RST != 0 {
        "closed"
    } else if flags & TcpFlags::SYN != 0 && flags & TcpFlags::ACK != 0 {
        "open"
    } else {
        "unknown"
    }
}

fn flags_label(flags: u8) -> String {
    let mut parts = Vec::new();
    for (bit, name) in [
        (TcpFlags::SYN, "SYN"),
        (TcpFlags::ACK, "ACK"),
        (TcpFlags::RST, "RST"),
        (TcpFlags::FIN, "FIN"),
        (TcpFlags::PSH, "PSH"),
        (TcpFlags::URG, "URG"),
    ] {
        if flags & bit != 0 {
            parts.push(name);
        }
    }
    parts.join(",")
}

/// Interpret one IPv4 packet as the reply to our SYN (`probe_port` -> `src_port`):
/// `None` when it is not a TCP segment from that port to ours.
fn parse_reply(ip: &Ipv4Packet, probe_port: u16, src_port: u16) -> Option<SynResult> {
    if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp {
        return None;
    }
    let reply = TcpPacket::new(ip.payload())?;
    if reply.get_source() != probe_port || reply.get_destination() != src_port {
        return None;
    }
    let flags = reply.get_flags();
    Some(SynResult {
        state: classify(flags).into(),
        flags: Some(flags_label(flags)),
        src_port,
        options_hex: Some(options_hex(&reply)),
        ip_id: Some(ip.get_identification()),
        ttl: Some(ip.get_ttl()),
        duration_ms: 0,
    })
}

/// Send a SYN and wait for the first matching reply, or time out (filtered).
pub async fn syn_probe(
    host: &str,
    port: u16,
    timeout_secs: u64,
    window: Option<u16>,
) -> Result<SynResult> {
    let start = Instant::now();

    // Resolve to an IPv4 address.
    let dst_ip = {
        let mut found = None;
        for addr in tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| NoctisError::Tcp(format!("resolve {host}: {e}")))?
        {
            if let IpAddr::V4(v4) = addr.ip() {
                found = Some(v4);
                break;
            }
        }
        found.ok_or_else(|| NoctisError::Tcp(format!("no IPv4 address for {host}")))?
    };

    let src_ip = local_src_ip(dst_ip, port)?;
    let src_port: u16 = 40000 + (std::process::id() as u16 % 20000);
    let budget = Duration::from_secs(timeout_secs.max(1));

    // pnet is blocking: run the raw-socket work on a blocking thread.
    let res = tokio::task::spawn_blocking(move || -> SynResult {
        let classify_err = |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                "unprivileged"
            } else {
                "error"
            }
        };
        let failed = |state: &str| SynResult {
            state: state.into(),
            flags: None,
            src_port,
            options_hex: None,
            ip_id: None,
            ttl: None,
            duration_ms: start.elapsed().as_millis() as u64,
        };
        // Send over a Layer4 channel (the kernel builds the IP header, as before);
        // receive over a Layer3 channel, which keeps the reply's IP header so its
        // identification number and TTL can be read.
        let (mut tx, _rx_tcp) =
            match transport_channel(4096, Layer4(Ipv4(IpNextHeaderProtocols::Tcp))) {
                Ok(c) => c,
                Err(e) => return failed(classify_err(e)),
            };
        let (_tx_ip, mut rx) = match transport_channel(4096, Layer3(IpNextHeaderProtocols::Tcp)) {
            Ok(c) => c,
            Err(e) => return failed(classify_err(e)),
        };

        let mut buf = [0u8; TCP_HEADER_LEN];
        if build_syn(
            &mut buf,
            src_ip,
            dst_ip,
            src_port,
            port,
            window.unwrap_or(DEFAULT_WINDOW),
        )
        .is_none()
        {
            return SynResult {
                state: "error".into(),
                flags: None,
                src_port,
                options_hex: None,
                ip_id: None,
                ttl: None,
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }
        let syn = TcpPacket::new(&buf).unwrap();
        if tx.send_to(syn, IpAddr::V4(dst_ip)).is_err() {
            return SynResult {
                state: "error".into(),
                flags: None,
                src_port,
                options_hex: None,
                ip_id: None,
                ttl: None,
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }

        let mut iter = ipv4_packet_iter(&mut rx);
        loop {
            let remaining = budget.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }
            match iter.next_with_timeout(remaining) {
                Ok(Some((ip, addr))) => {
                    if addr != IpAddr::V4(dst_ip) {
                        continue;
                    }
                    if let Some(reply) = parse_reply(&ip, port, src_port) {
                        return SynResult {
                            duration_ms: start.elapsed().as_millis() as u64,
                            ..reply
                        };
                    }
                }
                Ok(None) => continue,
                Err(_) => break,
            }
        }
        SynResult {
            state: "filtered".into(),
            flags: None,
            src_port,
            options_hex: None,
            ip_id: None,
            ttl: None,
            duration_ms: start.elapsed().as_millis() as u64,
        }
    })
    .await
    .map_err(|e| NoctisError::Tcp(format!("syn probe thread: {e}")))?;

    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_syn_segment() {
        let mut buf = [0u8; TCP_HEADER_LEN];
        build_syn(
            &mut buf,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            40001,
            80,
            1480,
        )
        .unwrap();
        let pkt = TcpPacket::new(&buf).unwrap();
        assert_eq!(pkt.get_source(), 40001);
        assert_eq!(pkt.get_destination(), 80);
        assert_eq!(pkt.get_flags() & TcpFlags::SYN, TcpFlags::SYN);
        assert_eq!(pkt.get_data_offset(), 5);
        assert_eq!(pkt.get_window(), 1480);
        assert_ne!(pkt.get_checksum(), 0);
    }

    #[test]
    fn extracts_reply_options() {
        // 20-byte header with data offset 8 (12 bytes of options).
        let mut raw = vec![0u8; 32];
        raw[12] = 8 << 4;
        raw[13] = 0x12; // SYN,ACK
        raw[20..].copy_from_slice(&[2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 5]);
        let pkt = TcpPacket::new(&raw).unwrap();
        assert_eq!(options_hex(&pkt), "020405b40101040201030305");
    }

    #[test]
    fn no_options_yields_empty_hex() {
        let mut raw = vec![0u8; 20];
        raw[12] = 5 << 4;
        assert_eq!(options_hex(&TcpPacket::new(&raw).unwrap()), "");
    }

    /// An IPv4 packet (20-byte header, `id`, `ttl`) carrying a 20-byte TCP segment.
    fn ip_reply(id: u16, ttl: u8, proto: u8, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut raw = vec![0u8; 40];
        raw[0] = 0x45;
        raw[2..4].copy_from_slice(&40u16.to_be_bytes());
        raw[4..6].copy_from_slice(&id.to_be_bytes());
        raw[8] = ttl;
        raw[9] = proto;
        raw[20..22].copy_from_slice(&sport.to_be_bytes());
        raw[22..24].copy_from_slice(&dport.to_be_bytes());
        raw[32] = 5 << 4;
        raw[33] = flags;
        raw
    }

    #[test]
    fn reply_exposes_ip_id_and_ttl() {
        let raw = ip_reply(0xBEEF, 57, 6, 80, 40001, 0x12);
        let ip = Ipv4Packet::new(&raw).unwrap();
        let r = parse_reply(&ip, 80, 40001).unwrap();
        assert_eq!(r.state, "open");
        assert_eq!(r.flags.as_deref(), Some("SYN,ACK"));
        assert_eq!(r.ip_id, Some(0xBEEF));
        assert_eq!(r.ttl, Some(57));
        assert_eq!(r.options_hex.as_deref(), Some(""));
    }

    #[test]
    fn reply_honours_ip_header_options() {
        // IHL 6: four bytes of IP options push the TCP segment to offset 24.
        let base = ip_reply(0x1234, 60, 6, 80, 40001, 0x12);
        let mut raw = base[..20].to_vec();
        raw[0] = 0x46;
        raw.extend_from_slice(&[1, 1, 1, 0]);
        raw.extend_from_slice(&base[20..]);
        let total = raw.len() as u16;
        raw[2..4].copy_from_slice(&total.to_be_bytes());
        let ip = Ipv4Packet::new(&raw).unwrap();
        let r = parse_reply(&ip, 80, 40001).unwrap();
        assert_eq!(r.state, "open");
        assert_eq!(r.ip_id, Some(0x1234));
    }

    #[test]
    fn reply_filters_foreign_packets() {
        // wrong source port, wrong destination port, not TCP
        for raw in [
            ip_reply(1, 64, 6, 81, 40001, 0x12),
            ip_reply(1, 64, 6, 80, 40002, 0x12),
            ip_reply(1, 64, 17, 80, 40001, 0x12),
        ] {
            let ip = Ipv4Packet::new(&raw).unwrap();
            assert!(parse_reply(&ip, 80, 40001).is_none());
        }
        // RST reply -> closed
        let raw = ip_reply(2, 64, 6, 80, 40001, 0x14);
        let ip = Ipv4Packet::new(&raw).unwrap();
        assert_eq!(parse_reply(&ip, 80, 40001).unwrap().state, "closed");
    }

    #[test]
    fn classifies_replies() {
        assert_eq!(classify(TcpFlags::SYN | TcpFlags::ACK), "open");
        assert_eq!(classify(TcpFlags::RST | TcpFlags::ACK), "closed");
        assert_eq!(classify(TcpFlags::ACK), "unknown");
    }

    #[test]
    fn flag_label_formats() {
        assert_eq!(flags_label(TcpFlags::SYN | TcpFlags::ACK), "SYN,ACK");
        assert_eq!(flags_label(TcpFlags::RST), "RST");
    }

    #[test]
    fn src_ip_for_loopback_is_v4() {
        // UDP-connect to loopback sends nothing but resolves the local source IP.
        let ip = local_src_ip(Ipv4Addr::new(127, 0, 0, 1), 80).unwrap();
        assert!(ip.is_loopback() || !ip.is_unspecified());
    }
}
