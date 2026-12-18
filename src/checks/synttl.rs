//! TTL-limited TCP SYN sweep with ICMP "time exceeded" capture (traceroute-style).
//!
//! One SYN per TTL in `ttl_min..=ttl_max` is sent toward `host:port`; every ICMP
//! time-exceeded (type 11) reply that quotes one of our SYNs is reported with the
//! replying router address and the destination address quoted from the inner IP
//! header. A router that rewrites addresses (PAT/NAT) quotes an inner destination
//! that differs from the scanned host — that is the signal some checks look for.
//!
//! Requires raw-socket privileges (CAP_NET_RAW or root). Without them the result
//! has `state = "unprivileged"` instead of failing the scan. IPv4 only.

use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use pnet::packet::icmp::IcmpTypes;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::{self, MutableTcpPacket, TcpFlags, TcpPacket};
use pnet::packet::Packet;
use pnet::transport::TransportChannelType::Layer4;
use pnet::transport::TransportProtocol::Ipv4;
use pnet::transport::{icmp_packet_iter, transport_channel};
use serde::{Deserialize, Serialize};

use crate::error::{NoctisError, Result};

const TCP_HEADER_LEN: usize = 20;
/// High 16 bits of the sequence number; the low byte carries the TTL so a
/// quoted SYN identifies the hop it was sent for.
const SEQ_MARK: u32 = 0x4e43_0000;
pub const MAX_TTL: u8 = 64;
pub const DEFAULT_TTL_MAX: u8 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    /// TTL of the SYN that provoked the reply.
    pub ttl: u8,
    /// Address of the router that sent the ICMP time-exceeded.
    pub icmp_src: String,
    /// Destination address of the quoted inner IP header.
    pub inner_dst: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SynTtlResult {
    /// "ok" | "unprivileged" | "error"
    pub state: String,
    pub hops: Vec<Hop>,
    pub src_port: u16,
    pub duration_ms: u64,
}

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
        IpAddr::V6(_) => Err(NoctisError::Tcp("syn ttl probe is IPv4-only".into())),
    }
}

fn build_syn(
    buf: &mut [u8],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ttl: u8,
) -> Option<()> {
    let mut pkt = MutableTcpPacket::new(buf)?;
    pkt.set_source(src_port);
    pkt.set_destination(dst_port);
    pkt.set_sequence(SEQ_MARK | ttl as u32);
    pkt.set_acknowledgement(0);
    pkt.set_data_offset(5);
    pkt.set_flags(TcpFlags::SYN);
    pkt.set_window(64240);
    pkt.set_urgent_ptr(0);
    pkt.set_checksum(0);
    let checksum = tcp::ipv4_checksum(&pkt.to_immutable(), &src_ip, &dst_ip);
    pkt.set_checksum(checksum);
    Some(())
}

/// Parse the payload of an ICMP time-exceeded message (the bytes after the 8-byte
/// ICMP header): a quoted IPv4 header followed by the first bytes of our SYN.
/// Returns the hop only when the quote is one of our SYNs (source port + marker).
pub fn parse_quote(quote: &[u8], icmp_src: Ipv4Addr, src_port: u16, dst_port: u16) -> Option<Hop> {
    if quote.len() < 28 || quote[0] >> 4 != 4 || quote[9] != 6 {
        return None;
    }
    let ihl = (quote[0] & 0x0f) as usize * 4;
    if ihl < 20 || quote.len() < ihl + 8 {
        return None;
    }
    let inner_dst = Ipv4Addr::new(quote[16], quote[17], quote[18], quote[19]);
    let t = &quote[ihl..];
    let sport = u16::from_be_bytes([t[0], t[1]]);
    let dport = u16::from_be_bytes([t[2], t[3]]);
    let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
    if sport != src_port || dport != dst_port || seq & 0xffff_ff00 != SEQ_MARK {
        return None;
    }
    Some(Hop {
        ttl: (seq & 0xff) as u8,
        icmp_src: icmp_src.to_string(),
        inner_dst: inner_dst.to_string(),
    })
}

pub async fn syn_ttl_sweep(
    host: &str,
    port: u16,
    ttl_min: u8,
    ttl_max: u8,
    timeout_ms: u64,
) -> Result<SynTtlResult> {
    let start = Instant::now();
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
    // Unique per sweep so concurrent sweeps in one process do not read each other's hops.
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let src_port: u16 =
        40000 + ((std::process::id() as u16).wrapping_add(n.wrapping_mul(7)) % 20000);
    let budget = Duration::from_millis(timeout_ms.max(100));

    tokio::task::spawn_blocking(move || -> SynTtlResult {
        let fail = |state: &str| SynTtlResult {
            state: state.into(),
            hops: vec![],
            src_port,
            duration_ms: start.elapsed().as_millis() as u64,
        };
        let open = |p| transport_channel(4096, Layer4(Ipv4(p)));
        let classify = |e: std::io::Error| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                "unprivileged"
            } else {
                "error"
            }
        };
        let (mut tx, _rx_tcp) = match open(IpNextHeaderProtocols::Tcp) {
            Ok(c) => c,
            Err(e) => return fail(classify(e)),
        };
        let (_tx_icmp, mut rx) = match open(IpNextHeaderProtocols::Icmp) {
            Ok(c) => c,
            Err(e) => return fail(classify(e)),
        };

        let (mut sent, mut send_errors) = (0u32, 0u32);
        for ttl in ttl_min..=ttl_max {
            let mut buf = [0u8; TCP_HEADER_LEN];
            if build_syn(&mut buf, src_ip, dst_ip, src_port, port, ttl).is_none()
                || tx.set_ttl(ttl).is_err()
            {
                send_errors += 1;
                continue;
            }
            let syn = TcpPacket::new(&buf).unwrap();
            if tx.send_to(syn, IpAddr::V4(dst_ip)).is_err() {
                send_errors += 1;
                continue;
            }
            sent += 1;
            std::thread::sleep(Duration::from_millis(5));
        }

        if sent == 0 && send_errors > 0 {
            return fail("error");
        }
        // The collection window starts after the last SYN.
        let deadline = Instant::now() + budget;
        let mut hops: Vec<Hop> = Vec::new();
        let mut iter = icmp_packet_iter(&mut rx);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match iter.next_with_timeout(remaining) {
                Ok(Some((pkt, IpAddr::V4(from)))) => {
                    if pkt.get_icmp_type() == IcmpTypes::TimeExceeded && pkt.get_icmp_code().0 == 0
                    {
                        let raw = pkt.packet();
                        if raw.len() > 8 {
                            if let Some(h) = parse_quote(&raw[8..], from, src_port, port) {
                                if !hops.iter().any(|x| x.ttl == h.ttl) {
                                    hops.push(h);
                                }
                            }
                        }
                    }
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        hops.sort_by_key(|h| h.ttl);
        SynTtlResult {
            state: "ok".into(),
            hops,
            src_port,
            duration_ms: start.elapsed().as_millis() as u64,
        }
    })
    .await
    .map_err(|e| NoctisError::Tcp(format!("syn ttl thread: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quote(ttl: u8, dst: [u8; 4], sport: u16, dport: u16, proto: u8) -> Vec<u8> {
        let mut q = vec![0u8; 28];
        q[0] = 0x45;
        q[9] = proto;
        q[16..20].copy_from_slice(&dst);
        q[20..22].copy_from_slice(&sport.to_be_bytes());
        q[22..24].copy_from_slice(&dport.to_be_bytes());
        q[24..28].copy_from_slice(&(SEQ_MARK | ttl as u32).to_be_bytes());
        q
    }

    #[test]
    fn parses_quoted_syn() {
        let q = quote(7, [192, 168, 1, 5], 40001, 264, 6);
        let h = parse_quote(&q, Ipv4Addr::new(10, 0, 0, 1), 40001, 264).unwrap();
        assert_eq!(
            h,
            Hop {
                ttl: 7,
                icmp_src: "10.0.0.1".into(),
                inner_dst: "192.168.1.5".into()
            }
        );
    }

    #[test]
    fn rejects_foreign_quotes() {
        let me = Ipv4Addr::new(10, 0, 0, 1);
        assert!(parse_quote(&quote(1, [1, 2, 3, 4], 5555, 264, 6), me, 40001, 264).is_none());
        assert!(parse_quote(&quote(1, [1, 2, 3, 4], 40001, 80, 6), me, 40001, 264).is_none());
        assert!(parse_quote(&quote(1, [1, 2, 3, 4], 40001, 264, 17), me, 40001, 264).is_none());
        assert!(parse_quote(&[0x45; 10], me, 40001, 264).is_none());
        let mut q = quote(1, [1, 2, 3, 4], 40001, 264, 6);
        q[24] = 0;
        assert!(parse_quote(&q, me, 40001, 264).is_none());
    }

    #[test]
    fn honours_inner_header_length() {
        let mut q = vec![0u8; 32];
        q[0] = 0x46; // IHL 6 -> 24-byte header
        q[9] = 6;
        q[16..20].copy_from_slice(&[9, 9, 9, 9]);
        q[24..26].copy_from_slice(&40001u16.to_be_bytes());
        q[26..28].copy_from_slice(&264u16.to_be_bytes());
        q[28..32].copy_from_slice(&(SEQ_MARK | 3).to_be_bytes());
        let h = parse_quote(&q, Ipv4Addr::LOCALHOST, 40001, 264).unwrap();
        assert_eq!((h.ttl, h.inner_dst.as_str()), (3, "9.9.9.9"));
    }

    #[test]
    fn syn_carries_ttl_marker() {
        let mut buf = [0u8; TCP_HEADER_LEN];
        build_syn(&mut buf, Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, 1, 2, 9).unwrap();
        let p = TcpPacket::new(&buf).unwrap();
        assert_eq!(p.get_sequence(), SEQ_MARK | 9);
        assert_eq!(p.get_flags(), TcpFlags::SYN);
    }
}
