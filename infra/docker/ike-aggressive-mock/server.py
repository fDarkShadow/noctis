#!/usr/bin/env python3
"""IKEv1 (ISAKMP) responder mock on UDP 500 for the Aggressive Mode PSK check.

IKE_MODE:
  vuln      Aggressive Mode with a pre-shared key is accepted for one proposal
            (3DES / SHA-1 / MODP-1024): the reply is a real Aggressive Mode
            message 2 (SA, KE, Nonce, ID, HASH_R). Any other proposal gets a
            NO-PROPOSAL-CHOSEN notification, like a real gateway.
  patched   Aggressive Mode refused: INVALID-EXCHANGE-TYPE notification.
  silent    Aggressive Mode packets are dropped without any reply.
  echo      reflects every datagram unchanged (UDP echo service).
"""
import os
import socket
import struct

MODE = os.environ.get("IKE_MODE", "patched")
PORT = int(os.environ.get("IKE_PORT", "500"))


def notify(req, code):
    """Informational exchange carrying one Notification payload."""
    body = struct.pack(">BBHIBBH", 0, 0, 12, 1, 1, 0, code)  # next,res,len,DOI,proto,spisz,type
    hdr = req[0:8] + b"\0" * 8 + bytes([11, 0x10, 5, 0]) + b"\0" * 4
    return hdr + struct.pack(">I", 28 + len(body)) + body


def transform_ok(sa):
    """True when the (single) offered transform is 3DES / SHA-1 / PSK / group 2."""
    attrs = {}
    off = 12 + 8 + 8  # SA generic header + DOI + situation, proposal header, transform header
    while off + 4 <= len(sa):
        t, v = struct.unpack(">HH", sa[off:off + 4])
        attrs[t & 0x7FFF] = v
        off += 4
    return attrs.get(1) == 5 and attrs.get(2) == 2 and attrs.get(3) == 1 and attrs.get(4) == 2


def handle(pkt):
    if MODE == "echo":
        return pkt
    if len(pkt) < 28 or pkt[18] != 4:
        return None
    if MODE == "silent":
        return None
    if MODE == "patched":
        return notify(pkt, 7)
    # vuln: payload chain starts with SA
    if pkt[16] != 1:
        return None
    sa_len = struct.unpack(">H", pkt[30:32])[0]
    sa = pkt[28:28 + sa_len]
    if not transform_ok(sa):
        return notify(pkt, 14)  # NO-PROPOSAL-CHOSEN
    sa = bytes([4]) + sa[1:]  # SA -> next payload KE
    ke = bytes([10, 0]) + struct.pack(">H", 4 + 128) + os.urandom(128)
    nonce = bytes([5, 0]) + struct.pack(">H", 4 + 20) + os.urandom(20)
    ident = bytes([8, 0]) + struct.pack(">H", 12) + bytes([2, 0, 0, 0]) + b"vpn1"  # FQDN
    hash_r = bytes([0, 0]) + struct.pack(">H", 4 + 20) + os.urandom(20)
    body = sa + ke + nonce + ident + hash_r
    hdr = pkt[0:8] + os.urandom(8) + bytes([1, 0x10, 4, 0]) + b"\0" * 4
    return hdr + struct.pack(">I", 28 + len(body)) + body


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", PORT))
    while True:
        pkt, addr = s.recvfrom(65535)
        try:
            out = handle(pkt)
        except Exception:
            out = None
        if out:
            s.sendto(out, addr)


if __name__ == "__main__":
    main()
