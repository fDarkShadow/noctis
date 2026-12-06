#!/usr/bin/env python3
"""Remote Desktop (RDP) server mock for the BlueKeep feed (CVE-2019-0708).

Speaks enough of MS-RDPBCGR for a client to reach the end of the connection
sequence without logging in: X.224 negotiation, TLS (PROTOCOL_SSL) or Standard
RDP Security (proprietary RSA certificate, RC4 session keys, MAC-checked PDUs),
MCS Connect Response with channel IDs, Attach User / Channel Join confirms,
licensing (STATUS_VALID_CLIENT), Demand Active and the finalization replies.

BLUEKEEP_MODE
  vuln      the client's MS_T120 static channel is bound to the internal one:
            a Virtual Channel PDU on it gets an MCS Disconnect Provider
            Ultimatum and the connection is closed (unpatched Windows).
  patched   MS_T120 data is ignored, the session stays up.
  drop      patched, but drops every client with an Ultimatum right after the
            Font List (licensing / capability failure): the feed's control
            packet must catch that and report nothing.

BLUEKEEP_SECURITY
  tls (default)  negotiates TLS; a client asking for Standard RDP Security only
                 gets SSL_REQUIRED_BY_SERVER.
  rdp            refuses TLS (SSL_NOT_ALLOWED_BY_SERVER) and runs Standard RDP
                 Security at 128-bit; any PDU whose MAC does not match the
                 decrypted data closes the connection.
  nla            answers HYBRID_REQUIRED_BY_SERVER (Network Level Authentication).
  negotiate_tls10  Windows 7 / 2008 R2 out of the box ("Negotiate"): selects TLS
                 when asked but speaks TLS 1.0 only (a modern client's handshake
                 fails), and runs Standard RDP Security for a client that asks
                 for no TLS.

BLUEKEEP_DROP_DELAY  seconds the drop mode waits after the Font List before
                 sending its Ultimatum (default 0).

The HTTP:80/443 listeners of the base image only say "RDP mock" (inventory TN
host on the http service).
"""
import hashlib
import os
import random
import socket
import ssl
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import CERT_FILE, KEY_FILE, serve

MODE = os.environ.get("BLUEKEEP_MODE", "patched")
SECURITY = os.environ.get("BLUEKEEP_SECURITY", "tls")
DROP_DELAY = float(os.environ.get("BLUEKEEP_DROP_DELAY", "0"))
RDP_PORT = int(os.environ.get("BLUEKEEP_RDP_PORT", "3389"))
DPUM = bytes.fromhex("0300000902f0802180")


# ── RSA key for the proprietary certificate (Standard RDP Security) ──────────
def _is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(20):
        x = pow(random.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        c = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(c):
            return c


def _rsa_key(bits=512):
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        n = p * q
        phi = (p - 1) * (q - 1)
        if p != q and n.bit_length() == bits and phi % e:
            return n, e, pow(e, -1, phi)


RSA_N, RSA_E, RSA_D = _rsa_key()
MOD_LEN = 64


# ── Standard RDP Security key schedule (MS-RDPBCGR 5.3.5) ─────────────────────
def _salted(s, i, cr, sr):
    return hashlib.md5(s + hashlib.sha1(i + s + cr + sr).digest()).digest()


def _h48(s, ch, cr, sr):
    return b"".join(_salted(s, bytes([ch + k]) * (k + 1), cr, sr) for k in range(3))


class RC4:
    def __init__(self, key):
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % len(key)]) % 256
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def crypt(self, data):
        out = bytearray()
        s = self.s
        for b in data:
            self.i = (self.i + 1) % 256
            self.j = (self.j + s[self.i]) % 256
            s[self.i], s[self.j] = s[self.j], s[self.i]
            out.append(b ^ s[(s[self.i] + s[self.j]) % 256])
        return bytes(out)


def _mac(key, data):
    inner = hashlib.sha1(key + b"\x36" * 40 + struct.pack("<I", len(data)) + data).digest()
    return hashlib.md5(key + b"\x5c" * 48 + inner).digest()[:8]


# ── framing helpers ──────────────────────────────────────────────────────────
def tpkt(payload):
    return b"\x03\x00" + struct.pack(">H", len(payload) + 4) + payload


def data_tpdu(mcs):
    return tpkt(b"\x02\xf0\x80" + mcs)


def ber_len(n):
    if n < 0x80:
        return bytes([n])
    return b"\x82" + struct.pack(">H", n)


def per_len(n):
    return struct.pack(">H", 0x8000 | n)


def send_indication(chan, data):
    return data_tpdu(b"\x68\x00\x01" + struct.pack(">H", chan) + b"\x70" + per_len(len(data)) + data)


def share_control(pdu_type, body):
    return struct.pack("<HH", len(body) + 6, pdu_type) + b"\xea\x03" + body


def share_data(pdu_type2, body):
    hdr = b"\xea\x03\x01\x00\x00\x01" + struct.pack("<H", len(body) + 4) + bytes([pdu_type2]) + b"\x00\x00\x00"
    return share_control(0x17, hdr + body)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def recv_tpkt(sock):
    hdr = recv_exact(sock, 4)
    if hdr[0] != 3:
        raise ConnectionError("not TPKT")
    length = struct.unpack(">H", hdr[2:4])[0]
    return recv_exact(sock, length - 4)


class Session:
    def __init__(self, sock):
        self.sock = sock
        self.selected = 0
        self.channels = []  # (name, id)
        self.uid = 6
        self.rdp_sec = False
        self.server_random = os.urandom(32)
        self.dec = None
        self.mac_key = None
        self.info_done = False

    def send(self, data):
        self.sock.sendall(data)

    # 1. X.224 Connection Request → Confirm
    def negotiate(self):
        x224 = recv_tpkt(self.sock)
        if len(x224) < 2 or x224[1] != 0xE0:
            raise ConnectionError("not a connection request")
        requested = 0
        if len(x224) >= 8 and x224[-8] == 0x01:
            requested = struct.unpack("<I", x224[-4:])[0]
        if SECURITY == "nla":
            return self._neg_failure(5)
        if SECURITY == "negotiate_tls10":
            self.selected = 1 if requested & 1 else 0
            self.rdp_sec = self.selected == 0
        elif SECURITY == "rdp":
            if requested & 1:
                return self._neg_failure(2)
            self.selected = 0
            self.rdp_sec = True
        else:
            if not requested & 1:
                return self._neg_failure(1)
            self.selected = 1
        self.send(tpkt(b"\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00" + struct.pack("<I", self.selected)))
        if self.selected == 1:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(CERT_FILE, KEY_FILE)
            if SECURITY == "negotiate_tls10":
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.maximum_version = ssl.TLSVersion.TLSv1
            self.sock = ctx.wrap_socket(self.sock, server_side=True)
        return True

    def _neg_failure(self, code):
        self.send(tpkt(b"\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00" + struct.pack("<I", code)))
        return False

    # 2. MCS Connect Initial → Connect Response
    def connect(self):
        pdu = recv_tpkt(self.sock)[3:]
        if pdu[:2] != b"\x7f\x65":
            raise ConnectionError("not a connect initial")
        at = pdu.find(b"\x03\xc0")  # CS_NET header type 0xc003
        names = []
        if at > 0:
            count = struct.unpack("<I", pdu[at + 4:at + 8])[0]
            for i in range(count):
                raw = pdu[at + 8 + i * 12:at + 16 + i * 12]
                names.append(raw.split(b"\x00")[0].decode(errors="replace"))
        self.channels = [(n, 1004 + i) for i, n in enumerate(names)]

        core = struct.pack("<HHII", 0x0C01, 12, 0x00080004, self.selected)
        ids = b"".join(struct.pack("<H", c) for _, c in self.channels)
        if len(self.channels) % 2:
            ids += b"\x00\x00"
        net = struct.pack("<HHHH", 0x0C03, 8 + len(ids), 1003, len(self.channels)) + ids
        if self.rdp_sec:
            mod = RSA_N.to_bytes(MOD_LEN, "little") + b"\x00" * 8
            key = b"RSA1" + struct.pack("<IIII", len(mod), MOD_LEN * 8, MOD_LEN - 1, RSA_E) + mod
            cert = struct.pack("<IIIHH", 1, 1, 1, 6, len(key)) + key + struct.pack("<HH", 8, 72) + b"\x00" * 72
            body = struct.pack("<IIII", 2, 2, 32, len(cert)) + self.server_random + cert
            sec = struct.pack("<HH", 0x0C02, 4 + len(body)) + body
        else:
            sec = struct.pack("<HHII", 0x0C02, 12, 0, 0)
        blocks = core + net + sec
        gcc = b"\x00\x05\x00\x14\x7c\x00\x01" + per_len(14 + 2 + len(blocks)) + \
            b"\x00\x00\x14\x76\x0a\x01\x01\x00\x01\xc0\x00McDn" + per_len(len(blocks)) + blocks
        dom = bytes.fromhex("301a020122020103020100020101020100020101020300fff8020102")
        body = b"\x0a\x01\x00" + b"\x02\x01\x00" + dom + b"\x04" + ber_len(len(gcc)) + gcc
        self.send(data_tpdu(b"\x7f\x66" + ber_len(len(body)) + body))

    def _decrypt(self, flags, payload):
        """Strip the security header; decrypt and MAC-check under RDP security."""
        if flags & 0x0008:
            if not self.dec:
                raise ConnectionError("encrypted PDU before the security exchange")
            sig, ct = payload[:8], payload[8:]
            plain = self.dec.crypt(ct)
            if _mac(self.mac_key, plain) != sig:
                raise ConnectionError("bad MAC")
            return plain
        return payload

    def _security_exchange(self, data):
        length = struct.unpack("<I", data[4:8])[0]
        enc = int.from_bytes(data[8:8 + length], "little")
        cr = pow(enc, RSA_D, RSA_N).to_bytes(MOD_LEN, "little")[:32]
        sr = self.server_random
        ms = _h48(cr[:24] + sr[:24], 0x41, cr, sr)
        blob = _h48(ms, 0x58, cr, sr)
        self.mac_key = blob[:16]
        # Server decrypt key = client encrypt key = FinalHash(Third128Bits(blob)).
        self.dec = RC4(hashlib.md5(blob[32:48] + cr + sr).digest())

    def run(self):
        if not self.negotiate():
            return
        self.connect()
        while True:
            pdu = recv_tpkt(self.sock)[3:]
            if not pdu:
                continue
            kind = pdu[0] >> 2
            if kind == 1:  # Erect Domain Request
                continue
            if kind == 10:  # Attach User Request → Confirm
                self.send(data_tpdu(b"\x2e\x00" + struct.pack(">H", self.uid)))
                continue
            if kind == 14:  # Channel Join Request → Confirm
                chan = struct.unpack(">H", pdu[3:5])[0]
                self.send(data_tpdu(b"\x3e\x00" + struct.pack(">HHH", self.uid, chan, chan)))
                continue
            if kind == 8:  # Disconnect Provider Ultimatum from the client
                return
            if kind != 25:  # only Send Data Request below
                continue
            chan = struct.unpack(">H", pdu[3:5])[0]
            off = 6
            ln = pdu[off]
            if ln & 0x80:
                ln = struct.unpack(">H", pdu[off:off + 2])[0] & 0x3FFF
                off += 2
            else:
                off += 1
            data = pdu[off:off + ln]
            # Under Standard RDP Security every PDU has a security header; under
            # TLS only the Client Info PDU (the first one on the I/O channel) does.
            flags = 0
            payload = data
            if self.rdp_sec or (chan == 1003 and not self.info_done):
                if len(data) < 4:
                    raise ConnectionError("short PDU")
                flags = struct.unpack("<H", data[:2])[0]
                payload = data[4:]
            if flags & 0x0001:
                self._security_exchange(data)
                continue
            plain = self._decrypt(flags, payload)
            if chan == 1003:
                if not self.on_io(flags, plain):
                    return
                continue
            name = next((n for n, c in self.channels if c == chan), "")
            if name.upper() == "MS_T120" and MODE == "vuln":
                total = struct.unpack("<I", plain[:4])[0] if len(plain) >= 8 else 0
                if total in (16, 32):
                    self.send(DPUM)
                    return

    def on_io(self, flags, plain):
        if flags & 0x0040:  # Client Info → STATUS_VALID_CLIENT, then Demand Active
            self.info_done = True
            alert = b"\xff\x03\x10\x00" + struct.pack("<II", 7, 2) + b"\x04\x00\x00\x00"
            self.send(send_indication(1003, b"\x80\x00\x00\x00" + alert))
            demand = share_control(0x11, b"\xea\x03\x01\x00\x04\x00\x08\x00RDP\x00\x01\x00\x00\x00" +
                                   b"\x01\x00\x08\x00\x00\x00\x00\x00" + b"\x00\x00\x00\x00")
            self.send(send_indication(1003, demand))
            return True
        if flags & 0x0080:  # License PDU from the client: nothing to answer
            return True
        if len(plain) >= 15 and struct.unpack("<H", plain[2:4])[0] & 0x0F == 0x07:
            if plain[14] == 0x27:  # Font List → Font Map (+ drop mode)
                self.send(send_indication(1003, share_data(0x28, b"\x00\x00\x00\x00\x03\x00\x04\x00")))
                if MODE == "drop":
                    time.sleep(DROP_DELAY)
                    self.send(DPUM)
                    return False
            elif plain[14] == 0x1F:  # Synchronize → Synchronize
                self.send(send_indication(1003, share_data(0x1F, b"\x01\x00\xea\x03")))
        return True


def _handle(conn):
    try:
        conn.settimeout(30)
        Session(conn).run()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _rdp_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", RDP_PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=_handle, args=(conn,), daemon=True).start()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"RDP mock"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    threading.Thread(target=_rdp_server, daemon=True).start()
    serve(Handler, HTTPServer,
          int(os.environ.get("BLUEKEEP_HTTP_PORT", "80")),
          int(os.environ.get("BLUEKEEP_HTTPS_PORT", "443")))
