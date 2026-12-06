#!/usr/bin/env python3
"""Fake Erlang/OTP SSH daemon for CVE-2025-32433.

Reproduces what the feed observes on real erlang:<otp> images:
  - sends "SSH-2.0-Erlang/<vsn>" at once, and its KEXINIT only after the client
    version string;
  - patched: any connection-protocol message (CHANNEL_OPEN, CHANNEL_REQUEST…)
    received before key exchange closes the connection at once;
  - vuln: such messages are accepted silently and the connection stays open; a
    CHANNEL_REQUEST "exec" whose Erlang code is
    gen_tcp:connect("<host>",<port>,…),gen_tcp:send(S,"GET /<token> …")
    triggers that HTTP GET (the OOB callback real Erlang makes);
  - inconclusive: like vuln, but answers the CHANNEL_OPEN with an SSH_MSG_IGNORE
    packet, so the feed's behaviour probe gives no verdict and only the banner
    version is left (exercises the QoD 70 fallback).

ERLANG_SSH_MODE     vuln | patched | inconclusive   (default patched)
ERLANG_SSH_VERSION  ssh application version in the banner
                    (default 5.2.9 in vuln/inconclusive mode, 5.2.10 in patched)
"""
import os
import re
import socket
import struct
import threading

MODE = os.environ.get("ERLANG_SSH_MODE", "patched")
if MODE not in ("vuln", "patched", "inconclusive"):
    MODE = "patched"
DEFAULT_VSN = "5.2.10" if MODE == "patched" else "5.2.9"
VERSION = os.environ.get("ERLANG_SSH_VERSION", DEFAULT_VSN)
PORT = int(os.environ.get("PORT", 22))
BANNER = f"SSH-2.0-Erlang/{VERSION}\r\n".encode()

# SSH message numbers
KEXINIT = 20
CONNECTION_MSGS = range(80, 128)  # global requests + channel messages
CHANNEL_REQUEST = 98

_KEX_ALGOS = "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256"
_HOSTKEY = "ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519"
_ENC = "aes128-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com"
_MAC = "hmac-sha2-256,hmac-sha2-512"
_COMP = "none"


def _namelist(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">I", len(b)) + b


def _packet(payload: bytes) -> bytes:
    pad = 8 - ((5 + len(payload)) % 8)
    if pad < 4:
        pad += 8
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + os.urandom(pad)


def _build_kexinit() -> bytes:
    payload = bytes([KEXINIT]) + os.urandom(16)
    for nl in (_KEX_ALGOS, _HOSTKEY, _ENC, _ENC, _MAC, _MAC, _COMP, _COMP, "", ""):
        payload += _namelist(nl)
    payload += bytes([0]) + struct.pack(">I", 0)
    return _packet(payload)


IGNORE_PKT = _packet(bytes([2]) + _namelist("noctis-mock"))

_EXEC_RE = re.compile(
    rb'gen_tcp:connect\("([^"]+)",(\d+),.*?gen_tcp:send\(S,"GET (/[^ ]+) ', re.S
)


def _callback(code: bytes):
    """Make the HTTP GET the exec'd Erlang code would make."""
    m = _EXEC_RE.search(code)
    if not m:
        return
    host, port, path = m.group(1).decode(), int(m.group(2)), m.group(3).decode()
    try:
        with socket.create_connection((host, port), timeout=5) as s:
            s.sendall(
                f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
            )
            s.recv(4096)
    except OSError:
        pass


def _read_exact(conn: socket.socket, buf: bytearray, n: int) -> bool:
    while len(buf) < n:
        d = conn.recv(65536)
        if not d:
            return False
        buf.extend(d)
    return True


def handle(conn: socket.socket):
    try:
        conn.settimeout(120)
        conn.sendall(BANNER)
        buf = bytearray()
        # client version string
        while b"\n" not in buf:
            d = conn.recv(65536)
            if not d:
                return
            buf.extend(d)
        del buf[: buf.index(b"\n") + 1]
        conn.sendall(_build_kexinit())
        # unencrypted binary packets until the client gives up
        while True:
            if not _read_exact(conn, buf, 5):
                return
            pkt_len = struct.unpack(">I", buf[:4])[0]
            if pkt_len < 2 or pkt_len > 256 * 1024:
                return
            if not _read_exact(conn, buf, 4 + pkt_len):
                return
            pad = buf[4]
            payload = bytes(buf[5 : 4 + pkt_len - pad])
            del buf[: 4 + pkt_len]
            if not payload:
                continue
            msg = payload[0]
            if msg in CONNECTION_MSGS:
                if MODE == "patched":
                    return  # fixed releases disconnect on pre-auth connection messages
                if msg == 90 and MODE == "inconclusive":
                    conn.sendall(IGNORE_PKT)
                if msg == CHANNEL_REQUEST and b"exec" in payload[:20]:
                    threading.Thread(target=_callback, args=(payload,), daemon=True).start()
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    print(f"Erlang/OTP SSH mock on :{PORT} (mode={MODE}, banner={BANNER.strip().decode()})", flush=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
