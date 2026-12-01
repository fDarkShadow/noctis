#!/usr/bin/env python3
"""Raw TLS-record mock for OpenSSL Heartbleed (CVE-2014-0160).

The detection feed speaks plain TLS records on one socket (no real TLS session
is needed — the heartbeat is processed before the handshake completes, exactly
as on a real OpenSSL 1.0.1–1.0.1f server):

    client → ClientHello (+ heartbeat extension)
    server → ServerHello (+ heartbeat extension), Certificate, ServerHelloDone
    client → HeartbeatRequest, declared payload_length 16384, a few bytes sent
    server → vuln:    HeartbeatResponse of 16384 + 19 bytes (over-read)
             patched: nothing (OpenSSL 1.0.1g drops a request whose declared
                      length exceeds the record — RFC 6520 §4)

Both modes advertise the heartbeat extension and answer a *well-formed*
heartbeat correctly, as a patched OpenSSL does, so the TN proves the feed does
not flag a heartbeat-capable server.

Environment:
  HEARTBLEED_MODE   vuln | patched           (default patched)
  TLS_MAX_VERSION   0303 | 0302 | 0301       highest version the server
                                             negotiates (default 0303); 0301
                                             exercises a server that downgrades
  HEARTBLEED_PORT   listening port           (default 443)

Like OpenSSL, a heartbeat record whose record version differs from the
negotiated one is rejected with a protocol_version alert. The "leaked memory"
is a fixed, harmless filler string.
"""
import os
import socket
import struct
import threading

VULN = os.environ.get("HEARTBLEED_MODE", "patched") == "vuln"
TLS_MAX = int(os.environ.get("TLS_MAX_VERSION", "0303"), 16)
PORT = int(os.environ.get("HEARTBLEED_PORT", "443"))
CERT_PATH = "/certs/server.crt"

FAKE_MEMORY = b"NOCTIS-MOCK-PROCESS-MEMORY;"


def load_cert_der() -> bytes:
    try:
        import base64

        pem = open(CERT_PATH).read()
        b64 = "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
        return base64.b64decode(b64)
    except OSError:
        return b"\x30\x03\x02\x01\x00"  # placeholder when run outside the image


CERT_DER = load_cert_der()


def record(ctype: int, version: int, body: bytes) -> bytes:
    return struct.pack(">BHH", ctype, version, len(body)) + body


def handshake(htype: int, body: bytes) -> bytes:
    return struct.pack(">B", htype) + struct.pack(">I", len(body))[1:] + body


def ext(etype: int, data: bytes) -> bytes:
    return struct.pack(">HH", etype, len(data)) + data


def recv_exact(conn, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def recv_record(conn):
    hdr = recv_exact(conn, 5)
    ctype, version, length = struct.unpack(">BHH", hdr)
    return ctype, version, recv_exact(conn, length)


def parse_client_hello(body: bytes):
    """Return (client_version, offers_heartbeat) from a ClientHello handshake."""
    if len(body) < 6 or body[0] != 0x01:
        return None, False
    p = 4
    client_version = struct.unpack(">H", body[p:p + 2])[0]
    p += 2 + 32
    p += 1 + body[p]                                    # session id
    p += 2 + struct.unpack(">H", body[p:p + 2])[0]      # cipher suites
    p += 1 + body[p]                                    # compression
    offers_hb = False
    if p + 2 <= len(body):
        end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
        p += 2
        while p + 4 <= end:
            etype, elen = struct.unpack(">HH", body[p:p + 4])
            if etype == 0x000F:
                offers_hb = True
            p += 4 + elen
    return client_version, offers_hb


def server_flight(version: int, heartbeat: bool) -> bytes:
    cipher = 0xC02F if version >= 0x0303 else 0xC013
    exts = ext(0xFF01, b"\x00")
    if heartbeat:
        exts += ext(0x000F, b"\x01")
    sh = (
        struct.pack(">H", version)
        + bytes(range(0x40, 0x60))   # server random
        + b"\x00"                    # empty session id
        + struct.pack(">H", cipher)
        + b"\x00"                    # null compression
        + struct.pack(">H", len(exts)) + exts
    )
    cert = struct.pack(">I", len(CERT_DER))[1:] + CERT_DER
    certs = struct.pack(">I", len(cert))[1:] + cert
    return (
        record(0x16, version, handshake(0x02, sh))
        + record(0x16, version, handshake(0x0B, certs))
        + record(0x16, version, handshake(0x0E, b""))
    )


def heartbeat_response(version: int, data: bytes):
    """Answer a HeartbeatRequest record body like OpenSSL vuln / patched."""
    if len(data) < 3 or data[0] != 0x01:
        return None
    declared = struct.unpack(">H", data[1:3])[0]
    actual = data[3:]
    padding = b"\x00" * 16
    if VULN:
        # tls1_process_heartbeat() before 1.0.1g: memcpy(bp, pl, payload)
        # trusts the declared length and copies past the end of the record.
        mem = actual + FAKE_MEMORY * (declared // len(FAKE_MEMORY) + 1)
        payload = mem[:declared]
    else:
        # 1.0.1g: "if (1 + 2 + payload + 16 > s->s3->rrec.length) return 0;"
        if 1 + 2 + declared + 16 > len(data):
            return None
        payload = actual[:declared]
    body = b"\x02" + struct.pack(">H", declared) + payload + padding
    # Like OpenSSL, fragment at the 16384-byte TLS record limit (16384 + 19).
    return b"".join(
        record(0x18, version, body[i:i + 16384]) for i in range(0, len(body), 16384)
    )


def handle(conn):
    try:
        conn.settimeout(10)
        ctype, _, body = recv_record(conn)
        if ctype != 0x16:
            return
        client_version, offers_hb = parse_client_hello(body)
        if client_version is None:
            return
        version = min(client_version, TLS_MAX)
        if version < 0x0301:
            conn.sendall(record(0x15, 0x0301, b"\x02\x46"))  # protocol_version
            return
        conn.sendall(server_flight(version, offers_hb))
        while True:
            ctype, rec_version, data = recv_record(conn)
            if ctype != 0x18:
                continue
            if rec_version != version:
                conn.sendall(record(0x15, version, b"\x02\x46"))
                return
            resp = heartbeat_response(version, data)
            if resp:
                conn.sendall(resp)
    except (OSError, ConnectionError, struct.error, IndexError):
        pass
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
