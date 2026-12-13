"""Raw TLS-record mock for the OpenSSL ChangeCipherSpec injection (CVE-2014-0224).

No real TLS session is needed: the CCS handling is exercised before the key
exchange completes, exactly as on a real OpenSSL.

    client -> ClientHello
    server -> ServerHello, Certificate, ServerHelloDone
    client -> ChangeCipherSpec (premature, sent before ClientKeyExchange)
    server -> vuln:    accepts it silently (keys derived from an empty master secret)
              patched: fatal alert unexpected_message (10)
    client -> second ChangeCipherSpec
    server -> vuln:    fatal alert bad_record_mac (20)  (record now "decrypted")
              patched: connection already closed

Environment:
  CCS_MODE         vuln | patched   (default patched)
  TLS_MAX_VERSION  0303 | 0302 | 0301  highest version negotiated (default 0303)
  CCS_PORT         listening port   (default 443)
"""
import os
import socket
import struct
import threading

VULN = os.environ.get("CCS_MODE", "patched") == "vuln"
TLS_MAX = int(os.environ.get("TLS_MAX_VERSION", "0303"), 16)
PORT = int(os.environ.get("CCS_PORT", "443"))
CERT_PATH = "/certs/server.crt"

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


def alert(version: int, desc: int) -> bytes:
    return record(0x15, version, bytes([2, desc]))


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
            conn.sendall(alert(0x0301, 0x46))  # protocol_version
            return
        conn.sendall(server_flight(version, False))
        ccs_seen = 0
        while True:
            ctype, rec_version, data = recv_record(conn)
            if ctype != 0x14 or data != b"\x01":
                continue
            if not VULN:
                conn.sendall(alert(version, 0x0A))  # unexpected_message
                return
            ccs_seen += 1
            if ccs_seen >= 2:
                conn.sendall(alert(version, 0x14))  # bad_record_mac
                return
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
