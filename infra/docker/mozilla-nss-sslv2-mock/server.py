#!/usr/bin/env python3
"""Raw SSLv2 mock for the Mozilla NSS CLIENT-HELLO challenge overflow (CVE-2004-0826).

The detection feed speaks SSLv2 records on a plain socket. It sends a regular
CLIENT-HELLO (16-byte challenge), then on a second connection a CLIENT-HELLO
whose challenge is 48 bytes long, and reads the SERVER-HELLO's connection-id.

NSS before 3.9.2 (ssl2_HandleClientHelloMessage) copies the challenge into
ci.clientChallenge[32] without checking its length. In sslConnectInfo the
16-byte connectionID immediately follows that buffer, and the server sends
connectionID back in its SERVER-HELLO — so challenge bytes 32..47 come back as
the connection-id. NSS 3.9.2 rejects a challenge outside 16..32 bytes and drops
the connection. The mock reproduces both behaviours with the same struct layout
(clientChallenge | connectionID | serverChallenge).

Environment:
  NSS_MODE   vuln | patched | tls-only   (default patched)
             tls-only: a modern TLS server that does not speak SSLv2 at all
             (answers any SSLv2 hello with a TLS handshake_failure alert)
  NSS_PORT   listening port              (default 443)
"""
import base64
import os
import secrets
import socket
import threading

MODE = os.environ.get("NSS_MODE", "patched")
PORT = int(os.environ.get("NSS_PORT", "443"))
CERT_PATH = "/certs/server.crt"

# SSLv2 cipher kinds NSS implements (3 bytes each).
IMPLEMENTED = [bytes.fromhex(h) for h in
               ("0700c0", "050080", "030080", "010080", "060040", "040080", "020080")]


def load_cert_der() -> bytes:
    try:
        pem = open(CERT_PATH).read()
        b64 = "".join(l for l in pem.splitlines() if l and not l.startswith("-----"))
        return base64.b64decode(b64)
    except OSError:
        return b"\x30\x03\x02\x01\x00"


CERT_DER = load_cert_der()


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def read_v2_record(conn):
    h = recv_exact(conn, 2)
    if h[0] & 0x80:
        length = ((h[0] & 0x7F) << 8) | h[1]
        pad = 0
    else:
        h += recv_exact(conn, 1)
        length = ((h[0] & 0x3F) << 8) | h[1]
        pad = h[2]
    body = recv_exact(conn, length)
    return body[: len(body) - pad] if pad else body


def v2_record(body: bytes) -> bytes:
    return bytes([0x80 | (len(body) >> 8), len(body) & 0xFF]) + body


def handle(conn):
    try:
        conn.settimeout(10)
        msg = read_v2_record(conn)
        if MODE == "tls-only":
            # Modern TLS stack: not an SSLv2 server.
            conn.sendall(bytes.fromhex("15030100020228"))
            return
        if len(msg) < 9 or msg[0] != 0x01:
            return
        cs_len = (msg[3] << 8) | msg[4]
        sd_len = (msg[5] << 8) | msg[6]
        ch_len = (msg[7] << 8) | msg[8]
        if len(msg) != 9 + cs_len + sd_len + ch_len:
            return  # bad_client: record length mismatch (both versions)
        if MODE != "vuln" and (ch_len < 16 or ch_len > 32 or cs_len == 0 or cs_len % 3):
            return  # NSS 3.9.2: bad_client, connection dropped without a reply
        cs = msg[9 : 9 + cs_len]
        challenge = msg[9 + cs_len + sd_len :]

        offered = [cs[i : i + 3] for i in range(0, len(cs) - len(cs) % 3, 3)]
        common = b"".join(c for c in offered if c in IMPLEMENTED) or b"".join(IMPLEMENTED)

        # sslConnectInfo: clientChallenge[32] | connectionID[16] | serverChallenge[32]
        ci = bytearray(32) + bytearray(secrets.token_bytes(16)) + bytearray(32)
        n = min(len(challenge), len(ci))  # memcpy(clientChallenge, challenge, challengeLen)
        ci[:n] = challenge[:n]
        connection_id = bytes(ci[32:48])

        hello = (bytes([0x04, 0x00, 0x01, 0x00, 0x02])
                 + len(CERT_DER).to_bytes(2, "big")
                 + len(common).to_bytes(2, "big")
                 + (16).to_bytes(2, "big")
                 + CERT_DER + common + connection_id)
        conn.sendall(v2_record(hello))
        # Wait for the client's next message (CLIENT-MASTER-KEY), then hang up.
        try:
            conn.recv(4096)
        except OSError:
            pass
    except (OSError, ConnectionError, IndexError):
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
