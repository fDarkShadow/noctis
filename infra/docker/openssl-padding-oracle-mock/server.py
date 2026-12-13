"""TLS 1.2 mock with the AES-NI CBC padding oracle of CVE-2016-2107.

A minimal TLS_RSA_WITH_AES_128_CBC_SHA server: it performs the real key exchange
(RSA PKCS#1 decrypt of the premaster, TLS 1.2 PRF, AES-128-CBC decrypt via the
openssl binary) so the feed's handshake maths is checked end to end, then judges the
first encrypted record the client sends after ChangeCipherSpec:

    padding length byte larger than the record
        vuln:    fatal alert record_overflow (22)   (bogus length from the stitched path)
        patched: fatal alert bad_record_mac (20)

Environment:
  PADORACLE_MODE   vuln | patched   (default patched)
  PADORACLE_SUITE  rsa-cbc | ecdhe  (default rsa-cbc; ecdhe picks 0xc013 so the
                   server never selects the tested suite)
  PADORACLE_PORT   listening port   (default 443)
"""
import hashlib
import hmac
import os
import socket
import struct
import subprocess
import threading

VULN = os.environ.get("PADORACLE_MODE", "patched") == "vuln"
SUITE = 0x002F if os.environ.get("PADORACLE_SUITE", "rsa-cbc") == "rsa-cbc" else 0xC013
PORT = int(os.environ.get("PADORACLE_PORT", "443"))
CERT_PATH = "/certs/server.crt"
KEY_PATH = "/certs/server.key"


def load_cert_der() -> bytes:
    import base64
    pem = open(CERT_PATH).read()
    return base64.b64decode("".join(l for l in pem.splitlines() if l and not l.startswith("-----")))


CERT_DER = load_cert_der()


def record(ctype, body, version=0x0303):
    return struct.pack(">BHH", ctype, version, len(body)) + body


def handshake(htype, body):
    return struct.pack(">B", htype) + struct.pack(">I", len(body))[1:] + body


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("eof")
        buf += chunk
    return buf


def recv_record(conn):
    ctype, _, length = struct.unpack(">BHH", recv_exact(conn, 5))
    return ctype, recv_exact(conn, length)


def alert(desc):
    return record(0x15, bytes([2, desc]))


def prf(secret, label, seed, n):
    seed = label + seed
    out, a = b"", seed
    while len(out) < n:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:n]


def rsa_decrypt(data):
    r = subprocess.run(["openssl", "pkeyutl", "-decrypt", "-inkey", KEY_PATH,
                        "-pkeyopt", "rsa_padding_mode:pkcs1"], input=data,
                       capture_output=True, timeout=10)
    return r.stdout if r.returncode == 0 else None


def aes_cbc_decrypt(key, iv, data):
    r = subprocess.run(["openssl", "enc", "-d", "-aes-128-cbc", "-nopad",
                        "-K", key.hex(), "-iv", iv.hex()], input=data,
                       capture_output=True, timeout=10)
    return r.stdout if r.returncode == 0 else None


def handle(conn):
    try:
        conn.settimeout(10)
        ctype, body = recv_record(conn)
        if ctype != 0x16 or body[0] != 0x01:
            return
        client_random = body[6:38]
        sid_len = body[38]
        p = 39 + sid_len
        n_suites = struct.unpack(">H", body[p:p + 2])[0]
        suites = [struct.unpack(">H", body[p + 2 + i:p + 4 + i])[0] for i in range(0, n_suites, 2)]
        if SUITE not in suites and 0x002F not in suites:
            conn.sendall(alert(0x28))
            return
        server_random = bytes(range(0x40, 0x60))
        sh = (b"\x03\x03" + server_random + b"\x00" + struct.pack(">H", SUITE) + b"\x00")
        cert = struct.pack(">I", len(CERT_DER))[1:] + CERT_DER
        certs = struct.pack(">I", len(cert))[1:] + cert
        conn.sendall(record(0x16, handshake(0x02, sh)) + record(0x16, handshake(0x0B, certs))
                     + record(0x16, handshake(0x0E, b"")))
        if SUITE != 0x002F:
            recv_record(conn)
            conn.sendall(alert(0x28))
            return
        ctype, body = recv_record(conn)  # ClientKeyExchange
        if ctype != 0x16 or body[0] != 0x10:
            return
        enc_len = struct.unpack(">H", body[4:6])[0]
        pm = rsa_decrypt(body[6:6 + enc_len])
        if not pm or len(pm) != 48:
            conn.sendall(alert(0x33))
            return
        master = prf(pm, b"master secret", client_random + server_random, 48)
        kb = prf(master, b"key expansion", server_random + client_random, 104)
        client_key = kb[40:56]
        ctype, _ = recv_record(conn)  # ChangeCipherSpec
        if ctype != 0x14:
            return
        ctype, enc = recv_record(conn)  # first encrypted record
        if len(enc) < 48 or (len(enc) - 16) % 16:
            conn.sendall(alert(0x14))
            return
        plain = aes_cbc_decrypt(client_key, enc[:16], enc[16:])
        if not plain:
            conn.sendall(alert(0x14))
            return
        pad = plain[-1]
        too_long = pad + 1 + 20 > len(plain)
        conn.sendall(alert(0x16 if (VULN and too_long) else 0x14))
    except (OSError, ConnectionError, struct.error, IndexError, subprocess.SubprocessError):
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
