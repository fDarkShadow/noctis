"""Mock SSH server for the algorithm checks: version exchange and KEXINIT only.

Vuln mode: SHA-1 key exchange, ssh-rsa/ssh-dss, CBC/3DES, MD5/SHA-1 MACs, no post-quantum.
Patched mode: modern algorithms with an ML-KEM hybrid.
"""
import os
import socket
import struct
import threading

VULN_MODE = os.environ.get("SSH_MOCK_MODE", "patched") == "vuln"
PORT = int(os.environ.get("PORT", 22))

# Algorithm lists for the two modes
_KEX = (
    "curve25519-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1"
    if VULN_MODE
    else "mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com"
)
_HOSTKEY = "ssh-rsa,ssh-dss" if VULN_MODE else "ssh-ed25519,rsa-sha2-512"
_ENC = "aes128-cbc,3des-cbc,aes256-ctr" if VULN_MODE else "chacha20-poly1305@openssh.com,aes256-ctr"
_MAC = "hmac-md5,hmac-sha1" if VULN_MODE else "hmac-sha2-256-etm@openssh.com,umac-128@openssh.com"
_COMP = "none,zlib@openssh.com"


def _namelist(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">I", len(b)) + b


def _build_kexinit() -> bytes:
    kex = _KEX
    payload = bytes([20])  # SSH_MSG_KEXINIT
    payload += os.urandom(16)  # cookie
    payload += _namelist(kex)
    payload += _namelist(_HOSTKEY)
    payload += _namelist(_ENC)   # enc c2s
    payload += _namelist(_ENC)   # enc s2c
    payload += _namelist(_MAC)   # mac c2s
    payload += _namelist(_MAC)   # mac s2c
    payload += _namelist(_COMP)  # comp c2s
    payload += _namelist(_COMP)  # comp s2c
    payload += _namelist("")     # lang c2s
    payload += _namelist("")     # lang s2c
    payload += bytes([0])        # first_kex_follows
    payload += struct.pack(">I", 0)  # reserved

    # Padding to multiple of 8 bytes (minimum 4)
    total = 5 + len(payload)  # 4 (pkt_len field) + 1 (pad_len field) + payload
    pad = 8 - (total % 8)
    if pad < 4:
        pad += 8
    padding = os.urandom(pad)

    pkt_len = 1 + len(payload) + pad  # pad_len_field + payload + padding
    return struct.pack(">IB", pkt_len, pad) + payload + padding


KEXINIT_PKT = _build_kexinit()
BANNER = b"SSH-2.0-OpenSSH_9.5p1 Alpine Linux\r\n" if VULN_MODE else b"SSH-2.0-OpenSSH_9.6 Alpine Linux\r\n"


def handle(conn: socket.socket):
    try:
        conn.settimeout(15)
        conn.sendall(BANNER)
        # Like OpenSSH: KEXINIT only after the client identification string.
        if conn.recv(256).startswith(b"SSH-"):
            conn.sendall(KEXINIT_PKT)
            while conn.recv(256):
                pass
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    mode = "vuln" if VULN_MODE else "patched"
    print(f"SSH KEXINIT mock on :{PORT} (mode={mode})", flush=True)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(32)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
