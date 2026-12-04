#!/usr/bin/env python3
"""FreeBSD telnetd mock — CVE-2011-4862 (encrypt option keyid overflow).

Raw Telnet on TCP/23 (no HTTP). It reproduces how FreeBSD's telnetd opens a
session: IAC DO AUTHENTICATION first, then (when built with encryption)
IAC WILL ENCRYPT plus DO TTYPE/TSPEED/XDISPLOC/NEW-ENVIRON/OLD-ENVIRON, then
WILL SGA / DO ECHO / DO LINEMODE / DO NAWS / WILL STATUS / DO LFLOW — each
round waiting for the client's answer — and only then WILL ECHO, the
"FreeBSD/<arch> (<host>) (pts/N)" banner and "login:". A client that sends
IAC SB ENCRYPT IS DES_CFB64 FB64_IV <iv> IAC SE gets the server's
IAC SB ENCRYPT REPLY DES_CFB64 FB64_IV_OK IAC SE, as real telnetd does.
Nothing is ever executed and the mock never crashes: the feed only checks
that the encryption option (the vulnerable code) answers.

FREEBSD_MODE
  vuln     telnetd built with encryption support (FreeBSD 7.x/8.x default).
  patched  telnetd without encryption support: no ENCRYPT option offered and
           SB ENCRYPT is ignored (the vulnerable code is not there).
FREEBSD_BANNER  replaces the banner line (e.g. a Linux telnetd banner).
FREEBSD_NEGOTIATE  "0" prints the banner at once, without option negotiation.
FREEBSD_DELAY  seconds to wait before the first byte (reverse DNS lookup of the
               client, inetd fork), e.g. "1.5".
"""
import os
import socket
import threading
import time

MODE = os.environ.get("FREEBSD_MODE", "patched")
ENCRYPTION = MODE == "vuln"
PORT = int(os.environ.get("TELNET_PORT", "23"))
BANNER = os.environ.get("FREEBSD_BANNER") or "FreeBSD/amd64 (scanme.example.org) (pts/0)"
NEGOTIATE = os.environ.get("FREEBSD_NEGOTIATE", "1") != "0"
DELAY = float(os.environ.get("FREEBSD_DELAY", "0") or 0)

IAC, SB, SE = 0xFF, 0xFA, 0xF0
ENCRYPT = 0x26
ENC_IS, ENC_REPLY = 0x00, 0x02
DES_CFB64, FB64_IV, FB64_IV_OK = 0x01, 0x01, 0x02


class Session:
    def __init__(self, conn):
        self.conn = conn
        self.pending = b""

    def feed(self, data):
        """Answer any SB ENCRYPT IS in the client's bytes."""
        self.pending += data
        buf = self.pending
        i = 0
        while True:
            j = buf.find(bytes([IAC, SB]), i)
            if j < 0:
                break
            k = buf.find(bytes([IAC, SE]), j + 2)
            if k < 0:
                self.pending = buf[j:]
                return
            body = buf[j + 2:k]
            if (ENCRYPTION and len(body) >= 3 and body[0] == ENCRYPT and body[1] == ENC_IS
                    and body[2] == DES_CFB64 and len(body) >= 4 and body[3] == FB64_IV):
                self.conn.sendall(bytes([IAC, SB, ENCRYPT, ENC_REPLY, DES_CFB64, FB64_IV_OK, IAC, SE]))
            i = k + 2
        self.pending = b""

    def wait(self):
        """Block until the client sends something (telnetd's ttloop)."""
        data = self.conn.recv(4096)
        if not data:
            raise ConnectionError
        self.feed(data)

    def run(self):
        if DELAY:
            time.sleep(DELAY)
        if NEGOTIATE:
            self.conn.sendall(bytes([IAC, 0xFD, 0x25]))  # DO AUTHENTICATION
            self.wait()
            opts = b""
            if ENCRYPTION:
                opts += bytes([IAC, 0xFB, ENCRYPT])
            for o in (0x18, 0x20, 0x23, 0x27, 0x24):
                opts += bytes([IAC, 0xFD, o])
            self.conn.sendall(opts)
            self.wait()
            # telnet(): WILL SGA, DO ECHO, DO LINEMODE, DO NAWS, WILL STATUS, DO LFLOW
            self.conn.sendall(bytes.fromhex("fffb03fffd01fffd22fffd1ffffb05fffd21"))
            self.wait()
            self.conn.sendall(bytes([IAC, 0xFB, 0x01]))  # WILL ECHO
        self.conn.sendall(f"\r\n\r\n{BANNER}\r\n\r\nlogin: ".encode())
        while True:
            data = self.conn.recv(4096)
            if not data:
                break
            self.feed(data)
            if b"\n" in data or b"\r" in data:
                self.conn.sendall(b"Password:")


def handle(conn):
    try:
        Session(conn).run()
    except (OSError, ConnectionError):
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
