#!/usr/bin/env python3
"""Generic IMAP / POP3 / NNTP / SSH greeting mock for remote-banner (version-by-greeting) feeds.

Raw TCP (no HTTP): sends $MAIL_BANNER as the greeting and answers the few
commands a probe may send with a refusal. Nothing else is modelled — the feeds
only read the greeting.

MAIL_PROTO   imap (default, TCP/143) | pop3 (TCP/110) | nntp (TCP/119) | ssh (TCP/22) | smtp (TCP/25) | rtsp (TCP/554)
MAIL_BANNER  full greeting line, e.g. "* OK IMAP4 ready", "+OK POP3 ready", "200 NNTP ready" or "SSH-1.99-OpenSSH_3.1p1"
MAIL_MODE    vuln | patched — only selects the default greeting.
"""
import os
import socket
import threading

PROTO = os.environ.get("MAIL_PROTO", "imap")
MODE = os.environ.get("MAIL_MODE", "patched")
PORT = int(os.environ.get("MAIL_PORT", {"pop3": "110", "nntp": "119", "ssh": "22", "smtp": "25", "rtsp": "554"}.get(PROTO, "143")))
OK = {"pop3": "+OK", "nntp": "200", "smtp": "220"}.get(PROTO, "* OK")
DEFAULT = {
    "vuln": OK + " Noctis banner mock ready (vulnerable build 1.0)",
    "patched": OK + " Noctis banner mock ready (fixed build 9.9)",
}
BANNER = os.environ.get("MAIL_BANNER") or DEFAULT.get(MODE, DEFAULT["patched"])


def handle(conn):
    conn.settimeout(10)
    f = conn.makefile("rb")
    try:
        if PROTO == "rtsp":
            # no greeting: answer every request with an RTSP reply whose Server header is $MAIL_BANNER
            f.readline(4096)
            conn.sendall(("RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\nServer: " + BANNER + "\r\n\r\n").encode("latin-1"))
            return
        conn.sendall((BANNER + "\r\n").encode("latin-1"))
        while True:
            raw = f.readline(4096)
            if not raw:
                break
            parts = raw.decode("latin-1").split()
            if not parts:
                continue
            if PROTO == "ssh":
                break
            if PROTO == "smtp":
                if parts[0].upper() == "QUIT":
                    conn.sendall(b"221 closing connection\r\n")
                    break
                conn.sendall(b"502 command not implemented\r\n")
            elif PROTO == "nntp":
                if parts[0].upper() == "QUIT":
                    conn.sendall(b"205 closing connection\r\n")
                    break
                conn.sendall(b"500 command not recognized\r\n")
            elif PROTO == "pop3":
                if parts[0].upper() == "QUIT":
                    conn.sendall(b"+OK bye\r\n")
                    break
                conn.sendall(b"-ERR command refused\r\n")
            else:
                tag = parts[0]
                cmd = parts[1].upper() if len(parts) > 1 else ""
                if cmd == "LOGOUT":
                    conn.sendall(f"* BYE\r\n{tag} OK LOGOUT completed\r\n".encode())
                    break
                conn.sendall(f"{tag} NO command refused\r\n".encode())
    except OSError:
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
