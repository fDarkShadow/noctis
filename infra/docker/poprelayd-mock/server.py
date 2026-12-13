#!/usr/bin/env python3
"""poprelayd + Sendmail SMTP mock for CVE-2001-1075 (relay-after-POP-login log poisoning).

vuln:     Sendmail 8.x, external RCPT denied ("Relaying denied. Please check your
          mail first."), but a MAIL FROM that carries a forged
          `POP login by user "x" at (IP) ...` text reaches the log; poprelayd
          then whitelists IP, which relays from that moment on (RCPT -> 250).
patched:  same server, the forged text is just a sender — relaying stays denied.
open:     relays for everybody from the start — must stay clean (generic open
          relay, not this flaw).
always:   denies the first four connections (source, baseline, control, decoy forge), then relays for any client whatever it
          sent (time/greylisting style flip) — must stay clean (control).
Only the envelope dialogue is modelled; DATA is refused.
"""
import os
import re
import socket
import threading

MODE = os.environ.get("POPRELAYD_MODE", "patched")
PORT = int(os.environ.get("SMTP_PORT", "25"))
HOSTNAME = "mail.noctis-mock"
DENY = b"550 5.7.1 Relaying denied. Please check your mail first.\r\n"

allowed = set()
conns = {"n": 0}
lock = threading.Lock()


def handle(conn, peer):
    with lock:
        conns["n"] += 1
        idx = conns["n"]
    conn.sendall(f"220 {HOSTNAME} ESMTP Sendmail 8.11.6; ready\r\n".encode())
    f = conn.makefile("rb")
    try:
        while True:
            line = f.readline()
            if not line:
                break
            cmd = line.decode("utf-8", "replace").strip()
            up = cmd.upper()
            if up.startswith("EHLO") or up.startswith("HELO"):
                conn.sendall(f"250-{HOSTNAME} Hello [{peer}], pleased to meet you\r\n250 SIZE\r\n".encode())
            elif up.startswith("MAIL FROM"):
                m = re.search(r'POP login by user "[^"]*"\s+at \(([0-9.]+)\)', cmd)
                if m and MODE == "vuln":
                    with lock:
                        allowed.add(m.group(1))
                        # Behind container NAT the client address seen here can
                        # differ from the one it forged; TEST-NET-1 stays a decoy.
                        if not m.group(1).startswith("192.0.2."):
                            allowed.add(peer)
                conn.sendall(b"250 2.1.0 Sender ok\r\n")
            elif up.startswith("RCPT TO"):
                with lock:
                    ok = (
                        MODE == "open"
                        or (MODE == "vuln" and peer in allowed)
                        or (MODE == "always" and idx >= 5)
                    )
                conn.sendall(b"250 2.1.5 Recipient ok\r\n" if ok else DENY)
            elif up.startswith("QUIT"):
                conn.sendall(b"221 2.0.0 Bye\r\n")
                break
            else:
                conn.sendall(b"502 5.5.2 Command not implemented\r\n")
    finally:
        conn.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr[0]), daemon=True).start()


if __name__ == "__main__":
    main()
