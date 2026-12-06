#!/usr/bin/env python3
"""Minimal PoPToP pptpd control-connection mock (TCP 1723).

Consumer: poptop/CVE-2003-0213.

Pure byte-level simulation of pptpctrl's read_pptp_header() loop (pptpd
ctrlpacket.c). Nothing is executed.

Every control packet starts with a u16be length that includes itself.
  - Start-Control-Connection-Request (ctrl type 1) → 156-byte
    Start-Control-Connection-Reply: version 1.0, result 1, firmware 0x0001,
    hostname "local", vendor PPTP_VENDOR (pptpd hard-codes "linux").
  - Echo-Request (ctrl type 5) → 20-byte Echo-Reply carrying the request's
    identifier.
  - other valid packets: no reply.

Environment:
  PPTP_MODE=vuln     before PoPToP 1.1.3-20030409 / 1.1.4-b3: only an upper
                     bound on the length. A length of 0 or 1 makes the next
                     read size negative (huge as size_t): the control process
                     blocks reading whatever arrives into its 220-byte packet
                     buffer, never completes the packet and never replies, and
                     keeps the connection open. Past 220 buffered bytes the
                     real process overflows its stack buffer: the mock then
                     drops the connection (the feed never sends that much).
                     This is a 32-bit pptpd: a 64-bit build gets EFAULT from
                     read() and closes like a fixed release.
  PPTP_MODE=patched  fixed releases: a length <= 10 or > 220 loses sync and
                     the control connection is closed at once.
  PPTP_VENDOR        vendor string of the reply (default "linux").
  PPTP_CLOSE_DELAY_MS  patched: delay before closing on a bad length (a slow
                     server must still be reported clean).
  PPTP_PORT          listen port (default 1723).
"""
import os
import socket
import struct
import threading
import time

VULN = os.environ.get("PPTP_MODE", "patched") == "vuln"
VENDOR = os.environ.get("PPTP_VENDOR", "linux").encode()
CLOSE_DELAY = int(os.environ.get("PPTP_CLOSE_DELAY_MS", "0")) / 1000.0
PORT = int(os.environ.get("PPTP_PORT", "1723"))

MAGIC = 0x1A2B3C4D
MAX_PKT = 220


def ctrl_header(length, ctrl_type):
    return struct.pack(">HHIHH", length, 1, MAGIC, ctrl_type, 0)


def sccrp():
    body = struct.pack(">HBBIIHH", 0x0100, 1, 0, 0, 0, 1, 0x0001)
    body += b"local".ljust(64, b"\0") + VENDOR[:64].ljust(64, b"\0")
    return ctrl_header(12 + len(body), 2) + body


def echo_rply(identifier):
    return ctrl_header(20, 6) + struct.pack(">IBBH", identifier, 1, 0, 0)


def recv_exact(c, n):
    data = b""
    while len(data) < n:
        chunk = c.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def handle(c):
    try:
        while True:
            head = recv_exact(c, 2)
            if head is None:
                return
            length = struct.unpack(">H", head)[0]
            if length > MAX_PKT:
                return
            if not VULN and length <= 10:
                if CLOSE_DELAY:
                    time.sleep(CLOSE_DELAY)
                return
            if length < 2:
                # read(fd, packet + 2, length - 2): a negative size. Block
                # and buffer whatever arrives; the packet never completes.
                buffered = 2
                while True:
                    chunk = c.recv(4096)
                    if not chunk:
                        return
                    buffered += len(chunk)
                    if buffered > MAX_PKT:
                        return  # stack buffer overflowed: process dies
            rest = recv_exact(c, length - 2)
            if rest is None:
                return
            pkt = head + rest
            if len(pkt) < 12:
                return
            _, _, magic, ctrl_type, _ = struct.unpack(">HHIHH", pkt[:12])
            if magic != MAGIC:
                return
            if ctrl_type == 1:
                c.sendall(sccrp())
            elif ctrl_type == 5 and len(pkt) >= 16:
                c.sendall(echo_rply(struct.unpack(">I", pkt[12:16])[0]))
    except OSError:
        pass
    finally:
        c.close()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", PORT))
    srv.listen(16)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
