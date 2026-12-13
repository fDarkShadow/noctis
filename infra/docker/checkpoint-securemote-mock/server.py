#!/usr/bin/env python3
"""Check Point FireWall-1 SecureRemote topology service mock (TCP 256/264).

Consumer: checkpoint/CVE-2001-1303.

Reads one SecuRemote frame (a 20-byte header whose last 4 bytes give the length
of the S-expression that follows, then the expression) and answers a
"(topology-request ...)" the way a firewall that responds to unauthenticated
topology requests does: a frame whose text is a "(\\n\\t:reply ...)" S-expression.
Nothing real is modelled beyond that shape.

SECUREMOTE_MODE=vuln      answers the topology request with a ":reply" frame.
SECUREMOTE_MODE=patched   unauthenticated topology requests disabled: the
                          connection is closed without a reply.
SECUREMOTE_MODE=refuse    answers with a "(:reject ...)" frame (no ":reply").
SECUREMOTE_MODE=echo      sends the request frame back unchanged (an echo
                          service, or an unrelated listener).
SECUREMOTE_PORT           listening port (default 264).
"""
import os
import socket
import struct
import threading

MODE = os.environ.get("SECUREMOTE_MODE", "patched")
PORT = int(os.environ.get("SECUREMOTE_PORT", "264"))

REPLY = (
    b"(\n\t:reply (\n"
    b"\t\t:type (topology)\n"
    b"\t\t:name (fw1-gateway)\n"
    b"\t\t:networks (\n"
    b"\t\t\t: (internal-lan :ipaddr (10.1.0.0) :netmask (255.255.0.0))\n"
    b"\t\t\t: (dmz :ipaddr (192.168.50.0) :netmask (255.255.255.0))\n"
    b"\t\t)\n"
    b"\t\t:users (\n\t\t\t: (admin)\n\t\t\t: (backup-operator)\n\t\t)\n"
    b"\t)\n)\n\x00"
)
REJECT = b"(\n\t:reject (\n\t\t:reason (unauthenticated topology requests are not allowed)\n\t)\n)\n\x00"


def frame(body):
    # 4-byte tag, 4-byte constant, 4-byte flags, 4-byte id, 4-byte length, text
    head = struct.pack(">IIII", 0x41000000, 0x02590521, 4, 0xD57A9DF6)
    return head + struct.pack(">I", len(body)) + body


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
        c.settimeout(10)
        head = recv_exact(c, 20)
        if head is None:
            return
        length = struct.unpack(">I", head[16:20])[0]
        body = recv_exact(c, min(length, 4096)) or b""
        if b"(topology-request" not in body:
            return
        if MODE == "vuln":
            c.sendall(frame(REPLY))
        elif MODE == "refuse":
            c.sendall(frame(REJECT))
        elif MODE == "echo":
            c.sendall(head + body)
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
