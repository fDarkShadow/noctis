#!/usr/bin/env python3
"""SAProuter mock (NI framing, port 3299).
vuln: ROUTER_ADM info request answered with text frames + zero-length terminator.
patched: answers with an NI_RTERR error frame."""
import os, socket, struct, threading
VULN = os.environ.get("SAPROUTER_MODE", "patched") == "vuln"
PORT = int(os.environ.get("SAPROUTER_PORT", "3299"))

def frame(b): return struct.pack(">I", len(b)) + b

def handle(c):
    try:
        c.settimeout(5)
        hdr = c.recv(4)
        if len(hdr) < 4: return
        n = struct.unpack(">I", hdr)[0]
        data = b""
        while len(data) < n:
            chunk = c.recv(n - len(data))
            if not chunk: return
            data += chunk
        if not data.startswith(b"ROUTER_ADM"): return
        if VULN:
            c.sendall(frame(b"SAProuter 39.3 patch 4\n") + frame(b"connections: 2\n") + struct.pack(">I", 0))
        else:
            c.sendall(frame(b"NI_RTERR\0\0 route permission denied\0"))
    except OSError:
        pass
    finally:
        c.close()

def main():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", PORT)); s.listen(16)
    while True:
        c, _ = s.accept(); threading.Thread(target=handle, args=(c,), daemon=True).start()

if __name__ == "__main__":
    main()
