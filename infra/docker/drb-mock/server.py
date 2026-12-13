#!/usr/bin/env python3
"""Distributed Ruby (DRb) TCP 8787 mock: front.instance_eval over Ruby marshal frames.

DRB_MODE:
  vuln     $SAFE = 0: instance_eval of a backtick `echo NOCTIS$((a+b))` returns its output
  patched  $SAFE >= 1: the call fails with a SecurityError (success flag false)
  echo     honeypot that sends back every byte it receives
"""
import os
import re
import socketserver
import struct

MODE = os.environ.get("DRB_MODE", "patched")
PORT = int(os.environ.get("DRB_PORT", "8787"))


def frame(data):
    return struct.pack(">I", len(data)) + data


def marshal_str(s):
    b = s.encode()
    return b"\x04\x08I\"" + bytes([len(b) + 5]) + b + b"\x06:\x06ET"


def read_exact(sock, n):
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            return None
        out += chunk
    return out


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(5)
        frames, raw = [], b""
        try:
            while len(frames) < 5:
                hdr = read_exact(sock, 4)
                if hdr is None:
                    break
                n = struct.unpack(">I", hdr)[0]
                body = read_exact(sock, n) if n else b""
                if body is None:
                    break
                raw += hdr + body
                frames.append(body)
        except OSError:
            pass
        if MODE == "echo":
            sock.sendall(raw)
            return
        if len(frames) < 5 or b"instance_eval" not in frames[1]:
            return
        if MODE == "vuln":
            m = re.search(rb"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)", frames[3])
            out = "NOCTIS%d\n" % (int(m.group(1)) + int(m.group(2))) if m else ""
            sock.sendall(frame(b"\x04\x08T") + frame(marshal_str(out)))
        else:
            sock.sendall(frame(b"\x04\x08F") + frame(marshal_str("SecurityError: Insecure operation - instance_eval")))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
