#!/usr/bin/env python3
"""Xorbits Xoscar actor pool mock (CVE-2026-49950). Nothing is ever unpickled:
the two probe pickles the feed sends are recognised by shape."""
import os
import re
import socketserver
import struct
import time
import urllib.request

# vuln: unpickles the header (sleep / URL fetch), then closes.
# patched: XOSCAR_AUTH_KEY set, an unsigned frame is rejected at once.
# hold: unrelated service that keeps every connection open for a few seconds.
# throttle: unrelated service that closes the first connection at once and
# delays every later one.
MODE = os.environ.get("XOSCAR_MODE", "patched")
PORT = 13777


class Handler(socketserver.StreamRequestHandler):
    timeout = 20

    def handle(self):
        if MODE == "throttle":
            self.server.seen += 1
            if self.server.seen > 1:
                time.sleep(4)
            return
        if MODE == "hold":
            time.sleep(4)
            return
        prefix = self.rfile.read(11)
        if len(prefix) != 11:
            return
        version, length, _ = struct.unpack("<BQH", prefix)
        if version != 1 or length > 4096 or MODE != "vuln":
            return
        header = self.rfile.read(length)
        sleep = re.fullmatch(rb"ctime\nsleep\n\(I(\d)\ntR\.", header)
        if sleep:
            time.sleep(int(sleep.group(1)))
            return
        fetch = re.fullmatch(rb"curllib\.request\nurlopen\n\(V(http://[^\n]+)\nNI5\ntR\.", header)
        if fetch:
            try:
                urllib.request.urlopen(fetch.group(1).decode(), timeout=5).read()
            except OSError:
                pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    seen = 0


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
