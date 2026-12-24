#!/usr/bin/env python3
"""Horovod rendezvous server mock. Nothing is ever unpickled: the three probe
shapes are recognised as text and simulated (sleep / HTTP callback).

HOROVOD_MODE: vuln (elastic handler), patched (rendezvous handler that only
stores the body), other (unrelated HTTP server answering everything).
"""
import base64
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("HOROVOD_MODE", "patched")
CACHE = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "SimpleHTTP/0.6"

    def log_message(self, *args):
        pass

    def _status(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _key(self):
        parts = self.path.split("/")
        return tuple(parts[1:]) if len(parts) == 3 else None

    def do_GET(self):
        if MODE == "other":
            return self._status(200, b"<html>It works</html>")
        key = self._key()
        if key is None:
            return self._status(400)
        if MODE == "vuln" and key[0] == "rank_and_size" and ":" not in key[1]:
            self.close_connection = True
            return None
        value = CACHE.get(key)
        return self._status(404) if value is None else self._status(200, value)

    def do_DELETE(self):
        if MODE == "other":
            return self._status(404, b"Not found")
        CACHE.pop(self._key(), None)
        self._status(200)

    def do_PUT(self):
        value = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._status(405, b"Method not allowed")
        key = self._key()
        if key is None:
            return self._status(400)
        if MODE == "vuln" and key[0] == "worker_addresses":
            return self._simulate(base64.b64decode(value).decode("latin-1"))
        CACHE[key] = value
        self._status(200)

    def _simulate(self, obj):
        sleep = re.match(r"ctime\nsleep\n\(I(\d+)\n", obj)
        if sleep:
            time.sleep(min(int(sleep.group(1)), 10))
        url = re.match(r"curllib\.request\nurlopen\n\(S'([^']+)'\n", obj)
        if url and url.group(1).startswith("http://"):
            try:
                urllib.request.urlopen(url.group(1), timeout=5).close()
            except OSError:
                pass
        # The real handler raises while unpacking the result: no HTTP reply.
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
