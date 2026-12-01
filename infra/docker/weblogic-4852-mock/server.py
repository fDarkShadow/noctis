#!/usr/bin/env python3
"""Oracle WebLogic Server mock for CVE-2015-4852 (noctis).

Like a real WebLogic listen port, one socket speaks both HTTP and T3: a
connection whose first line starts with "t3 " gets a T3 HELO, anything else is
handled as HTTP.

After the HELO the mock reads one T3 message (4-byte big-endian length, then
the body). The vulnerable mode stands in for WebLogic + Commons Collections
3.1: when the body holds a Java serialization stream (ac ed 00 05) with a
Commons Collections InvokerTransformer chain (URL constructor + openStream),
it "runs" the chain the way the noctis feed builds it — it performs an HTTP GET of the http(s) URL passed as a
TC_STRING argument in the stream.

WEBLOGIC_MODE:
  vuln      HELO 10.3.6.0 (affected), runs the gadget chain.
  filtered  HELO 10.3.6.0 (affected release string) but the January 2016
            class filter is in place: the gadget is rejected, no callback.
            Proves the OOB path never falls back to the version.
  patched   HELO 12.2.1.4.0 (fixed release), gadget rejected, no callback.
"""
import os
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBLOGIC_MODE", "patched")
if MODE not in ("vuln", "filtered", "patched"):
    raise SystemExit("unknown WEBLOGIC_MODE: %r" % MODE)
VERSION = "12.2.1.4.0" if MODE == "patched" else "10.3.6.0"

JAVA_MAGIC = b"\xac\xed\x00\x05"
GADGET_CLASS = b"org.apache.commons.collections.functors.InvokerTransformer"
# The feed's chain: URL.class.getConstructor(String).newInstance(url).openStream()
CHAIN_MARKERS = (b"java.net.URL", b"getConstructor", b"newInstance", b"openStream")
# TC_STRING (0x74) + u16 length + "http://" or "https://"
URL_STRING = re.compile(rb"\x74(..)(https?://)", re.S)
MAX_MSG = 1 << 20


def gadget_url(body):
    """URL argument of a Commons Collections chain in a T3 message, or None."""
    start = body.find(JAVA_MAGIC)
    if start < 0:
        return None
    stream = body[start:]
    if GADGET_CLASS not in stream or not all(k in stream for k in CHAIN_MARKERS):
        return None
    for m in URL_STRING.finditer(body, start):
        n = int.from_bytes(m.group(1), "big")
        raw = body[m.start(2):m.start(2) + n]
        if len(raw) == n:
            return raw.decode("latin-1")
    return None


def fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read(256)
    except Exception:
        pass


def read_exact(rfile, n):
    data = b""
    while len(data) < n:
        chunk = rfile.read(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def parse_request(self):
        # T3 shares the HTTP port: answer the handshake instead of parsing HTTP.
        if not self.raw_requestline.startswith(b"t3 "):
            return super().parse_request()
        self.close_connection = True
        while True:
            line = self.rfile.readline(1024)
            if not line or line in (b"\n", b"\r\n"):
                break
        self.wfile.write(("HELO:%s.false\nAS:2048\nHL:19\nMS:10000000\n\n" % VERSION).encode())
        self.wfile.flush()
        try:
            self.connection.settimeout(10)
            head = read_exact(self.rfile, 4)
            if len(head) == 4:
                length = int.from_bytes(head, "big")
                if 4 < length <= MAX_MSG:
                    body = read_exact(self.rfile, length - 4)
                    url = gadget_url(body)
                    if url and MODE == "vuln":
                        threading.Thread(target=fetch, args=(url,), daemon=True).start()
        except OSError:
            pass
        return False

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "<html><body><h1>Error 404--Not Found</h1></body></html>", "text/html")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
