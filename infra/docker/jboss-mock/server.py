#!/usr/bin/env python3
# Mock for CVE-2017-12149 (JBoss HTTPInvoker ReadOnlyAccessFilter deserialization RCE).
#
# Vuln mode simulates an unsecured JBoss AS whose ReadOnlyAccessFilter feeds the body of
# a POST to /invoker/readonly straight into ObjectInputStream.readObject():
#
#   * POST /invoker/readonly — the real-exploitation path. The mock inspects the body:
#     only if it is a genuine Java serialized object (serialization magic ac ed 00 05)
#     AND carries an embedded http:// URL does it "deserialize" it, which for the
#     noctis URLDNS-style gadget means performing the outbound lookup the reconstructed
#     java.net.URL triggers — i.e. a single benign HTTP GET to that URL (the OOB
#     beacon). A plain fingerprint POST that is not a real serialized object does NOT
#     beacon, so only a true deserialization payload is confirmed.
#   * GET /invoker/readonly (and JMXInvokerServlet) — the inert exposure signature:
#     answers unauthenticated with Content-Type application/x-java-serialized-object.
#
# Patched mode simulates a server with the invoker war undeployed / ReadOnlyAccessFilter
# removed: the invoker endpoints return 404 (GET) or 403 (POST) and NEVER beacon.
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JBOSS_MODE", "patched") == "vuln"

INVOKER_PATHS = ("/invoker/readonly", "/invoker/JMXInvokerServlet")

# Java serialization stream header (ObjectOutputStream): STREAM_MAGIC + STREAM_VERSION.
SER_MAGIC = b"\xac\xed\x00\x05"

# Inert placeholder standing in for the JBoss MarshalledInvocation response on a GET.
# Plain text, NOT a real serialized object.
INVOKER_STREAM = "NOCTIS_JBOSS_CONFIRMED jboss-http-invoker MarshalledInvocation (inert placeholder)"

HOME_PAGE = (
    "<html><head><title>Welcome to JBoss AS</title></head>"
    "<body><h1>Welcome to JBoss</h1><p>JBoss Application Server</p></body></html>"
)


def _extract_url(body):
    """Pull the attacker-controlled URL out of the serialized java.net.URL gadget the
    way a real deserializer would: the URL is a length-prefixed TC_STRING (0x74 + u16
    length + UTF-8 bytes), so we locate the "http://" value string and slice exactly the
    declared number of bytes — never over-reading into the trailing stream markers."""
    i = body.find(b"http://")
    if i < 2:
        return None
    length = int.from_bytes(body[i - 2:i], "big")
    if length < 7 or i + length > len(body):
        return None
    return body[i:i + length].decode("latin-1")


def _deserialize_lookup(body):
    """Simulate the target deserializing the URLDNS gadget: if the body is a real Java
    serialized object embedding an http:// URL, perform the single outbound lookup that
    reconstructing the java.net.URL key triggers. Returns True if a beacon was sent."""
    if not body.startswith(SER_MAGIC):
        return False
    target = _extract_url(body)
    if not target:
        return False
    try:
        urllib.request.urlopen(target, timeout=5)
    except Exception:
        pass
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return self.path.split("?", 1)[0].rstrip("/") or "/"

    def do_GET(self):
        path = self._path()
        if path in INVOKER_PATHS:
            if VULN_MODE:
                # Unsecured invoker: reachable unauthenticated, answers with the
                # invocation-stream content type (inert exposure signature).
                self._send(200, INVOKER_STREAM, ct="application/x-java-serialized-object")
            else:
                # Patched: invoker undeployed / filtered.
                self._send(404, "<html><body>Not Found</body></html>", ct="text/html")
        elif path == "/":
            self._send(200, HOME_PAGE, ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def do_POST(self):
        path = self._path()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else b""
        if path in INVOKER_PATHS:
            if VULN_MODE:
                # ReadOnlyAccessFilter feeds the body to readObject(): deserializing the
                # URLDNS gadget triggers the embedded outbound lookup (the OOB beacon).
                self._deserialize_lookup(body)
                self._send(200, INVOKER_STREAM, ct="application/x-java-serialized-object")
            else:
                # Patched: the invoker rejects unauthenticated POSTs and never beacons.
                self._send(403, "<html><body>Forbidden</body></html>", ct="text/html")
        else:
            self._send(404, "<html><body>Not Found</body></html>", ct="text/html")

    def _deserialize_lookup(self, body):
        return _deserialize_lookup(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
