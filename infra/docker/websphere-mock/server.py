#!/usr/bin/env python3
# Mock for IBM WebSphere Application Server SOAP admin connector
# (CVE-2015-7450). Two behaviours, mirroring a real WAS:
#
#   1. REAL-exploitation path (Method 1, OOB). On a POST to the
#      urn:AdminService connector carrying a base64 serialized Java object (a
#      Commons-Collections gadget), the VULN mock simulates the vulnerable
#      AdminService deserialization sink: it base64-decodes the object, extracts
#      the outbound lookup URL embedded in the gadget's exec argv, and performs
#      that single HTTP GET (the benign OOB beacon) — exactly the effect a real
#      vulnerable WAS produces when it runs the gadget. The PATCHED mock applies
#      the PI53379 deserialization filter: it rejects the object and never calls
#      back. The mock performs NO real deserialization and executes no command
#      beyond this one outbound GET (same model as the log4shell OOB mock).
#
#   2. Inert fingerprint path (Method 2, no OOB). On a benign SOAP AdminService
#      envelope carrying the feed's per-run nonce (no serialized object), both
#      modes answer an HTTP 500 SOAP fault reflecting the nonce; VULN advertises
#      a build in the vulnerable range (8.5.5.7 < fix 8.5.5.8), PATCHED a fixed
#      build (8.5.5.8). A control POST without SOAPAction: urn:AdminService
#      reflects nothing.
import base64
import os
import re
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WEBSPHERE_MODE", "patched") == "vuln"

# Vulnerable mock advertises a build below the CVE-2015-7450 fix level (PI53379
# landed in 8.5.5.8); the patched mock advertises the fixed build.
WAS_BUILD = "8.5.5.7" if VULN_MODE else "8.5.5.8"

_NONCE_RE = re.compile(r"noctis[0-9a-f]{32}")
# A base64 blob long enough to be the serialized gadget (never matches the
# short nonce probe body).
_B64_RE = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
# The outbound lookup URL embedded (as cleartext) in the gadget's exec argv.
# The path is the noctis OOB token — a UUID (hex + hyphens) — which is bounded
# in the raw serialized stream by the next object's tag byte (0x74 't', not a
# hex char), so a hex/hyphen token charset stops cleanly at the string boundary.
_URL_RE = re.compile(rb"https?://([0-9A-Za-z._:\[\]-]+)/([0-9a-fA-F-]{8,})")

_WELCOME = (
    "<html><head><title>IBM WebSphere Application Server</title></head>"
    "<body><h1>WebSphere Application Server</h1></body></html>"
)


def _extract_gadget_url(body):
    """Return the outbound lookup URL carried by a base64 serialized Java object
    in the SOAP body, or None. Matches a vulnerable AdminService that would
    deserialize the object and run its exec argv."""
    for b64 in _B64_RE.findall(body):
        try:
            raw = base64.b64decode(b64, validate=True)
        except Exception:
            continue
        # Java serialization stream magic: 0xAC 0xED 0x00 0x05
        if not raw.startswith(b"\xac\xed\x00\x05"):
            continue
        m = _URL_RE.search(raw)
        if m:
            return m.group(0).decode("latin-1")
    return None


def _beacon(url):
    """Fire the single benign OOB GET the deserialized gadget would perform."""
    def _go():
        try:
            urllib.request.urlopen(url, timeout=5)
        except Exception:
            pass
    threading.Thread(target=_go, daemon=True).start()


def _soap_fault(nonce):
    # Benign HTTP 500 SOAP fault — the normal reply a WAS SOAP connector gives
    # to an incomplete/benign urn:AdminService call. Reflects the per-run nonce
    # and advertises the build line the feed parses.
    reflected = "NOCTIS_NONCE:" + nonce if nonce else "NOCTIS_NONCE:none"
    return (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<SOAP-ENV:Body><SOAP-ENV:Fault>"
        "<faultcode>SOAP-ENV:Server</faultcode>"
        "<faultstring>Error reading AdminService request (incomplete envelope)</faultstring>"
        "<detail>"
        "<ns1:WASFault xmlns:ns1=\"urn:AdminService\">"
        "WAS-Build-Version: " + WAS_BUILD + " "
        + reflected + " "
        + ("NOCTIS_WEBSPHERE_CONFIRMED" if VULN_MODE else "NOCTIS_WEBSPHERE_PATCHED")
        + "</ns1:WASFault>"
        "</detail>"
        "</SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>"
    )


def _deser_reply(blocked):
    # Reply to a serialized-object POST. VULN: a generic AdminService fault
    # (the object was accepted/deserialized). PATCHED: an explicit rejection
    # standing in for the PI53379 serialization lookahead/filter.
    note = ("Deserialization of inbound object rejected (filter)"
            if blocked else "AdminService invoke processed")
    return (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<SOAP-ENV:Body><SOAP-ENV:Fault>"
        "<faultcode>SOAP-ENV:Server</faultcode>"
        "<faultstring>" + note + "</faultstring>"
        "<detail><ns1:WASFault xmlns:ns1=\"urn:AdminService\">"
        "WAS-Build-Version: " + WAS_BUILD + "</ns1:WASFault></detail>"
        "</SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "WebSphere Application Server/" + WAS_BUILD)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return ""
        try:
            return self.rfile.read(length).decode("utf-8", "replace")
        except Exception:
            return ""

    def do_GET(self):
        self._send(200, _WELCOME, ct="text/html")

    def do_POST(self):
        body = self._read_body()
        soap_action = (self.headers.get("SOAPAction", "") or "").strip('"')

        # Only the AdminService connector does anything interesting.
        if "urn:AdminService" not in soap_action:
            self._send(404, "Not found")
            return

        # Method 1: serialized Java object (deserialization RCE vector).
        gadget_url = _extract_gadget_url(body)
        if gadget_url is not None:
            if VULN_MODE:
                # Vulnerable AdminService deserializes the object → the gadget's
                # single benign lookup fires.
                _beacon(gadget_url)
                self._send(500, _deser_reply(blocked=False),
                           ct="text/xml; charset=utf-8")
            else:
                # Patched: deserialization filter rejects it, no callback.
                self._send(500, _deser_reply(blocked=True),
                           ct="text/xml; charset=utf-8")
            return

        # Method 2: benign nonce probe → inert SOAP fault with build line.
        m = _NONCE_RE.search(body)
        nonce = m.group(0) if m else None
        self._send(500, _soap_fault(nonce), ct="text/xml; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
