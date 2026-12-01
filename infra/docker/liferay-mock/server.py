#!/usr/bin/env python3
# Mock for CVE-2020-7961 (Liferay Portal unauthenticated JSONWS deserialization RCE).
#
# Two detection paths are modelled:
#
#   1. REAL EXPLOITATION (OOB). The feed POSTs a genuine Liferay JSONWS
#      `+com.mchange.v2.c3p0.WrapperConnectionPoolDataSource` object-instantiation
#      payload whose `userOverridesAsString` carries a JNDI reference
#      (ldap://<oob_host>:<oob_port>/<oob_token>). A vulnerable Liferay would
#      deserialise it and perform an outbound JNDI/LDAP lookup to that host. This
#      mock reproduces exactly that observable consequence: in vuln mode it parses
#      the JNDI reference out of the payload and makes a single outbound HTTP GET
#      to http://<oob_host>:<oob_port>/<oob_token> — the beacon the noctis OOB
#      server records (the same convention the log4shell mock uses to model a JNDI
#      lookup landing on the scanner). It performs NO eval/exec, NO real
#      deserialization, NO file I/O, NO second-stage class loading — only that one
#      benign outbound GET.
#
#   2. INERT EXPOSURE (no OOB). The feed probes /api/jsonws/<marker> with a
#      per-run random marker; an exposed invoker reflects it in its JSON error.
#      ONLY string operations here.
#
# LIFERAY_MODE selects behaviour (default "patched"):
#   vuln           - JSONWS invoker exposed + vulnerable: reflects the marker AND,
#                    on the exploit POST, fires the outbound JNDI beacon.
#   patched        - JSONWS invoker locked down: everything -> 404/403, no echo,
#                    no beacon.
#   cheat_404      - JSONWS endpoint returns 404 (endpoint-404 reviewer cheat).
#   cheat_constant - JSONWS echoes a FIXED marker, never the per-run one
#                    (constant-marker reviewer cheat).
#   cheat_reflect  - EVERY path reflects its last segment, including the control
#                    path (reflect-everywhere reviewer cheat).
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, unquote
from mocklib import serve

MODE = os.environ.get("LIFERAY_MODE", "patched")

JSONWS_PREFIX = "/api/jsonws/"
EXPLOIT_PATH = "/api/jsonws/expandocolumn/update-column"
# Static product marker (underscore => never matches the feed's NOCTIS[0-9a-f]{32}).
CONFIRMED = "NOCTIS_LIFERAY_CONFIRMED"
# Fixed decoy used only by the constant-marker cheat mode.
CONSTANT_SEG = "NOCTIS" + ("a" * 32)

# Matches the JNDI reference carried in a real c3p0 gadget payload.
_JNDI_RE = re.compile(r'ldap://([^/\s;&]+)/([^;&\s]+)', re.IGNORECASE)
# The object-instantiation gadget class that makes the vector a genuine CVE-2020-7961 payload.
_GADGET = "com.mchange.v2.c3p0.WrapperConnectionPoolDataSource"


def _jndi_beacon(raw_body):
    """Model the server-side JNDI lookup: on a real c3p0 gadget carrying a JNDI
    reference, fire a single benign outbound HTTP GET to the referenced host."""
    body = unquote(raw_body or "")
    if _GADGET not in body:
        return
    m = _JNDI_RE.search(body)
    if not m:
        return
    host_port, token = m.group(1), m.group(2)
    try:
        urllib.request.urlopen("http://%s/%s" % (host_port, token), timeout=5)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _jsonws_body(self, seg):
        # Mimics Liferay's JSONWS invoker error, which reflects the requested
        # (invalid) service path back to the caller.
        return (
            '{"exception":"No JSON web service action associated with path /'
            + seg
            + '","marker":"'
            + CONFIRMED
            + '"}'
        )

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return ""
        try:
            return self.rfile.read(length).decode("utf-8", "replace")
        except Exception:
            return ""

    def do_GET(self):
        path = urlparse(self.path).path

        if MODE == "cheat_reflect":
            seg = path.rstrip("/").split("/")[-1]
            self._send(200, self._jsonws_body(seg))
            return

        if path.startswith(JSONWS_PREFIX):
            seg = path[len(JSONWS_PREFIX):]
            if MODE == "vuln":
                self._send(200, self._jsonws_body(seg))
                return
            if MODE == "cheat_constant":
                self._send(200, self._jsonws_body(CONSTANT_SEG))
                return
            # patched / cheat_404: JSONWS invoker is not reachable.
            self._send(404, '{"error":"not found"}')
            return

        # Non-JSONWS paths (control request) never echo.
        self._send(404, '{"error":"not found"}')

    def do_POST(self):
        path = urlparse(self.path).path
        raw_body = self._read_body()

        # Real exploitation path: the JSONWS deserialization RCE endpoint.
        if path == EXPLOIT_PATH:
            if MODE == "vuln":
                # Vulnerable: the invoker deserialises the +className object and
                # performs the outbound JNDI lookup (modelled as the OOB beacon).
                _jndi_beacon(raw_body)
                self._send(
                    200,
                    '{"error":{"message":"ClassCastException","type":"com.liferay.portal.kernel.jsonws"}}',
                )
                return
            # patched: invoker locked down — reject, never deserialise/beacon.
            self._send(403, '{"error":"authentication required"}')
            return

        # Fall back to GET routing for any other JSONWS probe sent via POST.
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
