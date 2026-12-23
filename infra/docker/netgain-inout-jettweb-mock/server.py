#!/usr/bin/env python3
"""Inout RealEstate, two Jettweb scripts and NetGain EM Plus endpoints for their SQLi / RCE checks."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT673_MODE", "patched") == "vuln"
ECHO = os.environ.get("LOT673_ECHO") == "1"  # every reply prints the submitted values back
CATCHALL = os.environ.get("LOT673_CATCHALL") == "1"  # answers every request with the same page
RANDOM = os.environ.get("LOT673_RANDOM") == "1"  # every reply differs from the previous one
PAIR = re.compile(r"(\d+)=(\d+)")
ALTERNATE = os.environ.get("LOT673_ALTERNATE") == "1"  # two different back ends in turn
COUNT = [0]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _search(self, value):
        """A query filtered on the parameter: raw SQL when vulnerable, a literal string when fixed."""
        m = PAIR.search(value)
        if not VULN or "'" not in value or not m:
            return self._send(200, "<div>No result</div>")
        true = m[1] == m[2]
        if "RLIKE" in value:
            if true:
                return self._send(200, "<div>No agent found</div>")
            return self._send(500, "<h1>A Database Error Occurred</h1>")
        self._send(200, "<option>Konut</option><option>Arsa</option>" if true else "<div>No result</div>")

    def _route(self, params):
        url = urlsplit(self.path)
        if ECHO:
            return self._send(200, "<p>You sent %s %s</p>" % (params, url.query.replace("<", "")))
        if CATCHALL:
            return self._send(200, "<p>Welcome NOCTIS$((31337+1312))</p>")
        if RANDOM:
            COUNT[0] += 1
            return self._send(200, "<p>token " + "x" * (COUNT[0] % 7) + "</p>")
        if ALTERNATE:
            COUNT[0] += 1
            return self._send(200, "<p>node %s</p>" % ("alpha" if COUNT[0] % 2 else "beta"))
        if url.path == "/agents/agentlistdetails" and self.command == "POST":
            return self._search(params.get("city", ""))
        if url.path == "/m/katgetir.php":
            return self._search(params.get("kat", ""))
        if url.path == "/fiyat-goster.html" and self.command == "POST":
            return self._search(params.get("arac_kategori_id", ""))
        if url.path == "/u/jsp/designer/script_test.jsp" and self.command == "POST":
            if not VULN:
                return self._send(200, "<script>window.location='/u/index.jsp'</script>")
            m = re.search(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)", params.get("content", ""))
            return self._send(200, "<pre>NOCTIS%d\n</pre>" % (int(m[1]) + int(m[2])) if m else "<pre></pre>")
        self._send(404, "Not found")

    def do_GET(self):
        self._route({k: v[0] for k, v in parse_qs(urlsplit(self.path).query).items()})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        self._route({k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
