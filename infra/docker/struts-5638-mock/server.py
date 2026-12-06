#!/usr/bin/env python3
import os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = os.environ.get("STRUTS_MODE", "patched")
VULN_MODE = MODE == "vuln"

# Honeypot / tarpit mode (TN): every request gets 200 with /etc/passwd + win.ini
# content, so a feed that takes passwd content as its proof would fire here.
HONEYPOT_BODY = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "; for 16-bit app support\n[fonts]\n[extensions]\n"
)

# Signature of the S2-045 OGNL payload carried in the Content-Type header.
OGNL_MARKERS = ("%{", "com.opensymphony.xwork2.ActionContext.container")

# The feed's OGNL writes 'NOCTIS'+(A+B) to the response; the vuln mock
# computes the sum the way the OGNL evaluator would.
ARITH_RE = re.compile(r"println\('NOCTIS'\+\((\d+)\+(\d+)\)\)")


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

    def _ognl_in_content_type(self):
        ct = self.headers.get("Content-Type", "") or ""
        return all(m in ct for m in OGNL_MARKERS)

    def do_GET(self):
        if MODE == "passwd":
            self._send(200, HONEYPOT_BODY)
        elif VULN_MODE and self._ognl_in_content_type():
            # Jakarta Multipart parser evaluates the Content-Type OGNL; the
            # expression's println output is the response body.
            m = ARITH_RE.search(self.headers.get("Content-Type", ""))
            out = f"NOCTIS{int(m.group(1)) + int(m.group(2))}\n" if m else ""
            self._send(200, out)
        else:
            # Patched Struts (or a benign request) ignores the Content-Type
            # OGNL and serves a normal page.
            self._send(200, "<html><body>Struts welcome</body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


def _make_https_server(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
    srv = HTTPServer(("0.0.0.0", port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


if __name__ == "__main__":
    https = _make_https_server(443)
    threading.Thread(target=https.serve_forever, daemon=True).start()
    HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
