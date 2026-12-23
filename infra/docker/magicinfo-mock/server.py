#!/usr/bin/env python3
import os, re, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("MAGICINFO_MODE", "patched")
VULN_MODE = MODE == "vuln"
# MAGICINFO_MODE=echo: a non-MagicINFO server that answers 200 and quotes the
# raw request in the body (debug page / WAF block page / honeypot) — a true
# negative for CVE-2024-7399.
ECHO_MODE = MODE == "echo"

# JSPs "written" into the MagicINFO server/ directory (the /MagicInfo web
# context) by the SWUpdateFileUploader traversal: name -> source.
WRITTEN = {}
LOCK = threading.Lock()

# The only JSP construct emulated: out.print("<p>" + (A + B) + "<s>").
PRINT_SUM = re.compile(r'out\.print\(\s*"(\w*)"\s*\+\s*\(\s*(\d+)\s*\+\s*(\d+)\s*\)\s*\+\s*"(\w*)"\s*\)')


def run_jsp(src):
    """Emulate executing the uploaded JSP: evaluate out.print of a sum and the
    self-delete (the caller drops the file when the source asks for it)."""
    return "".join(f"{p}{int(a) + int(b)}{s}" for p, a, b, s in PRINT_SUM.findall(src))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self, body=b""):
        raw = self.requestline + "\r\n" + str(self.headers) + "\r\n" + body.decode("latin-1")
        self._send(200, "<html><body><pre>" + raw + "</pre></body></html>", "text/html")

    def do_GET(self):
        if ECHO_MODE:
            return self._echo()
        path = urlparse(self.path).path
        # CVE-2026-25201: unauthenticated web client configuration carrying the server build.
        if path == "/MagicInfo/config.js":
            build = "21.1040.2" if VULN_MODE else "21.1090.1"
            return self._send(200, "window.globalConfig = {\n  'magicInfoFrontEndVersion': 'MagicINFO 9 Server "
                              + build + "',\n}\n", "application/javascript")
        m = re.fullmatch(r"/MagicInfo/([\w.-]+\.jsp)", path)
        if VULN_MODE and m:
            with LOCK:
                src = WRITTEN.get(m.group(1))
                if src is not None and "delete()" in src:
                    del WRITTEN[m.group(1)]
            if src is not None:
                return self._send(200, run_jsp(src), "text/html")
        self._send(404, "Not Found")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        if ECHO_MODE:
            return self._echo(body)
        if parsed.path == "/MagicInfo/servlet/SWUpdateFileUploader":
            if VULN_MODE:
                # Saved as UPLOAD_HOME/admin/software/application/<millis><fileName>:
                # six "../" after "./" reach the install root, then server/.
                name = parse_qs(parsed.query).get("fileName", [""])[0]
                m = re.fullmatch(r"\./(?:\.\./){6}server/([\w.-]+\.jsp)", name)
                if m:
                    with LOCK:
                        WRITTEN[m.group(1)] = body.decode("utf-8", "replace")
                return self._send(200, "")
            # Fixed: the traversal in fileName is rejected.
            return self._send(200, "")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
