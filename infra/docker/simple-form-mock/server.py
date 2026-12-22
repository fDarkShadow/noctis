#!/usr/bin/env python3
# Mock for Simple Form (s_form.cgi): multipart form mailer.
#
#   SF_MODE=vuln    : admin_email_to / admin_email_from are taken from the request and the subject
#                     keeps its newlines, so the generated mail headers carry attacker lines (a "BCC:"
#                     line of its own). The reply shows the form submission and the mail headers.
#   SF_MODE=patched : the recipient must be the one configured in the form (webmaster@localhost) and
#                     newlines are removed from the subject; anything else gets an error page.
#   SF_MODE=patched_echo : like patched but the error page repeats the rejected recipient (must not be
#                     taken for a relay).
#   SF_MODE=patched_subject : the recipient is accepted as is (Simple Form 2.2) but newlines are removed
#                     from the subject (2.3): only the subject-tag feed must stay clean.
#   SF_DIR=/cgi-bin : folder holding s_form.cgi (default web root).
# Nothing is ever sent: the mock only renders the reply.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SF_MODE", "patched")
VULN = MODE == "vuln"
BASE = os.environ.get("SF_DIR", "")
CGI = BASE + "/s_form.cgi"
CONFIGURED = "webmaster@localhost"


def parse_multipart(ctype, body):
    m = re.search(r"boundary=([^;]+)", ctype or "")
    if not m:
        return {}
    sep = b"--" + m.group(1).strip().encode()
    out = {}
    for part in body.split(sep):
        h, _, v = part.partition(b"\r\n\r\n")
        n = re.search(rb'name="([^"]*)"', h)
        if n:
            out[n.group(1).decode()] = v[:-2].decode("latin-1") if v.endswith(b"\r\n") else v.decode("latin-1")
    return out


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == CGI:
            return self._send(200, "<html><body>Simple Form: no form data</body></html>")
        self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        if self.path.split("?")[0] != CGI:
            return self._send(404, "<html><body>404 Not Found</body></html>")
        f = parse_multipart(self.headers.get("Content-Type"), body)
        to = f.get("admin_email_to", "")
        frm = f.get("admin_email_from", "")
        subject = f.get("form_email_subject", "")
        if not VULN:
            subject = subject.replace("\r", "").replace("\n", " ")
            if MODE != "patched_subject" and to != CONFIGURED:
                if MODE == "patched_echo":
                    return self._send(200, "<html><body>Error: recipient not allowed: %s</body></html>" % html.escape(to))
                return self._send(200, "<html><body>Error: recipient not allowed</body></html>")
        headers = "To: %s\nFrom: %s\nSubject: %s\n" % (to, frm, subject)
        page = ("<html><body><h1>PREVIEW of Form Submission</h1><pre>%s</pre><p>%s</p></body></html>"
                % (html.escape(headers, quote=False), html.escape(f.get("msg", ""))))
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
