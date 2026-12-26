#!/usr/bin/env python3
"""Multi Purpose Mail Form mock (CVE-2024-50484, CVE-2024-50526).

MULTI_PURPOSE_MAIL_FORM_MODE: vuln or patched (upload refused). MOCK_PHP=off: stored files are served as text.
MOCK_OTHER=1: the readme belongs to another plugin. No PHP is executed: a stored file that
prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MULTI_PURPOSE_MAIL_FORM_MODE", "patched") == "vuln"
RUN_PHP = os.environ.get("MOCK_PHP", "on") != "off"
OTHER = os.environ.get("MOCK_OTHER") == "1"
FILES = {}
SLUG = "multi-purpose-mail-form"
README = ('=== Multi Purpose Mail Form ===\nStable tag: 1.0.2\n') if VULN else ('=== Multi Purpose Mail Form ===\nStable tag: 1.0.3\n')

FORM = ('<form action="" method="POST" enctype="multipart/form-data" name="contactForm">'
        '<input type="text" name="first_name"><input type="hidden" name="count_files" value="0">'
        '<input type="hidden" name="count" value="1"><input type="hidden" name="mpmf_form_id" value="1">'
        '<input type="hidden" name="custom_form_action" value="send_data"><input type="submit"></form>')


def parts(content_type, raw):
    """multipart/form-data -> {name: (filename, content)}, bytes kept as latin-1."""
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + content_type.encode() + b"\r\n\r\n" + raw)
    out = {}
    for p in msg.iter_parts() if msg.is_multipart() else []:
        out[p.get_param("name", header="content-disposition")] = (p.get_filename(), p.get_payload(decode=True))
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def _stored(self, path):
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, content[:code.start()] + "NOCTIS%d" % (int(code[1]) * int(code[2])))
        self._send(200, content, "text/plain")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            readme = "=== Another Plugin ===\nStable tag: 1.0\n" if OTHER else README
            return self._send(200, readme, "text/plain")
        if u.path == "/":
            return self._send(200, '<html><body><a href="/contact/">Contact</a></body></html>')
        if u.path == "/contact/":
            return self._send(200, FORM)
        self._stored(u.path)

    def do_POST(self):
        u = urlsplit(self.path)
        f = parts(self.headers.get("Content-Type", ""), self._raw())
        if u.path != "/contact/" or f.get("custom_form_action", (None, b""))[1] != b"send_data":
            return self._send(404, "Not found", "text/plain")
        for i in range(1, int(f.get("count_files", (None, b"0"))[1]) + 1):
            name, content = f.get("file%d" % i, (None, b""))
            if name and (VULN or not name.endswith(".php")):
                FILES["/wp-content/uploads/mpmf_uploads/" + name] = content.decode("latin-1")
        self._send(200, "<p>Please enter your name.</p>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443
