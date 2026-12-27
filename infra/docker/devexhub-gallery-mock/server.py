#!/usr/bin/env python3
"""Devexhub Gallery mock (CVE-2024-52373): 2.0.1; patched is an imagined 2.0.2 that keeps images only.

DEVEX_PAGE=none: no page is linked. form: the linked page only has the upload form (nothing handles it).
DEVEX_PAGE=gallery: it only lists the uploaded images. Default: both shortcodes, after 40 KiB of inline CSS.

DEVEX_MODE: vuln, patched, other (another plugin). DEVEX_PHP=off: stored files are served as text.
No PHP is executed: a stored file that prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import datetime
import email
import email.policy
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DEVEX_MODE", "patched")
VULN = MODE == "vuln"
RUN_PHP = os.environ.get("DEVEX_PHP", "on") != "off"
FILES = {}
PAGE = os.environ.get("DEVEX_PAGE", "both")
NO_PAGE = PAGE == "none"
FORM = '<form id="bulk-image-upload-form" action="#" method="post" enctype="multipart/form-data"></form>'


def page_html():
    html = "<style>%s</style>" % (".x{}" * 10000)
    if PAGE != "gallery":
        html += FORM
    if PAGE == "gallery":
        html += "<h2>Uploaded Images</h2>"
    return html


def month_dir():
    now = datetime.datetime.now(datetime.timezone.utc)
    return "/wp-content/uploads/%04d/%02d/" % (now.year, now.month)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        """(fields, files) of a urlencoded or multipart body; files: name -> (filename, type, content)."""
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ct = self.headers.get("Content-Type", "")
        if not ct.startswith("multipart/"):
            return {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}, {}
        msg = email.message_from_bytes(b"Content-Type: " + ct.encode() + b"\r\n\r\n" + raw, policy=email.policy.HTTP)
        fields, files = {}, {}
        for part in msg.iter_parts():
            name = part.get_param("name", header="content-disposition")
            content = part.get_payload(decode=True).decode("utf-8", "replace")
            if part.get_filename() is None:
                fields[name] = content
            else:
                files[name] = (part.get_filename(), part.get_content_type(), content)
        return fields, files

    def _stored(self, path):
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);\?>', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, "NOCTIS%d%s" % (int(code[1]) * int(code[2]), content[code.end():]))
        self._send(200, content, "text/plain")

    def do_GET(self):
        u = urlsplit(self.path)
        path, query = u.path, parse_qs(u.query)

        if path == "/wp-content/plugins/devexhub-gallery/README.md":
            title = "Another Gallery" if MODE == "other" else "Devexhub Gallery"
            version = "2.0.2" if MODE == "patched" else "2.0.1"
            return self._send(200, "# %s\n\nStable tag: %s\n" % (title, version), "text/plain")
        if path == "/":
            link = "" if NO_PAGE else '<a href="/upload-images/">Upload</a>'
            return self._send(200, "<html><body><h1>Blog</h1>%s</body></html>" % link)
        if path == "/upload-images/" and not NO_PAGE:
            return self._send(200, page_html())
        self._stored(path)

    def do_POST(self):
        u = urlsplit(self.path)
        path, query = u.path, parse_qs(u.query)
        fields, files = self._form()

        if path != "/upload-images/" or NO_PAGE:
            return self._send(404, "Not found", "text/plain")
        page = page_html()
        name, _, content = files.get("images[]", ("", "", ""))
        if PAGE != "form" and fields.get("submit") and name and (VULN or name.endswith(".png")):
            FILES[month_dir() + name] = content
            page += '<h2>Uploaded Images</h2><img src="http://wp.example%s" class="card-img-top" alt="%s">' % (month_dir() + name, name)
        self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
