#!/usr/bin/env python3
"""Liferay reflected XSS pages mock (CVE-2025-43761, CVE-2025-43770, CVE-2025-4388, CVE-2025-4576).

LIFERAY_XSS_MODE
  vuln      answers like liferay/portal 7.4.3.129
  patched   answers like a fixed release
  catchall  every path answers 200 with the sample page title and echoes the query values raw
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LIFERAY_XSS_MODE", "patched")

SAMPLE = """<!DOCTYPE html>
<html lang="en">
<head>
\t<meta charset="utf-8">
\t<title>Ajax &mdash; CKEditor Sample</title>
\t<script src="../../ckeditor.js"></script>
</head>
<body></body>
</html>
"""


def js_escape(value):
    return "".join(c if c.isalnum() else "\\x%02x" % ord(c) for c in value)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=ISO-8859-1"):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "catchall":
            return self._send(200, SAMPLE + " ".join(v for vs in query.values() for v in vs))
        vuln = MODE == "vuln"

        def param(name):
            return query.get(name, [""])[0]

        if url.path == "/o/frontend-editor-ckeditor-web/ckeditor/samples/old/ajax.html" and vuln:
            return self._send(200, SAMPLE, "text/html")
        if url.path == "/o/marketplace-app-manager-web/icon.jsp":
            icon = param("iconURL")
            inner = ""
            if ".svg#" in icon:
                inner = '<svg class="lexicon-icon">\n<use xlink:href="%s" />\n</svg>' % (
                    icon if vuln else html.escape(icon))
            return self._send(200, '<span class="sticker search-container">%s</span>' % inner)
        if url.path == "/o/blogs-web/blogs/entry_cover_image_caption.jsp":
            cover = param("coverImageURL")
            if not cover:
                return self._send(200, "\n")
            return self._send(200, '<div  class="aspect-ratio cover-image" style="background-image: url(%s);"></div>' % (
                cover if vuln else html.escape(cover)))
        if url.path == "/html/common/referer_js.jsp":
            referer = param("referer")
            if not referer.startswith("/"):
                referer = "/c"
            elif not vuln:
                referer = re.sub(r"(?i)javascript:", "javascript%3a", referer)
            return self._send(200, "<script>\n\tlocation.href = '%s';\n</script>" % js_escape(referer))
        self._send(404, "<html><body>Not Found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
