#!/usr/bin/env python3
"""WordPress mock: Webinfos (CVE-2026-12872), LogMyTrip (CVE-2026-16572), Link Library (CVE-2026-16532).

WPLOT_MODE: vuln | patched | versiononly (vulnerable versions, no page with the map or the form).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPLOT_MODE", "patched")
VULNERABLE = MODE in ("vuln", "versiononly")
READMES = {
    "webinfos": ("=== Webinfos ===", "4.5"),
    "logmytrip": ("=== LogMyTrip ===", "1.9" if VULNERABLE else "2.0"),
    "link-library": ("=== Link Library ===", "7.9.2" if VULNERABLE else "7.9.3"),
}
UPLOADS = {}
FORM = (
    '<form enctype="multipart/form-data" method="post" id="lladdlink" action="">'
    '<input type="hidden" id="_wpnonce" name="_wpnonce" value="0123456789" />'
    '<input type="hidden" name="link_library_user_link_submission" value="1" />'
    '<input type="hidden" name="pageid" value="5" />'
    "</form>"
)


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        m = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", url.path)
        if m and m.group(1) in READMES:
            title, version = READMES[m.group(1)]
            return self._send(200, "%s\nStable tag: %s\n" % (title, version), "text/plain")
        if url.path.startswith("/wp-content/uploads/webinfos/attachment/"):
            name = url.path.rsplit("/", 1)[1]
            content = UPLOADS.get(name)
            if content is None:
                return self._send(404, "Not found")
            if VULNERABLE and "'NOCTIS'.(7919*7907).'END'" in content:
                del UPLOADS[name]
                return self._send(200, "NOCTIS%dEND" % (7919 * 7907))
            return self._send(200, content, "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        page = query.get("page_id", [""])[0]
        if MODE == "versiononly":
            return self._send(200, "<html><body>blog</body></html>")
        if page == "4":
            out = '<html><body><div id="mainmap"></div><script>'
            tid = unquote(self.headers.get("Cookie", "").partition("tid=")[2].partition(";")[0])
            if VULNERABLE and tid.startswith("0 UNION SELECT 0x6c6d745f6e616d65,7919*7907"):
                out += "var lmt_name = '%d';\n" % (7919 * 7907)
            return self._send(200, out + "</script></body></html>")
        if page == "5":
            out = "<html><body>"
            if "formdata" in query and query["formdata"][0] == "dup":
                out += '<div class="llmessage">Error: Link already exists.</div>'
            return self._send(200, out + FORM + "</body></html>")
        return self._send(200, '<html><body><a href="/?page_id=4">Map</a> <a href="/?page_id=5">Add</a></body></html>')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
        if (self.headers.get("Content-Type") or "").startswith("multipart/form-data"):
            m = re.search(r'name="webinfos_attachment\[\]"; filename="(noctis-[0-9a-f]+\.php)".*?\r\n\r\n(.*?)\r\n--', raw, re.S)
            if m and 'name="test"' in raw:
                UPLOADS[m.group(1)] = m.group(2)
            return self._send(200, "<html><body>blog</body></html>")
        form = parse_qs(raw)
        if form.get("link_library_user_link_submission") and form.get("_wpnonce") == ["0123456789"]:
            url = form.get("link_url", [""])[0]
            # A fixed install escapes the quote: neither condition matches an existing link.
            dup = VULNERABLE and "'OR(7*6=42)AND'1'='1" in url
            return self._send(302, "", extra=[("Location", "/?page_id=5&formdata=%s" % ("dup" if dup else "ok"))])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
