#!/usr/bin/env python3
"""WordPress sites for CVE-2024-13412/13435/13468/13471/13473.

LOT2446_APP picks the component, LOT2446_MODE vuln|patched, LOT2446_VARIANT an edge case."""
import base64
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT2446_APP", "cozystay")
VULN = os.environ.get("LOT2446_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2446_VARIANT", "")
PLUGINS = "/wp-content/plugins/"
LTL = PLUGINS + "ltl-freight-quotes-worldwide-express-edition"
DT = PLUGINS + "designthemes-core-features"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "echo":
            return self._send(200, "<html>" + html.escape(self.path) + "</html>")
        if APP == "cozystay" and url.path == "/wp-content/themes/cozystay/style.css":
            name = "Other Theme" if VARIANT == "other" else "CozyStay"
            version = "1.7.0" if VULN else "1.7.1"
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n", "text/css")
        if APP == "ebook" and url.path == "/":
            return self._send(200, self._ebook(parse_qs(url.query).get("download", [""])[0]) + "<html>WordPress</html>")
        if APP == "trashdup" and url.path == PLUGINS + "trash-duplicate-and-301-redirect/readme.txt":
            version = "1.9" if VULN else "1.9.1"
            return self._send(200, f"=== Trash Duplicate and 301 Redirect ===\nStable tag: {version}\n", "text/plain")
        if APP == "dtcore":
            return self._dtcore(url.path)
        if APP == "ltl" and url.path == LTL + "/readme.txt":
            version = "5.0.20" if VULN else "5.0.21"
            return self._send(200, f"=== LTL Freight Quotes - Worldwide Express Edition ===\nStable tag: {version}\n", "text/plain")
        self._send(404, "Not found")

    def _ebook(self, value):
        if not VULN or not value:
            return ""
        try:
            query = base64.b64decode(value).decode()
        except ValueError:
            return ""
        m = re.search(r'^x" UNION SELECT 1,2,3,4,5,6,1,IF\((\d+)\*(\d+)=(\d+),"9999-12-31","2000-01-01"\)-- -$', query)
        if m and int(m[1]) * int(m[2]) == int(m[3]):
            return "You Have Already Download this Ebook"
        return ""

    def _dtcore(self, path):
        version = "4.7" if VULN else "4.8"
        if path == DT + "/readme.txt" and VARIANT not in ("noreadme", "libsonly", "newer"):
            return self._send(200, f"=== DesignThemes Core Features ===\nStable tag: {version}\n", "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        tags = [f'<link href="{DT}/assets/js/swiper.min.css?ver=4.5.1">',
                f'<script src="{DT}/assets/js/frontend.js?ver=6.8.2"></script>']
        if VARIANT == "newer":
            tags += [f'<script src="{DT}/assets/js/custom.js?ver=1.0.0">', f'<script src="{DT}/assets/js/admin.js?ver=5.0">']
        if VARIANT != "libsonly" and VARIANT != "newer":
            tags.append(f'<link href="{DT}/assets/css/style.css?ver={version}">')
        self._send(200, '<html><head><meta name="generator" content="WordPress 6.8.2" />' + "".join(tags) + "</head></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("latin-1")
        if VARIANT == "echo":
            return self._send(200, "<html>" + html.escape(raw) + "</html>")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        path = urlsplit(self.path).path
        if APP == "trashdup" and path == "/wp-admin/admin-post.php":
            ids = form.get("chk_remove_sel[]", "")
            notice = ""
            if VULN and VARIANT != "noaction" and form.get("take_action") and form.get("duplicates-action-top") == "trash" and ids.isdigit():
                notice = ('<div class="updated notice below-h1" id="message">\n<p>\n<strong>Success:</strong>\n'
                          f' Following post moved to the trash.({ids})\n</div>\n')
            # WordPress answers 400 to an unknown admin-post action.
            return self._send(400, notice + "<html><title>WordPress &rsaquo; Error</title>0</html>")
        if APP == "ltl" and path == "/wp-admin/admin-ajax.php":
            if form.get("action") != "wwe_ltl_en_wd_edit_dropship" or VARIANT == "noajax":
                return self._send(400, "0")
            value = form.get("dropship_edit_id", "")
            m = re.fullmatch(r"1 AND 1=0 UNION SELECT (.+)-- -", value)
            if VULN and VARIANT != "noaction" and m:
                cols = re.sub(r"CONCAT\([^)]*\)", "C", m[1]).split(",")
                calc = re.search(r"CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\)", m[1])
                if len(cols) == 22 and calc:
                    built = bytes.fromhex(calc[1]).decode() + str(int(calc[2]) * int(calc[3]))
                    return self._send(200, '[{"id":"1","city":"%s","state":"3"}]' % built)
            # A protected handler returns instead of exiting, so admin-ajax appends its 0.
            return self._send(200, "[]" if VULN else "[]0")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
