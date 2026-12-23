#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2026-89195, -89213, -89214, -89232, -89234).

LOT202_MODE: vuln, patched (fixed code and newer versions), readme (fixed code, affected versions:
exercises the version fallback), other (a site without these plugins)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT202_MODE", "patched")
NONCE = "a1b2c3d4e5"
# slug: (readme title, changelog heading, Stable tag, last affected version, next version)
PLUGINS = {
    'site-setup-wizard': ('Site Setup Wizard', '= {v} =', 'trunk', '1.5.8', '1.5.9'),
    'llavero-io': ('Llavero.io', '= {v} =', 'trunk', '0.1.4', '0.1.5'),
    'wpcues-basic-quiz': ('WpCues Basic Quiz', '### Changes in {v} ###', 'trunk', '1.6.5', '1.6.6'),
    'recordbrowser': ('Recordbrowser', '= v{v} - 4/16/2017 =', 'trunk', '1.1.7', '1.1.8'),
    'wp-partner': ('WP-Partner', ' ={v}=', 'version', '1.2.1', '1.2.2')}


def readme(slug):
    title, heading, stable, affected, fixed = PLUGINS[slug]
    version = fixed if MODE == "patched" else affected
    tag = "trunk" if stable == "trunk" else version
    return "=== %s ===\nContributors: x\nStable tag: %s\n\n== Changelog ==\n\n%s\nFix\n\n%s\nFirst\n" % (
        title, tag, heading.format(v=version), heading.format(v="0.1.0"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        match = re.fullmatch(r"/wp-content/plugins/([a-z-]+)/readme\.txt", url.path)
        if MODE != "other" and match and match.group(1) in PLUGINS:
            return self._send(200, readme(match.group(1)), "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        page = '<html><head><script>var ssw_main_ajax = {"ssw_ajax_nonce":"%s"};</script></head><body>' % NONCE
        title = "Kind of Blue"
        record = parse_qs(url.query).get("recordid", [""])[0]
        union = re.match(r"0 UNION SELECT 1,2,CONCAT\(0x4e4f43,(\d+)\*(\d+)\),", record)
        if union and MODE == "vuln":
            title = "NOC%d" % (int(union.group(1)) * int(union.group(2)))
        page += '<span class="albumtitle"><a href="#">%s</a></span>' % title
        page += '<a href="?page_id=4&recordid=1">Kind of Blue</a></body></html>'
        self._send(200, page)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        field = lambda name: form.get(name, [""])[0]
        if (MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or field("action") != "ssw_check_admin_email_exists"):
            return self._send(400, "0")
        if field("ssw_ajax_nonce") != NONCE:
            return self._send(200, "Please use valid forms to send data.")
        cond = re.search(r"'/\*\*/OR/\*\*/(\d+)=(\d+)#@", field("admin_email"))
        hit = MODE == "vuln" and cond and cond.group(1) == cond.group(2)
        self._send(200, "1" if hit else "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
