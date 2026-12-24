#!/usr/bin/env python3
"""WordPress mock for the CVE 2025 lot 2427 tests.

L2427_PRODUCT  ravpage | education | tagdiv | keap | icontrolwp
L2427_MODE     vuln | patched
L2427_PREFIX   web root of the install, e.g. /wordpress
L2427_VARIANT  other     another product in the same folder
               catchall  answers the probe whatever is asked (must stay clean)
               readme    vulnerable version announced, probe not reproducible (version finding)
               split     home page at the web root, WordPress under /wordpress
               drop      the probe request is cut without a reply (version finding)
"""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L2427_PRODUCT", "keap")
VULN = os.environ.get("L2427_MODE", "patched") == "vuln"
PREFIX = os.environ.get("L2427_PREFIX", "")
VARIANT = os.environ.get("L2427_VARIANT", "")
NONCE = "6fbd905ef6"
OPML = '<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>\n\t\tLinks for Lab\t\t</title>\n\t\t<!-- generator="WordPress/6.7.2" -->\n\t</head>\n\t<body>\n</body>\n</opml>\n{"error":"Invalid email"}'
WP = "/wordpress" if VARIANT == "split" else PREFIX
WPJS = WP.replace("/", "\\/")
CRITICAL = "<p>There has been a critical error on this website.</p>"


def readme(name, version, tags=""):
    extra = f"Tags: {tags}\n" if tags else ""
    return f"=== {name} ===\nContributors: lab\n{extra}Stable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Release.\n"


def pick(vuln, patched):
    return vuln if VULN else patched


def style(name, author, version):
    return f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\n*/\n"


def static(path):
    other = VARIANT == "other"
    if PRODUCT == "ravpage" and path == "/wp-content/plugins/ravpage/readme.txt":
        return readme("Plugin Name", pick("2.31", "2.33"), "other-pages" if other else "ravpage")
    if PRODUCT == "education" and path == "/wp-content/themes/education/style.css":
        return style("Education Hub" if other else "Education", "ThemeREX", pick("3.6.10", "3.6.11"))
    if PRODUCT == "tagdiv" and path == "/wp-content/themes/Newspaper/style.css":
        return style("Newspaper", "tagDiv", pick("12.6.9", "12.7"))
    if PRODUCT == "keap" and path == "/wp-content/plugins/infusionsoft-official-opt-in-forms/readme.txt":
        name = "Other Opt-in Forms" if other else "Keap Official Opt-in Forms"
        version = "2.0.2" if VARIANT == "catchall" else pick("2.0.1", "2.0.2")
        return readme(name, version)
    if PRODUCT == "icontrolwp" and path == "/wp-content/plugins/worpit-admin-dashboard-plugin/readme.txt":
        name = "Other Site Manager" if other else "iControlWP - Multiple WordPress Site Manager"
        version = "4.5.0" if VARIANT == "catchall" else pick("4.4.5", "4.5.0")
        return readme(name, version)
    return None


def home():
    if PRODUCT == "tagdiv" and VARIANT != "other":
        return f'<link href="{WP}/wp-content/plugins/td-composer/td-multi-purpose/style.css?ver=81c32cdb"><body>News</body>'
    if PRODUCT == "keap" and VARIANT not in ("readme", "other"):
        return f'<script>var infusionsoftSettings = {{"ajaxurl":"{WPJS}\\/wp-admin\\/admin-ajax.php","pageurl":"","stats_nonce":"fc0ef817de","subscribe_nonce":"{NONCE}"}};</script>'
    return "<body>Blog</body>"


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

    def _path(self):
        url = urlsplit(self.path)
        if VARIANT == "split":
            if url.path == "/":
                return "/", url
            return (url.path[len(WP):], url) if url.path.startswith(WP + "/") else (None, url)
        if not url.path.startswith(PREFIX):
            return None, url
        return url.path[len(PREFIX):], url

    def do_GET(self):
        path, url = self._path()
        if path is None:
            return self._send(404, "Not found")
        if path == "/":
            reqpars = parse_qs(url.query).get("reqpars", [""])[0]
            if PRODUCT == "icontrolwp" and reqpars and VARIANT != "readme":
                data = base64.b64decode(reqpars).decode("latin-1")
                if VARIANT == "drop" and data.startswith('O:7:"Closure"'):
                    self.close_connection = True
                    return None
                if VARIANT == "catchall" or (VULN and data.startswith('O:7:"Closure"')):
                    return self._send(500, CRITICAL)
            return self._send(200, home())
        body = static(path)
        if body is None:
            return self._send(404, "Not found")
        return self._send(200, body, "text/plain")

    def do_POST(self):
        path, _ = self._path()
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if PRODUCT != "keap" or path != "/wp-admin/admin-ajax.php" or form.get("action") != ["infusionsoft_subscribe"]:
            return self._send(400, "0")
        if form.get("subscribe_nonce") != [NONCE]:
            return self._send(200, "-1")
        service = json.loads(form["subscribe_data_array"][0])["service"]
        if VARIANT == "drop":
            self.close_connection = True
            return None
        if VARIANT == "catchall":
            return self._send(200, OPML, "text/xml; charset=UTF-8")
        if VULN and service == "/../../../../../../../wp-links-opml":
            return self._send(200, OPML, "text/xml; charset=UTF-8")
        return self._send(500, CRITICAL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
