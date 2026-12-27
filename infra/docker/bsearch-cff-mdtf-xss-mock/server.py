#!/usr/bin/env python3
# Mock of five WordPress plugins with cross-site scripting flaws: Better Search (CVE-2024-29142), Co-marquage
# service-public.fr (CVE-2024-29758), Calculated Fields Form (CVE-2024-29759), Booster for WooCommerce (CVE-2024-29760)
# and MDTF (CVE-2024-29763). MOCK_PRODUCT picks one, MOCK_MODE: vuln, patched, other (another plugin's readme),
# noproof (vulnerable release, nothing to reflect: version only), echo (page printing the raw query and body).
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "bs")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "bs": ("better-search", "Better Search - Relevant search results for WordPress", "3.3.0", "3.3.1"),
    "cm": ("co-marquage-service-public", "Co-marquage service-public.fr", "0.5.71", "0.5.73"),
    "cff": ("calculated-fields-form", "Calculated Fields Form", "1.2.54", "1.2.55"),
    "booster": ("woocommerce-jetpack", "Booster for WooCommerce", "7.1.7", "7.1.8"),
    "mdtf": ("wp-meta-data-filter-and-taxonomy-filter", "MDTF - Meta Data and Taxonomies Filter", "1.3.3", "1.3.3.1"),
}
SLUG, TITLE, VULN_VERSION, FIXED_VERSION = PLUGINS[PRODUCT]
VERSION = FIXED_VERSION if MODE in ("patched", "echo") else VULN_VERSION
README = "README.txt" if PRODUCT == "cff" else "readme.txt"


def readme():
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    # Co-marquage ships no "Stable tag": the version is only in the changelog headings.
    tag = "" if PRODUCT == "cm" else f"Stable tag: {VERSION}\n"
    return f"=== {TITLE} ===\n{tag}\n== Changelog ==\n\n= {VERSION} =\n* Changes\n"


def cff_form(query):
    if MODE not in ("vuln", "patched"):
        return None
    params = parse_qsl(query, keep_blank_values=True)
    if ("cff-form", "1") not in params:
        return None
    out = '<form class="cff-form"><input type="hidden" name="cp_calculatedfieldsf_pform_psequence" value="_1" /></form>'
    for name, _ in params:
        if name == "cff-form":
            continue
        if MODE == "patched":
            name = re.sub(r"[^A-Za-z0-9_\-]", "", name)
        out += f'<script>if(typeof {name}_arr == "undefined") {name}_arr={{}};</script>'
    return out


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

    def _path(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return None, url
        return url.path[len(PREFIX):], url

    def do_GET(self):
        path, url = self._path()
        if path is None:
            return self._send(404, "Not found")
        if path == f"/wp-content/plugins/{SLUG}/{README}":
            return self._send(200, readme(), "text/plain")
        if path != "/":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, f"<html><body>{unquote(url.query)}</body></html>")
        query = parse_qs(url.query)
        if PRODUCT == "cm" and query.get("rest_route") == ["/wp/v2/pages"]:
            if MODE not in ("vuln", "patched"):
                return self._send(200, "[]", "application/json")
            page = {"link": f"http://{self.headers.get('Host')}{PREFIX}/demarches/",
                    "content": {"rendered": '<div id="comarquage" class="comarquage espace-part"></div>'}}
            # WordPress escapes the slashes of its JSON.
            return self._send(200, json.dumps([page], separators=(",", ":")).replace("/", "\\/"), "application/json")
        if PRODUCT == "cff":
            form = cff_form(url.query)
            if form is not None:
                return self._send(200, f"<!DOCTYPE html><html><body>{form}</body></html>")
        return self._send(200, "<!DOCTYPE html><html><body>Home</body></html>")

    def do_POST(self):
        path, _ = self._path()
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if path is None:
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, f"<html><body>{unquote(body)}</body></html>")
        form = parse_qs(body)
        if PRODUCT == "cm" and path == "/demarches/" and form.get("action") == ["cosearch"]:
            # WordPress adds slashes to $_POST.
            term = form.get("co-search", [""])[0].replace("\\", "\\\\").replace('"', '\\"')
            if MODE == "patched":
                term = html.escape(term)
            return self._send(200, '<input type="search" name="co-search" id="co-searchinput" '
                                   f'value="{term}">')
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
