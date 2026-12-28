#!/usr/bin/env python3
"""WordPress mock: readme.txt of five closed plugins (MOCK_PRODUCT picks one) and the ZenphotoPress dialog."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "gf2pdf")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug -> (readme header, changelog of the affected releases, a later version for the patched mode)
PLUGINS = {
    "gf2pdf": (["=== Gravity 2 PDF ===", "Contributors: gravity2pdf", "Stable tag: 3.1.3"], ["2.1.8", "1.0.1"], "3.2.0"),
    "custom-smilies-se": (["\ufeff=== Plugin Name ===", "Contributors: Crazy Loong, quanganhdo(under version 2.0)",
                           "Stable tag: 2.9.2", "", "Custom Smilies (previously named Custom Smileys)"], [], "2.10"),
    "spatialmatch-free-lifestyle-search": (["=== SpatialMatch IDX ===", "Contributors: homejunction", "Stable tag: 3.0.9"],
                                           ["3.0.9", "3.0.8"], "3.1.0"),
    "zenphotopress": (["=== ZenphotoPress ===", "Contributors: Simbul", "Stable tag: 1.8"], ["1.8", "1.7.5.1"], "1.9"),
    # The real readme's "Stable tag" is higher than every release.
    "are-you-robot-recaptcha": (["=== Are you robot google recaptcha for wordpress ===", "Contributors: sureshdsk",
                                 "Stable tag: 4.1"], ["2.2", "2.1", "2.0"], "2.3"),
}


def readme():
    head, log, fixed = PLUGINS[PRODUCT]
    head = list(head)
    if os.environ.get("MOCK_OTHER_PRODUCT"):
        head = ["=== Another Plugin ===", "Contributors: someone", "Stable tag: 1.0"]
    if not VULN:
        log = [fixed] + log
        head = [("Stable tag: " + fixed) if h.startswith("Stable tag:") and PRODUCT != "are-you-robot-recaptcha" else h
                for h in head]
    lines = head + ["", "== Changelog ==", ""]
    for version in log:
        lines += ["= %s =" % version, "* change", ""]
    return "\r\n".join(lines)


def popup(section):
    if not VULN:
        section = html.escape(section)
    title = "Another Dialog" if os.environ.get("MOCK_OTHER_PRODUCT") else "ZenphotoPress Dialog"
    return ("<html><head><title>%s</title></head><body>\n<h1><a href=\"?tinyMCE=\">ZenphotoPress</a>"
            " &raquo; %s</h1></body></html>" % (title, section))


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

    def do_GET(self):
        url = urlsplit(self.path)
        if os.environ.get("MOCK_CATCH_ALL"):
            # Echoes the decoded query on every path without being the product.
            query = parse_qs(url.query).get("section", [""])[0]
            return self._send(200, "<html><body>Welcome &raquo; %s</body></html>" % query)
        if url.path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, readme(), "text/plain; charset=UTF-8")
        if (PRODUCT == "zenphotopress" and url.path == PREFIX + "/wp-content/plugins/zenphotopress/tinymce/zp_popup.php"
                and not os.environ.get("MOCK_NO_POPUP")):
            return self._send(200, popup(parse_qs(url.query).get("section", [""])[0]))
        if url.path == PREFIX + "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
