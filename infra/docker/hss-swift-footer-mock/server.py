#!/usr/bin/env python3
"""WordPress front pages with a plugin footer that prints a request parameter (CVE-2025-23523, CVE-2025-23526).

WFR_PRODUCT picks the plugin (hss or swift), WFR_PREFIX the WordPress sub-directory. The vulnerable
mode prints the parameter with the quotes slashed as WordPress does and tags untouched; the patched
mode escapes it. WFR_STABLE is the readme version. WFR_NO_FOOTER=1 is a theme without the footer
(version fallback only). WFR_CATCH_ALL=1 is another server that echoes the decoded query on every path.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WFR_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("WFR_PRODUCT", "hss")
PREFIX = os.environ.get("WFR_PREFIX", "")
NO_FOOTER = os.environ.get("WFR_NO_FOOTER") == "1"
CATCH_ALL = os.environ.get("WFR_CATCH_ALL") == "1"

SLUG, TITLE, STABLE, CHANGELOG = {
    "hss": ("hss-embed-streaming-video", "HSS Embed Streaming Video",
            "3.23" if VULN_MODE else "3.24", ""),
    "swift": ("online-appointment-scheduling-software", "Swift Calendar Online Appointment Scheduling",
              "1.3", "1.3.3" if VULN_MODE else "1.3.4"),
}[PRODUCT]
STABLE = os.environ.get("WFR_STABLE", STABLE)


def shown(value):
    value = value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
    return value if VULN_MODE else html.escape(re.sub(r"<[^>]*>", "", value))


def footer(params):
    if NO_FOOTER:
        return ""
    if PRODUCT == "hss":
        return ("<script type=\"text/javascript\">\nvar data = {\n action: 'get_download_links_EMBED',\n"
                " videolink: '" + shown(params.get("videolink", "")) + "'\n};\n</script>")
    if params.get("swift_err") == "1" and params.get("swift_err_msg"):
        return ('<div class="sf-err-modal" id="SwiftFormErModal"><p>' + shown(params["swift_err_msg"])
                + "</p></div>")
    return ""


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
        if CATCH_ALL:
            self._send(200, "<html><body>You asked for " + unquote_plus(url.query) + "</body></html>")
        elif url.path == PREFIX + "/":
            self._send(200, "<html><body><h1>Blog</h1>" + footer(dict(parse_qsl(url.query))) + "</body></html>")
        elif url.path == PREFIX + "/wp-content/plugins/" + SLUG + "/readme.txt":
            log = "\n== Changelog ==\n\n= " + CHANGELOG + " =\n* Fixes.\n" if CHANGELOG else ""
            self._send(200, f"=== {TITLE} ===\nStable tag: {STABLE}\n{log}", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
