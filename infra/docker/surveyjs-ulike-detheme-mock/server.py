#!/usr/bin/env python3
"""Five WordPress plugins with their readme and the calls the tests make (CVE-2025-32256 to 32260).

MODE=vuln runs the affected releases, MODE=patched the fixed ones. PREFIX installs WordPress in a folder.
NOLOG=1 has no 1 Click Migration debug log. AJAX_SAME=1 answers every admin-ajax call with an empty survey object,
AJAX_500=1 fails every admin-ajax call. ABSENT=1 has none of the plugins."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MODE") == "vuln"
PREFIX = os.environ.get("PREFIX", "")
NOLOG = os.environ.get("NOLOG") == "1" or not VULN
AJAX_SAME = os.environ.get("AJAX_SAME") == "1"
AJAX_500 = os.environ.get("AJAX_500") == "1"
ABSENT = os.environ.get("ABSENT") == "1"

CRITICAL = "<p>There has been a critical error on this website.</p>"
EMPTY = '{"json":null,"theme":null}'


def readme(title, stable, release):
    return f"=== {title} ===\nStable tag: {stable}\n\n== Changelog ==\n\n= {release} =\n* Release.\n"


P = "/wp-content/plugins/"
SJS = "1.12.20" if VULN else "1.12.57"
OCM = "2.5.7" if VULN else "4.2.0"
SWL = "1.1" if VULN else "1.2"
ULIKE = "4.7.9.1" if VULN else "4.7.10"
DTK = "2.1.10" if VULN else "2.1.11"
FILES = {
    P + "surveyjs/readme.txt": readme("SurveyJS: Drag & Drop WordPress Form Builder", "trunk", "v" + SJS),
    P + "1-click-migration/readme.txt": f"===1 Click Migration & Backup===\nStable tag: {OCM}\n",
    P + "simple-website-logo/readme.txt": readme("Simple Website Logo", SWL, "Version " + SWL),
    P + "wp-ulike/readme.txt": readme("WP ULike - All-in-One Engagement Toolkit", ULIKE, ULIKE),
    P + "dethemekit-for-elementor/README.txt": readme("DethemeKit for Elementor", DTK, DTK),
}
LOG = P + "1-click-migration/ocm_debug.log"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        path = urlsplit(self.path).path
        if ABSENT or not path.startswith(PREFIX + "/"):
            return None
        return path[len(PREFIX):]

    def do_GET(self):
        path = self._path()
        if path in FILES:
            self._send(200, FILES[path])
        elif path == LOG and not NOLOG:
            self._send(200, "01/01/2027UTC16:40:00pm - Backup started\n")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if self._path() != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        if AJAX_SAME:
            self._send(200, EMPTY, "application/json")
            return
        if AJAX_500:
            self._send(500, CRITICAL, "text/html")
            return
        query = parse_qs(urlsplit(self.path).query)
        action = (query.get("action") or form.get("action") or [""])[0]
        if action == "SurveyJS_GetSurveyJson":
            if VULN:
                self._send(200, EMPTY, "application/json")
            else:
                self._send(403, "-1")
        elif action == "ecsload" and '"max_num_pages":9' in (form.get("ecs_ajax_settings") or [""])[0]:
            if VULN:
                self._send(500, CRITICAL, "text/html")
            else:
                self._send(403, "")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
