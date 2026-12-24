#!/usr/bin/env python3
"""WordPress fixtures for JS Job Manager (CVE-2025-32626, 32627) and JS Help Desk
(CVE-2025-30878, 30886, 30901). PRODUCT picks the fixture."""
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2240_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
OTHER = os.environ.get("OTHER") == "1"
NOREADME = os.environ.get("NOREADME") == "1"
NOPAGE = os.environ.get("NOPAGE") == "1"      # JS Job Manager: no page carries a shortcode
NOJOBS = os.environ.get("NOJOBS") == "1"      # JS Job Manager: the job board is empty
CATCHALL = os.environ.get("CATCHALL") == "1"  # answers every probe with what a vulnerable site prints
SUBDIR = os.environ.get("SUBDIR", "")          # WordPress lives under this path

OPML = ('<html><body><?xml version="1.0"?>\n<opml version="1.0">\n<head>\n'
        '<dateCreated>Thu, 24 Dec 2026 00:00:00 GMT</dateCreated>\n</head></opml></body></html>')
JOB = '<span class="js-col-xs-12 js-title joblist-jobtitle"><a href="#">Draft role</a></span>'
HOME = '<html><head><link href="{}/wp-content/plugins/js-jobs/includes/css/style.css"></head></html>'


def readme(path):
    if PRODUCT == "jsjobs" and path == "/wp-content/plugins/js-jobs/readme.txt":
        return f"=== JS Job Manager ===\nContributors: joomsky\nStable tag: {'2.0.2' if VULN else '2.0.3'}\n"
    if PRODUCT == "jshelpdesk" and path == "/wp-content/plugins/js-support-ticket/readme.txt":
        return ("=== JS Help Desk - The Ultimate Help Desk & Support Plugin ===\n"
                f"Stable tag: {'2.9.2' if VULN else '2.9.3'}\n")
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        url = urlsplit(self.path)
        path = url.path
        if SUBDIR:
            if path == "/":
                return None, url
            if not path.startswith(SUBDIR + "/"):
                return "", url
            path = path[len(SUBDIR):]
        return path, url

    def do_GET(self):
        path, url = self._route()
        if OTHER:
            return self._send(200, "<html><body>Another site</body></html>") if url.path == "/" else self._send(404, "nf")
        if path is None:
            return self._send(200, HOME.format(SUBDIR))
        query = parse_qs(url.query)
        text = readme(path)
        if text is not None:
            return self._send(404, "nf") if NOREADME else self._send(200, text, "text/plain")
        if path != "/":
            return self._send(404, "nf")
        layout = query.get("jsjobslt", [""])[0]
        if PRODUCT == "jsjobs" and layout:
            if CATCHALL:
                return self._send(200, OPML)
            page = query.get("pagename") == ["js-jobs-jobseeker-controlpanel"]
            if VULN and not NOPAGE and page and layout == "../../../../../../wp-links-opml":
                return self._send(200, OPML, "text/xml; charset=UTF-8")
        return self._send(200, HOME.format(SUBDIR))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        path, _ = self._route()
        form = parse_qs(body)
        if (PRODUCT != "jsjobs" or OTHER or path != "/wp-admin/admin-ajax.php"
                or form.get("task") != ["getNextJobs"]):
            return self._send(404, "nf")
        if CATCHALL:
            return self._send(200, JOB)
        if not VULN:  # 2.0.3 asks visitors for a nonce before the search
            return self._send(403, "-1")
        radius = json.loads(base64.b64decode(form["ajaxsearch"][0])).get("radius")
        return self._send(200, JOB if not NOJOBS and radius == "-1 OR 1=1" else "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
