#!/usr/bin/env python3
"""phpMyFAQ mock for CVE-2010-4558 (trojaned 2.6.11/2.6.12 packages).

vuln    (PHPMYFAQ_MODE=vuln): a trojaned 2.6.12. inc/Faq.php getTopTen(),
        run while index.php builds the start page, evals
        base64_decode($_GET['phpmyfaq_new']). The mock "runs" the decoded
        code: exit("X".(a*b)); / exit("X"); / phpinfo(); are evaluated,
        anything else prints nothing extra.
vuln_lazy (PHPMYFAQ_MODE=vuln_lazy): same backdoor, but it only runs code
        once it registered itself (faqconfig entry) on a first start-page
        load, as the vendor advisory describes.
patched (PHPMYFAQ_MODE=patched): clean 2.6.13. The parameter is ignored and
        the normal start page is served.

phpMyFAQ lives under /phpmyfaq unless PHPMYFAQ_BASE is set ("" = web root).
"""
import base64
import binascii
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPMYFAQ_MODE", "patched")
BASE = os.environ.get("PHPMYFAQ_BASE", "/phpmyfaq").rstrip("/")
STATE = {"registered": False}

START_PAGE = (
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<title>phpMyFAQ Codename Perseus - phpMyFAQ</title>"
    "<meta name=\"generator\" content=\"phpMyFAQ %s\"></head><body>"
    "<div id=\"topten\"><h3>The most popular FAQs</h3><ol><li>No records</li></ol></div>"
    "<p>powered by <a href=\"http://www.phpmyfaq.de\">phpMyFAQ</a> %s</p></body></html>"
)

PHPINFO = (
    "<!DOCTYPE html><html><head><title>phpinfo()</title></head><body>"
    "<h1>PHP Version 5.2.17</h1><h2>PHP Core</h2></body></html>"
)


def run_php(code):
    """Tiny evaluator for the benign payloads a scanner sends."""
    code = code.strip()
    m = re.fullmatch(r'exit\("([A-Za-z0-9_]*)"\.\((\d+)\*(\d+)\)\);', code)
    if m:
        return m.group(1) + str(int(m.group(2)) * int(m.group(3)))
    m = re.fullmatch(r'exit\("([A-Za-z0-9_ ]*)"\);', code)
    if m:
        return m.group(1)
    if code == "phpinfo();":
        return PHPINFO
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("User-Agent") is None:
            # Real phpMyFAQ 3.1+ fails with a TypeError on such a request.
            return self._send(500, "Internal Server Error")
        url = urlsplit(self.path)
        if url.path not in (BASE + "/index.php", BASE + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        version = "2.6.13" if MODE == "patched" else "2.6.12"
        page = START_PAGE % (version, version)
        if MODE in ("vuln", "vuln_lazy"):
            # PHP query parsing: "+" is a space, %XX decoded.
            arg = parse_qs(url.query).get("phpmyfaq_new", [None])[0]
            active = MODE == "vuln" or STATE["registered"]
            STATE["registered"] = True  # getTopTen() ran once: entry added
            if arg is not None and active:
                try:
                    code = base64.b64decode(arg, validate=False).decode("latin-1")
                except (binascii.Error, ValueError):
                    code = ""
                out = run_php(code)
                if out is not None:
                    if out is PHPINFO:
                        page = out
                    else:
                        # exit() inside getTopTen(): the page so far, then the
                        # string, nothing after.
                        page = page[: page.index("<div id=\"topten\">")] + out
        self._send(200, page)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
