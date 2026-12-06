#!/usr/bin/env python3
# Mock for CVE-2014-9115 — Piwigo picture.php "rate" SQL injection.
#
# Piwigo 2.6.0 picture.php?/<image>/category/<cat>&action=rate runs
# rate_picture($image_id, $_POST['rate']):
#
#   if (!isset($rate) or !$conf['rate'] or !in_array($rate, $conf['rate_items'])) return false;
#   ...
#   INSERT INTO piwigo_rate (...) VALUES (<uid>,'<anon>',<image>,'.$rate.',NOW())
#
# in_array() is loose (PHP 5/7): "1 AND ..." == 1, so the value reaches the INSERT. A failed
# query is printed by my_error() ("<pre>Warning: [mysql error N] <message>\n<query>") and
# redirect() then answers with an HTML meta refresh (headers already sent); when output
# buffering is on, redirect_http() ob_clean()s the warning and answers 302.
# 2.5.5 / 2.6.4 / 2.7.2 add preg_match('/^[0-9]+$/', $rate): rate_picture() returns false.
#
# PIWIGO_MODE
#   vuln       : errors printed — EXTRACTVALUE echoes '~<sum>', SLEEP(n) sleeps n s.
#   vuln_blind : output buffering on — same SQL behaviour, but every rate answers 302.
#   patched    : 2.6.4+ — non-digit rates are dropped, 302 at once.
#   tarpit     : not Piwigo's bug — every rate value with a non-zero SLEEP is delayed by
#                the same 8 s (WAF/IPS tarpit; the SLEEP(0) baseline stays fast, so the
#                per-delay windows have to reject it); must not be reported.
# The home page only lists albums, as Piwigo's does; picture links (flat form
# picture.php?/<id>) are on the "all photos" page index.php?/categories/flat. Photo 1 does not
# exist (a probe of the default /1/category/1 gets the 404).
# PIWIGO_DIR   : install base ("" = web root, e.g. "/piwigo").
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PIWIGO_MODE", "patched")
BASE = os.environ.get("PIWIGO_DIR", "").rstrip("/")
IMAGE, CAT = "7", "2"

PAGE = ("<!DOCTYPE html>\n<html lang=\"en\"><head>\n"
        "<meta name=\"generator\" content=\"Piwigo (aka PWG), see piwigo.org\">\n"
        "<title>{title}</title></head><body id=\"theCategoryPage\">\n{content}\n"
        "<div id=\"copyright\">Powered by <a href=\"http://piwigo.org\">Piwigo</a></div>\n"
        "</body></html>\n")
HOME = PAGE.format(title="Home", content=(
    "<ul class=\"thumbnailCategories\"><li><div class=\"thumbnailCategory\">"
    f"<a href=\"index.php?/category/{CAT}\"><img src=\"i.php?/upload/2014/11/20/x-th.jpg\">"
    "</a></div></li></ul>"))
FLAT = PAGE.format(title="All photos", content=(
    "<ul class=\"thumbnails\" id=\"thumbnails\"><li>"
    f"<a href=\"picture.php?/{IMAGE}\"><img src=\"i.php?/upload/2014/11/20/x-th.jpg\" "
    "alt=\"x\"></a></li></ul>"))

XPATH = re.compile(r"extractvalue\(1,concat\(0x7e,\(SELECT (\d+)\+(\d+)\)\)\)", re.I)
SLEEP = re.compile(r"SLEEP\((\d+)\)", re.I)


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, error=None):
        url = f"picture.php?/{IMAGE}"
        if error is None or MODE == "vuln_blind":
            self._send(302, "", extra=[("Location", url)])
            return
        self._send(200, "<pre><br />\n<b>Warning</b>:  " + error + " in <b>/var/www/piwigo/"
                        "include/dblayer/functions_mysqli.inc.php</b> on line <b>798</b><br />\n"
                        "</pre><html><head><meta http-equiv=\"refresh\" content=\"0;url=" + url +
                        "\"></head><body>Redirection...</body></html>")

    def _rate(self, rate):
        if MODE == "tarpit":
            m = SLEEP.search(rate)
            if m and int(m.group(1)) > 0:
                time.sleep(8)
            self._redirect()
            return
        if MODE == "patched" and not re.fullmatch(r"[0-9]+", rate):
            self._redirect()
            return
        # PHP 5/7 loose in_array() against 0..5: the leading integer must be a rating.
        lead = re.match(r"\s*([0-9]+)", rate)
        if not lead or int(lead.group(1)) > 5:
            self._redirect()
            return
        query = ("INSERT INTO piwigo_rate (user_id,anonymous_id,element_id,rate,date) VALUES "
                 f"(2,'172.17.0',{IMAGE}," + rate + ",NOW())")
        m = XPATH.search(rate)
        if m:
            s = int(m.group(1)) + int(m.group(2))
            self._redirect(f"[mysql error 1105] XPATH syntax error: '~{s}'\n" + query)
            return
        m = SLEEP.search(rate)
        if m:
            time.sleep(min(int(m.group(1)), 20))
            if re.search(r"UNION SELECT 2\)", rate, re.I):
                self._redirect("[mysql error 1242] Subquery returns more than 1 row\n" + query)
                return
        self._redirect()

    def _route(self, body=b""):
        parts = urlsplit(self.path)
        path = parts.path
        if path in ("/", BASE + "/", BASE + "/index.php"):
            self._send(200, FLAT if parts.query.startswith("/categories/flat") else HOME)
            return
        if path != BASE + "/picture.php":
            self._send(404, "Not found", "text/plain")
            return
        q = parts.query
        if not re.match(r"/" + IMAGE + r"(/category/" + CAT + r")?(&|$)", q):
            self._send(404, "The requested image does not exist")
            return
        if parse_qs(q).get("action", [""])[0] == "rate" and self.command == "POST":
            rate = parse_qs(body.decode("latin-1")).get("rate", [None])[0]
            if rate is None:
                self._redirect()
                return
            self._rate(rate)
            return
        self._send(200, PAGE.format(title="x", content="picture").replace(
            "theCategoryPage", "thePicturePage"))

    def do_GET(self):
        self._route()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self._route(self.rfile.read(n) if n else b"")


if __name__ == "__main__":
    serve(Handler, Server)
