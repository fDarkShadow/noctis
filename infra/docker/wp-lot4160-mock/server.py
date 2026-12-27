#!/usr/bin/env python3
"""WordPress with one of five plugins (CVE-2024-54221/54234/54280/54292/54361), chosen by PRODUCT.
MOCK_MODE vuln|patched. MOCK_CASE: blocked (the AJAX/checkout handler answers 403), slow (every handler waits,
whatever is asked), inactive (readme present, handler not registered), assets (FAT: no readme, ?ver= assets),
libs (FAT: only bundled libraries). MOCK_PREFIX installs WordPress in a folder."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
CASE = os.environ.get("MOCK_CASE", "")
PREFIX = os.environ.get("MOCK_PREFIX", "")
PRODUCT = os.environ.get("PRODUCT", "wpbookit")

# slug, readme file, readme title, vulnerable version, fixed version
PLUGINS = {
    "fat": ("fat-services-booking", "readme.txt", "=== FAT Services Booking ===", "5.6", "5.7"),
    "lla": ("wp-limit-failed-login-attempts", "readme.txt", "=== Limit Login Attempts (Spam Protection) ===", "5.5", "5.6"),
    "wpbookit": ("wpbookit", "README.txt", "=== WPBookit ===", "1.0.8", "1.0.9"),
    "appsplate": ("appsplate", "README.txt", "=== Appsplate ===", "2.1.3", "2.1.4"),
    "instant": ("instant-appointment", "readme.md", "## Instant Appointment", "1.2", "1.3"),
}
SLUG, README, TITLE, BAD, GOOD = PLUGINS[PRODUCT]
VERSION = BAD if VULN else GOOD


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _wait(self, value):
        """Delay as the database would for an injected SLEEP(n); only the vulnerable code runs it."""
        m = re.search(r"SLEEP\((\d+)\)", value)
        if CASE == "slow":
            time.sleep(5.5)
        elif VULN and m:
            time.sleep(min(int(m.group(1)), 8))

    def _refused(self):
        if CASE == "blocked":
            self._send(403, "Forbidden")
        elif CASE == "inactive":
            self._send(400, "0")
        else:
            return False
        return True

    def do_GET(self):
        url = urlsplit(self.path)
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found")
        path, query = url.path[len(PREFIX):], parse_qs(url.query, keep_blank_values=True)
        if path == f"/wp-content/plugins/{SLUG}/{README}":
            if CASE in ("assets", "libs"):
                return self._send(404, "Not found")
            return self._send(200, f"{TITLE}\nStable tag: {VERSION}\n", "text/plain")
        if PRODUCT == "fat" and path == "/":
            base = f"{PREFIX}/wp-content/plugins/{SLUG}/assets"
            own = "" if CASE == "libs" else f'<script src="{base}/js/fat-booking.js?ver={VERSION}"></script>'
            return self._send(200, f'<html>{own}<script src="{base}/libs/swiper/swiper.min.js?ver=4.5.1"></script></html>')
        if PRODUCT == "appsplate" and path == "/" and "mobile" in query:
            if CASE == "blocked":
                return self._send(403, "Forbidden")
            if CASE == "inactive":
                return self._send(200, "<html>home</html>")
            self._wait(query.get("code", [""])[0])
            return self._send(200, 'string(23) "Can\'t not get the order"\n<html>home</html>')
        if path == "/wp-admin/admin-ajax.php":
            action = query.get("action", [""])[0]
            if PRODUCT == "wpbookit" and action == "wpb_ajax_get" and query.get("route_name") == ["calendar_booking_list"]:
                if self._refused():
                    return None
                if not VULN:
                    return self._send(200, '{"status":false,"message":"Authentication required."}', "application/json")
                self._wait(query.get("order[0][dir]", [""])[0])
                return self._send(200, '{"recordsTotal":0,"recordsFiltered":0,"data":[]}', "application/json")
            if PRODUCT == "instant" and action == "select_default_agenda":
                if self._refused():
                    return None
                m = re.search(r"SELECT 1,NULL,(\d+)\*(\d+),NULL", query.get("param1", [""])[0])
                rows = ""
                if VULN and m:
                    rows = f'{{"id":"1","date_event":null,"user_id":"{int(m[1]) * int(m[2])}","star_time":null}}'
                return self._send(200, '\n \n{"success":true,"data":[%s]}' % rows, "application/json")
        return self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"), keep_blank_values=True)
        url = urlsplit(self.path)
        if PRODUCT == "lla" and url.path == PREFIX + "/wp-admin/admin-ajax.php" and form.get("action") == ["WPLFLA_range_ip"]:
            if self._refused():
                return None
            self._wait(form.get("columns[0][data]", [""])[0])
            return self._send(200, '{"draw":1,"iTotalRecords":"0","iTotalDisplayRecords":"0","aaData":[]}', "application/json")
        return self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
