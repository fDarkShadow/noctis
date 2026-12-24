#!/usr/bin/env python3
"""Mock for CVE-2025-22540 (Emailing Subscription), 22542 (Virtual Bot), 22553 (Multiple Carousel),
22655 (CWD Stealth Links) and 22785 (Course Booking System).

LOT2233_PRODUCT picks the plugin (emailing|vbot|carousel|cwd|cbs), LOT2233_MODE vuln|patched.
LOT2233_VARIANT: other (another plugin's readme, no plugin route), subdir (WordPress under /blog),
slow (every plugin route answers late, injected or not), hiccup (one isolated late reply).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

PRODUCT = os.environ.get("LOT2233_PRODUCT", "")
VULN = os.environ.get("LOT2233_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2233_VARIANT", "")
ROOT = "/blog" if VARIANT == "subdir" else ""
HICCUP = False
# slug, readme file, title, last vulnerable release, a release outside the range
READMES = {
    "emailing": ("email-suscripcion", "readme.txt", "Emailing Subscription", "1.4.1", "1.4.2"),
    "vbot": ("virtual-bot", "readme.txt", "Virtual Bot", "1.0.0", "1.0.1"),
    "carousel": ("multicarousel", "readme.txt", "multicarousel", "2.0", "2.1"),
    "cwd": ("cwd-stealth-links", "README.txt", "CWD - Stealth Links", "trunk", "trunk"),
    "cbs": ("course-booking-system", "readme.txt", "Course Booking System", "6.0.6", "6.0.7"),
}
DELAY = r"-1-\(SELECT count\(\*\)-1 FROM \(SELECT SLEEP\((\d)\)\)a\)"
ECHO = r"-1 UNION SELECT 999999999,CONCAT\(0x6e6f63746973,1337\*7331\),0,0,0,0"
RAW = r"/x'OR\(SELECT\(0\)FROM\(SELECT\(SLEEP\((\d)\)\)\)`a`\)OR''<>'$"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _sleep(self, found):
        """Delays like the database would when the vulnerable query receives the sleeping value."""
        global HICCUP
        if VARIANT == "slow":
            time.sleep(4)
        elif VARIANT == "hiccup":
            # One isolated slow reply on a fixed target, on the first request that carries a sleep.
            if found and found.group(1) != "0" and not HICCUP:
                HICCUP = True
                time.sleep(4)
        elif VULN and found:
            time.sleep(int(found.group(1)))

    def do_GET(self):
        slug, readme, name, old, new = READMES[PRODUCT]
        path = self.path.split("?")[0]
        if path == "%s/wp-content/plugins/%s/%s" % (ROOT, slug, readme):
            title = "Another Plugin" if VARIANT == "other" else name
            body = "=== %s ===\nStable tag: %s\n" % (title, old if VULN else new)
            return self._send(200, body, "text/plain")
        if PRODUCT == "cwd" and self.path.startswith(ROOT + "/?") and VARIANT != "other":
            self._sleep(re.search(RAW, self.path))
            return self._send(200, "<html><body>Home</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        args = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}
        if VARIANT == "other":
            return self._send(404, "Not found")
        if PRODUCT == "emailing" and self.path == ROOT + "/wp-admin/admin-post.php":
            if args.get("borrar_cont"):
                self._sleep(re.fullmatch(DELAY, args.get("check[]", "")))
            return self._send(200, "")
        if PRODUCT == "carousel" and self.path == ROOT + "/wp-content/plugins/multicarousel/carouselupdate.php":
            if args.get("action") == "delete":
                self._sleep(re.fullmatch(DELAY, args.get("crsl_id", "")))
            return self._send(200, "")
        if PRODUCT == "vbot" and self.path == ROOT + "/wp-admin/admin-ajax.php":
            if args.get("action") != "get_conversation":
                return self._send(400, "0")
            rows = ""
            if VULN and re.fullmatch(ECHO, args.get("id", "")):
                rows = ('{"id":"999999999","bot_title":"noctis%d","bot_id":"0","content":"0","bot_read":"0",'
                        '"date":"0"}' % (1337 * 7331))
            return self._send(200, '{"success":true,"data":[[%s],[]]}' % rows, "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
