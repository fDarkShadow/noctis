#!/usr/bin/env python3
"""WordPress + Bookly mock (CVE-2026-13395).

BOOKLY_MODE: vuln (27.7, the staff id reaches SQL), patched (27.8, cast to int),
noinject (27.7 but no token on the pages), slow (patched, every time step takes 6 s),
other (another plugin). BOOKLY_DIR installs WordPress under a sub-directory.
"""
import json, os, re, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("BOOKLY_MODE", "patched")
ROOT = os.environ.get("BOOKLY_DIR", "")
SLUG = "bookly-responsive-appointment-booking-tool"
VERSION = "27.8" if MODE in ("patched", "slow") else "27.7"
TOKEN = "8468067ddb"
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == ROOT + f"/wp-content/plugins/{SLUG}/readme.txt" and MODE != "other":
            self._send(200, "=== Online Scheduling and Appointment Booking System \u2013 Bookly ===\n"
                            f"Contributors: ladela\nStable tag: {VERSION}\n", "text/plain; charset=utf-8")
        elif path == ROOT + "/":
            script = ""
            if MODE not in ("noinject", "other"):
                script = ('<script>var BooklyL10nGlobal = {"csrf_token":"%s",'
                          '"ajax_url_frontend":"\\/wp-admin\\/admin-ajax.php"};</script>' % TOKEN)
            self._send(200, f"<html><head><title>Shop</title>{script}</head><body>welcome</body></html>")
        else:
            self._send(404, "<html><head><title>Page not found</title></head></html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}
        if urlsplit(self.path).path != ROOT + "/wp-admin/admin-ajax.php" or MODE == "other":
            return self._send(404, "Not found")
        if form.get("csrf_token") != TOKEN:
            return self._send(403, "0")
        action = form.get("action")
        if action == "bookly_get_form_id":
            fid = uuid.uuid4().hex
            SESSIONS[fid] = (form.get("form_data[defaults][service_id]", ""),
                             form.get("form_data[defaults][staff_id]", "0"))
            self._send(200, json.dumps({"success": True, "form_id": fid}, separators=(",", ":")), "application/json")
        elif action == "bookly_render_time":
            service, staff = SESSIONS.pop(form.get("form_id", ""), ("", "0"))
            if service != "2":  # the only service of this shop
                return self._send(500, "0")
            if MODE == "slow":
                time.sleep(6)
            elif MODE == "vuln":
                m = re.search(r"SLEEP\((\d+)\)", staff)
                if m: time.sleep(min(int(m.group(1)), 6))
            self._send(200, json.dumps({"success": True, "has_slots": False, "slots_data": []}, separators=(",", ":")),
                       "application/json")
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
