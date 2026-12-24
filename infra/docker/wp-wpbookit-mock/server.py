#!/usr/bin/env python3
"""WPBookit: README.txt and the edit_profile_data AJAX route. Also edit_newdata_customer (CVE-2025-3811) and add_booking_type (CVE-2025-6058, refused from 1.0.5). WPB_VERSION sets the announced release, WPB_AJAX_CLOSED=1 blocks admin-ajax. WPB_PREFIX installs WordPress in a folder; WPB_NOEXEC serves uploads as text, WPB_FORBID forbids them."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
import re
import time
PREFIX = os.environ.get("WPB_PREFIX", "")
NOEXEC = os.environ.get("WPB_NOEXEC", "") == "1"
FORBID = os.environ.get("WPB_FORBID", "") == "1"
UPLOADS = {}
VERSION = os.environ.get("WPB_VERSION", "1.0.0" if VULN else "1.0.3")
CLOSED = os.environ.get("WPB_AJAX_CLOSED", "") == "1"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else ""
        if path == "/wp-content/plugins/wpbookit/README.txt":
            return self._send(200, "=== WPBookit ===\nStable tag: %s\n" % VERSION, "text/plain")
        if FORBID and path.startswith("/wp-content/uploads/"):
            return self._send(403, "Forbidden")
        if path in UPLOADS:
            src = UPLOADS[path]
            if NOEXEC:
                return self._send(200, src, "text/plain")
            m = re.search(r"\((\d+)\*(\d+)\)", src)
            del UPLOADS[path]  # the probe deletes itself when it runs
            return self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
        self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path == PREFIX + "/wp-admin/admin-ajax.php" and CLOSED:
            return self._send(403, "Forbidden")
        if self.path == PREFIX + "/wp-admin/admin-ajax.php" and 'name="route_name"\r\n\r\nedit_newdata_customer' in data:
            if not VULN:
                return self._send(200, '{"status":"error","message":"You must be logged in to edit customer data."}', "application/json")
            if 'name="add-image"; filename=""' not in data or 'name="edit-customer-id"' not in data:
                return self._send(500, "critical error")
            return self._send(200, '{"status":"error","message":"Failed to update user."}', "application/json")
        if self.path == PREFIX + "/wp-admin/admin-ajax.php" and 'name="route_name"\r\n\r\nadd_booking_type' in data:
            return self._add_booking_type(data)
        if self.path != PREFIX + "/wp-admin/admin-ajax.php" or "edit_profile_data" not in data:
            return self._send(400, "0")
        if not VULN:
            return self._send(200, '{"success":false,"data":{"status":"Error","message":"You must be logged in to edit profile data."}}', "application/json")
        m = re.search(r'name="avatar"; filename="([^"/]+)"\r\nContent-Type: [^\r]+\r\n\r\n(.*?)\r\n--', data, re.S)
        if not m:
            if data.startswith("action=wpb_ajax_post&route_name=edit_profile_data&edit-profile-submit=999999999999&"):  # CVE-2025-3810: unknown user id reaches wp_update_user
                return self._send(200, '{"success":false,"data":{"status":"Error","message":"Failed to update user."}}', "application/json")
            return self._send(200, "0")
        UPLOADS["/wp-content/uploads/%s/%s" % (time.strftime("%Y/%m", time.gmtime()), m.group(1))] = m.group(2)
        self._send(200, '{"success":false,"data":{"status":"Error","message":"Error sideloading image"}}', "application/json")

    def _add_booking_type(self, data):
        def answer(message):
            self._send(200, '{"success":false,"data":{"status":"error","message":"%s"}}' % message, "application/json")
        m = re.search(r'name="cover_image_img"; filename="([^"/]*)"\r\nContent-Type: [^\r]+\r\n\r\n(.*?)\r\n--', data, re.S)
        if not m:
            return self._send(200, "0")
        if 'name="description[]"' not in data:
            return self._send(500, "critical error")
        if tuple(int(x) for x in VERSION.split(".")) >= (1, 0, 5):
            return answer("File type is not allowed. Only image files are permitted.")
        if m.group(1) not in (".", ".."):
            UPLOADS["/wp-content/uploads/%s/%s" % (time.strftime("%Y/%m", time.gmtime()), m.group(1))] = m.group(2)
        answer("Fail To Upload Media")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
