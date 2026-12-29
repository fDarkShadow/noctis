#!/usr/bin/env python3
# Public pages of manikandan580 School-management-system. "other" is PHPGurukul's Student Management
# System it derives from: same home page title, no staff area.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SCHOOL_MODE", "other")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "vuln_subdir":
            if not path.startswith("/studentms/"):
                return self._send(404, "Not found")
            path = path.removeprefix("/studentms")
        staff = MODE != "other"
        if path == "/index.php":
            link = '<a href="staff/login.php">staff</a>' if staff else ""
            return self._send(200, "<title>Student  Management System || Home Page</title>\n"
                                   f'<a href="admin/login.php">Admin</a>{link}<a href="user/login.php">Student</a>')
        if path == "/staff/login.php" and staff:
            return self._send(200, "<title>School  Management System|| Login Page</title>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
