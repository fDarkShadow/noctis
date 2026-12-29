#!/usr/bin/env python3
import html, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: Clinic Queuing System 1.0. patched: the same pages with the parameters escaped.
# other: another queuing application (no fixed release exists to stand in for).
MODE = os.environ.get("CQS_MODE", "patched")


def esc(s):
    return s if MODE == "vuln" else html.escape(s)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "other":
            if url.path == "/login.php":
                self._send(200, "<html><head><title>LOGIN | Queue Manager</title></head><body></body></html>")
            else:
                self._send(404, "Not found")
        elif url.path == "/login.php":
            self._send(200, "<html><head><title>LOGIN | Clinic Queuing System</title></head><body>"
                            "<form id=\"login-form\"></form><a href=\"./patient_side.php\">Patient Form Page</a>"
                            "<script>$.ajax({url:'./LoginRegistration.php?a=login'})</script></body></html>")
        elif url.path == "/patient_side.php":
            title = esc(q.get("page", "home").replace("_", " "))
            title = title[:1].upper() + title[1:]
            self._send(200, "<html><head>\n    <title>" + title + " | CQS</title></head><body>"
                            "<a class=\"navbar-brand\">Clinic Queuing System</a>"
                            "<form action=\"\" id=\"patient-form\"></form></body></html>")
        elif url.path == "/manage_user.php" and q.get("id", "") > "0":
            self._send(500, "")
        elif url.path == "/manage_user.php":
            self._send(200, "<h1>Add New User</h1><form action=\"\" id=\"update-user\">\n"
                            "<input type=\"hidden\" name=\"user_id\" value=\"" + esc(q.get("id", "")) + "\">"
                            "</form><script>$.ajax({url:'./LoginRegistration.php?a=save_user'})</script>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
