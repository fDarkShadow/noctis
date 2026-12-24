#!/usr/bin/env python3
# Mock of ProjectWorlds Online Time Table Generator. MODE: vuln | nobuffer (no redirect header, as without PHP output
# buffering) | patched (admin scripts require a session) | other.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("TT_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if MODE == "other":
            return self._send(200, "<html><title>Some site</title></html>")
        if url.path == "/timetable/index.php":
            return self._send(200, "<html><title>Time Table Generator</title><h1>Time Table Generator PHP MYSQL</h1></html>")
        if not url.path.startswith("/timetable/admin/"):
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(302, headers={"Location": "index.php"})
        if url.path == "/timetable/admin/deletecourse.php":
            if "course_id" in q and MODE == "vuln":
                return self._send(302, "\n\n", {"Location": "admindashboard.php?info=course"})
            return self._send(200, "\n\n")
        if url.path == "/timetable/admin/add_course.php":
            return self._send(200, '<h2>Add Department</h2><form method="POST"><input type="submit" name="save"/></form>')
        if url.path in ("/timetable/admin/student.php", "/timetable/admin/teacher.php"):
            who = "Student" if "student" in url.path else "Teacher"
            row = ""
            if MODE != "empty":
                row = ("<tr><td>1</td><td>demo</td><td>demo@example.test</td><td>demo</td>"
                       "<td><a href='admindashboard.php?info=update%s&%s_id=1'>Update</a></td></tr>"
                       % (who.lower(), "stu" if who == "Student" else "teacher"))
            return self._send(200, "<script>delete%s.php</script><table><tr><th>%s Id</th><th>Password</th></tr>%s</table>"
                              % (who.lower(), who, row))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443
