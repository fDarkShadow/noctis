#!/usr/bin/env python3
import hashlib
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln | patched | readme (vulnerable release, query not reachable) | reflect (echoes every request)
MODE = os.environ.get("LOT2248_MODE", "patched")

PLUGINS = {
    "cost-calculator-builder": ("Cost Calculator Builder", "3.2.65", "3.2.66"),
    "frontend-dashboard": ("Frontend Dashboard", "2.2.5", "2.2.6"),
    "quentn-wp": ("Quentn WP", "1.2.8", "1.2.9"),
    "wp-hrm-lite-human-resource-management-system": ("WP HRM LITE", "1.1", "1.2"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        m = re.fullmatch(r"/wp-content/plugins/([a-z0-9-]+)/readme\.txt", url.path)
        if m and m.group(1) in PLUGINS:
            title, vuln, fixed = PLUGINS[m.group(1)]
            version = fixed if MODE == "patched" else vuln
            self._send(200, f"=== {title} ===\r\nStable tag: {version}\r\n")
        elif MODE == "reflect":
            self._send(200, self.path)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "reflect":
            self._send(200, self.path + "\n" + body)
        elif "quentn/api/v1/page-access/" in self.path:
            self._quentn(body)
        elif urlsplit(self.path).path == "/wp-admin/admin-ajax.php":
            self._hrm(parse_qs(body))
        else:
            self._send(404, "Not found")

    def _quentn(self, body):
        try:
            req = json.loads(body)
            signed = hashlib.sha256(f"{req['data']}{req['vu']}".encode()).hexdigest()
        except (ValueError, KeyError):
            return self._send(400, "bad request")
        if MODE != "vuln" or req.get("hash") != signed or req["vu"] <= time.time():
            return self._send(401, '{"code":"api_key_not_set"}', "application/json")
        m = re.fullmatch(r"x' UNION SELECT MD5\((\d+)\),CONCAT\((\d+)\*(\d+)\),3-- -", str(req.get("pid", "")))
        data = []
        if m:
            mark = hashlib.md5(m.group(1).encode()).hexdigest()
            link = f"http://mock/?page_id=&qntn_wp={int(m.group(2)) * int(m.group(3))}"
            data = [{"email": mark, "created_at": "3", "access_link": link}]
        out = {"success": True, "page_id": req.get("pid"), "total": len(data), "data": data}
        self._send(200, json.dumps(out, separators=(",", ":")).replace("/", "\\/"), "application/json")

    def _hrm(self, form):
        if MODE != "vuln" or form.get("action") != ["WPHRMEmployeeAttendanceData"]:
            return self._send(400, "0")
        m = re.fullmatch(r"0 UNION SELECT 1,2,(\d+)\*(\d+),MD5\((\d+)\),5,6,7,8,9,10,11,12-- -",
                         form.get("employee_id", [""])[0])
        rows = []
        if m:
            rows = [{"title": hashlib.md5(m.group(3).encode()).hexdigest(),
                     "start": str(int(m.group(1)) * int(m.group(2))), "backgroundColor": "rgb(31, 137, 127)"}]
        self._send(200, json.dumps(rows, separators=(",", ":")), "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
