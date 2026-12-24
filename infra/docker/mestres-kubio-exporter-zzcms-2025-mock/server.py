#!/usr/bin/env python3
"""Checkout Mestres (CVE-2025-2266), Kubio (CVE-2025-2294), WP Ultimate Exporter
(CVE-2025-2332) and ZZCMS (CVE-2025-22957). LOT2036_MODE: vuln, patched, other (a catch-all
that returns a passwd file and echoes the request everywhere) or blocked (vulnerable releases
where the file inclusion does not answer)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("LOT2036_MODE", "patched")
VULN = MODE in ("vuln", "blocked")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
HOME = "<!DOCTYPE html><html><body><h1>My shop</h1></body></html>"


def readme(title, version):
    return "\ufeff=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Release\n" % (
        title, version, version)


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            return self._send(200, PASSWD + self.path)
        if url.path == "/wp-content/plugins/kubio/readme.txt":
            return self._send(200, readme("Kubio AI Page Builder", "2.5.1" if VULN else "2.5.2"), "text/plain")
        if url.path == "/wp-content/plugins/wp-ultimate-exporter/Readme.txt":
            return self._send(200, readme("Export All Posts, Products, Orders, Refunds & Users",
                                          "2.13" if VULN else "2.14"), "text/plain")
        if url.path == "/":
            tpl = query.get("__kubio-site-edit-iframe-classic-template", [""])[0]
            if (MODE == "vuln" and "__kubio-site-edit-iframe-preview" in query
                    and tpl.startswith("../") and tpl.endswith("/etc/passwd")):
                return self._send(200, PASSWD)
            return self._send(200, HOME)
        if url.path == "/zhanting/index.php":
            sql = query.get("id", [""])[0]
            if VULN and sql.startswith("-1' UNION ALL SELECT ") and sql.count("7919*6007") == 37:
                return self._send(200, "<html><title>noctis47569433</title></html>")
            return self._send(200, HOME)
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "other":
            return self._send(200, PASSWD + self.path + body)
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php" and parse_qs(body).get("action") == ["cwmpUpdateOptions"]:
            if VULN:
                return self._send(200, "Nenhum dado foi enviado.")
            return self._send(403, '{"success":false,"data":"Acesso negado."}', "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
