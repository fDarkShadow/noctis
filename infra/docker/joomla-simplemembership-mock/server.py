#!/usr/bin/env python3
"""Joomla + OrdaSoft Simple Membership mock: task=checkLoginPass runs the query on a real SQL engine (SQLite).

Modes: vuln (concatenated login), patched (quoted login, 7.4.0 manifest), version (quoted login, old manifest),
echo (answers "success" to everything, no manifest), absent (no extension)."""
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("JOOMLA_SIMPLEMEMBERSHIP_MODE", "patched")
# bcrypt hash of "noctisProbe" (the hash the test injects); the mock cannot run bcrypt, so it maps it back.
KNOWN = {"$2y$04$i9nQ/CK3ZLMGUIZksrGClO806ITBBRqQ0ui/sjFmRj1H2J1rBXow2": "noctisProbe"}


def check_login(login, password):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (username TEXT, password TEXT)")
    db.execute("INSERT INTO users VALUES ('admin', '$2y$10$abcdefghijklmnopqrstuv')")
    try:
        if MODE == "vuln":
            row = db.execute("SELECT password FROM users WHERE username='" + login + "'").fetchone()
        else:
            row = db.execute("SELECT password FROM users WHERE username=?", (login,)).fetchone()
    except sqlite3.Error:
        return "error"
    return "success" if row and KNOWN.get(row[0]) == password else "error"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        task = url.path == "/index.php" and q.get("option") == "com_simplemembership" and q.get("task") == "checkLoginPass"
        if MODE == "echo" and task:
            self._send(200, json.dumps("success"))
        elif task and MODE not in ("absent", "echo"):
            self._send(200, json.dumps(check_login(q.get("login", ""), q.get("pass", ""))))
        elif url.path == "/administrator/components/com_simplemembership/simplemembership.xml" and MODE not in ("absent", "echo"):
            version = "7.4.0" if MODE == "patched" else "7.1.1"
            self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component">\n<name>Simple Membership</name>\n'
                            '<authorUrl>http://www.ordasoft.com</authorUrl>\n<version>%s FREE</version>\n</extension>\n' % version,
                       "application/xml")
        else:
            self._send(404, "<html><title>404 - Component not found</title></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
