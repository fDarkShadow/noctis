#!/usr/bin/env python3
"""Chipmunk Pwngame 1.0 mock — pwn.php front page + authenticate.php login.

authenticate.php builds SELECT * FROM players WHERE username='$u' AND password='$p' from the
raw POST fields (magic_quotes_gpc off); a matching row shows "Thanks for logging in" and the
"Main player Page", otherwise a refusal page. The query really runs on in-memory SQLite.

PWN_MODE: vuln | vuln_dropctl (false-condition login gets no reply) | anylogin (every login
admitted) | magicquotes (quotes escaped) | patched (prepared statement).
PWN_DIR: install directory prefix (default "/pwngame"; "" = web root).
"""
import os
import re
import socket
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PWN_MODE", "patched")
DIR = os.environ.get("PWN_DIR", "/pwngame")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE players (id INTEGER, username TEXT, password TEXT)")
DB.execute("INSERT INTO players VALUES (1, 'player1', 'S3cretPw')")

FALSE_COND = re.compile(r"' or (\d+)=(\d+)")

FRONT = ("<html><head><title>Pwngame</title></head><body><h1>Pwngame</h1>"
         "<form action='authenticate.php' method='post'>Username <input name='username'> "
         "Password <input type='password' name='password'><input type='submit' name='submit'></form>"
         "<p>Powered by <a href='http://www.chipmunk-scripts.com'>Chipmunk Scripts</a></p></body></html>")
OK = ("<html><body><p>Thanks for logging in</p><h2>Main player Page</h2>"
      "<p>Welcome back.</p></body></html>")
BAD = "<html><body><p>Sorry, your username or password was incorrect.</p></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def do_GET(self):
        if self._path() == DIR + "/pwn.php":
            self._send(200, FRONT)
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, u, p):
        if MODE == "patched":
            return DB.execute("SELECT * FROM players WHERE username=? AND password=?", (u, p)).fetchall()
        if MODE == "magicquotes":
            u, p = u.replace("'", "''"), p.replace("'", "''")
        try:
            return DB.execute("SELECT * FROM players WHERE username='" + u + "' AND password='" + p + "'").fetchall()
        except sqlite3.Error:
            return []

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        if self._path() != DIR + "/authenticate.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        u = form.get("username", [""])[0]
        p = form.get("password", [""])[0]
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(u)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return
        if MODE == "anylogin" or self._rows(u, p):
            self._send(200, OK)
        else:
            self._send(200, BAD)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
