#!/usr/bin/env python3
"""2ClickPortal-like bulletin with a change log page filtered by changes__reference_id.

PORTAL_MODE:
  vuln         / the parameter goes into a numeric SQL condition
  vuln_quoted  / the parameter goes into a quoted SQL condition
  patched      / the parameter is cast to an integer
  echo         / the parameter is only reflected into the page (must not be reported)
"""
import os
import re
import sqlite3
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from itertools import count
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PORTAL_MODE", "patched")
VISITS = count(1)


def rows(value):
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE changes (reference_id TEXT, id INTEGER, note TEXT)")
    db.execute("INSERT INTO changes VALUES ('15', 15, 'Zmiana tresci ogloszenia')")
    try:
        if MODE == "vuln":
            sql = "SELECT note FROM changes WHERE id = " + value
            return db.execute(sql).fetchall()
        if MODE == "vuln_quoted":
            return db.execute("SELECT note FROM changes WHERE reference_id = '" + value + "'").fetchall()
        match = re.match(r"\d+", value)
        return db.execute("SELECT note FROM changes WHERE id = ?", (int(match[0]) if match else 0,)).fetchall()
    except sqlite3.Error:
        return []
    finally:
        db.close()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, '<title>BIP - 2ClickPortal</title>'
                            '<a href="/rejestr-zmian.html?changes__reference_id=15">Rejestr Zmian</a>')
            return
        if url.path != "/rejestr-zmian.html":
            self._send(404, "Not found")
            return
        value = parse_qs(url.query).get("changes__reference_id", [""])[0]
        if MODE == "echo":
            body = "<p>Szukano: " + escape(value) + "</p>"
        else:
            body = "".join("<tr><td>%s</td></tr>" % row[0] for row in rows(value))
        # like a print link, the page repeats its own address
        self._send(200, '<title>Rejestr Zmian</title><a href="%s#print">Drukuj</a><table>%s</table>'
                   "<p>Odwiedziny: %d</p>" % (escape(self.path), body, next(VISITS)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
