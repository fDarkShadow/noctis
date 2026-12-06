#!/usr/bin/env python3
"""Oracle 9iAS XSQL Servlet demo mock — /xsql/demo/adhocsql/query.xsql.

XSQL_MODE:
  vuln     the ad hoc SQL sample runs the "sql" parameter (CVE-2002-1631)
  patched  the XSQL demos are removed (404)
  echo     a 200 page that echoes the query and carries the word USERNAME
           but runs nothing (no finding expected)
XSQL_FORMAT (vuln only):
  xml      raw XSQL output, <ROWSET><ROW num="1"><NOCTIS>…</NOCTIS></ROW>
  html     output rendered through the page's stylesheet (HTML table)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("XSQL_MODE", "patched")
FORMAT = os.environ.get("XSQL_FORMAT", "xml")
SERVER = "Oracle9iAS/9.0.2 Oracle HTTP Server"
PAGE = "/xsql/demo/adhocsql/query.xsql"

PRODUCT_RE = re.compile(r"^\s*select\s+(\d+)\s*\*\s*(\d+)\s+(\w+)\s+from\s+dual\s*$", re.I)
USERS_RE = re.compile(r"^\s*select\s+username\s+from\s+all_users\s*$", re.I)


def run_query(sql):
    """Return (column, rows) for the few statements the mock understands."""
    m = PRODUCT_RE.match(sql)
    if m:
        return m.group(3).upper(), [str(int(m.group(1)) * int(m.group(2)))]
    if USERS_RE.match(sql):
        return "USERNAME", ["SYS", "SYSTEM", "SCOTT"]
    return None, None


def render(col, rows):
    if FORMAT == "html":
        cells = "".join(f"<tr><td>{html.escape(r)}</td></tr>" for r in rows)
        return ("text/html",
                f"<html><body><table border=\"1\"><tr><th>{col}</th></tr>{cells}</table></body></html>")
    body = "".join(f'<ROW num="{i}"><{col}>{html.escape(r)}</{col}></ROW>'
                   for i, r in enumerate(rows, 1))
    return "text/xml", f'<?xml version = \'1.0\'?>\n<page><ROWSET>{body}</ROWSET></page>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Server", SERVER)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        sql = parse_qs(url.query).get("sql", [""])[0]
        if url.path == PAGE and MODE == "vuln":
            col, rows = run_query(sql)
            if col is None:
                self._send(200, "<?xml version = '1.0'?>\n<page><xsql-error action=\"xsql:query\">"
                                "<statement>" + html.escape(sql) + "</statement>"
                                "<message>ORA-00942: table or view does not exist</message>"
                                "</xsql-error></page>", "text/xml")
                return
            ct, body = render(col, rows)
            self._send(200, body, ct)
        elif url.path == PAGE and MODE == "echo":
            self._send(200, "<html><body><h1>Query</h1><p>USERNAME</p><pre>"
                            + html.escape(sql) + "</pre><p>&gt;" + html.escape(sql) + "&lt;</p></body></html>")
        elif url.path == "/":
            self._send(200, "<html><head><title>Oracle HTTP Server</title></head><body>Oracle9iAS</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
