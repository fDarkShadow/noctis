#!/usr/bin/env python3
"""DBMan db.cgi mock — CGI ERROR page with environment dump (CVE-2000-0381).

DBMAN_MODE  vuln (default): unknown db prints the CGI ERROR page quoting the db name
                            and the environment dump;
            patched: unknown db gives a short "Database not found" page;
            fixedname: prints the page for "no-db" only (name not quoted for others);
            generic: another app's "CGI ERROR" page without the name / dump;
            reflect: echoes the query string with CGI ERROR text but no dump.
DBMAN_DIR   location of db.cgi (default /scripts/dbman).
"""
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DBMAN_MODE", "vuln")
DIR = os.environ.get("DBMAN_DIR", "/scripts/dbman").rstrip("/")


def dump(name):
    return ("<html><body><pre>CGI ERROR\n==========================================\n"
            "Error Message      : Can't open file\n"
            "name: %s at /home/www/cgi-bin/dbman/db.cgi line 87\n\n"
            "Perl Version        : 5.006001\nPATH                : /usr/local/bin:/usr/bin\n"
            "SERVER_ADDR         : 10.0.0.5\nSERVER_SOFTWARE     : Apache/1.3.12 (Unix)\n"
            "</pre></body></html>" % name)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/db.cgi":
            return self._send(404, "Not found")
        name = parse_qs(u.query).get("db", [""])[0]
        if MODE == "vuln":
            return self._send(200, dump(name))
        if MODE == "fixedname":
            return self._send(200, dump(name) if name == "no-db" else "<html>Database error</html>")
        if MODE == "generic":
            return self._send(200, "<pre>CGI ERROR\nSomething failed\nPerl Version : 5.8</pre>")
        if MODE == "reflect":
            return self._send(200, "<html>CGI ERROR for db=%s</html>" % name)
        self._send(200, "<html>Database not found</html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
