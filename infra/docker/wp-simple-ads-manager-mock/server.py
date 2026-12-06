#!/usr/bin/env python3
"""WordPress Simple Ads Manager mock — CVE-2015-2824.

Emulates wp-content/plugins/simple-ads-manager/sam-ajax-admin.php, action
load_posts. The real script (SHORTINIT, no auth, no magic quotes) runs
    SELECT wp.id, wp.post_title AS title, wp.post_type AS type FROM wp_posts wp
    WHERE wp.post_status = 'publish' AND FIND_IN_SET(wp.post_type, 'post,page{$custs}')
and prints json_encode(['status' => 'success', 'total' => N, 'records' => [...]]).

The query runs on a real SQLite database (in memory) with a FIND_IN_SET function
registered, so the injected condition is really evaluated.

SAM_MODE:
  vuln      <= 2.6.96 — cstr concatenated into the query
  patched   2.7.97 — cstr passed through $wpdb->escape(): it stays inside the string
  constant  not the plugin: every POST to the script answers the same one-post list
"""
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SAM_MODE", "patched")

SCRIPTS = {
    "/wp-content/plugins/simple-ads-manager/sam-ajax-admin.php",
    "/wordpress/wp-content/plugins/simple-ads-manager/sam-ajax-admin.php",
}


def find_in_set(needle, haystack):
    return 1 if needle in str(haystack).split(",") else 0


def db():
    con = sqlite3.connect(":memory:")
    con.create_function("find_in_set", 2, find_in_set)
    con.execute("CREATE TABLE wp_posts (id INTEGER, post_title TEXT, post_type TEXT, post_status TEXT)")
    con.executemany("INSERT INTO wp_posts VALUES (?,?,?,?)", [
        (1, "Hello world!", "post", "publish"),
        (2, "Sample Page", "page", "publish"),
        (3, "Draft idea", "post", "draft"),
    ])
    return con


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _load_posts(self, params):
        custs = params.get("cstr", [""])[0]
        if MODE == "constant":
            rows = [(1, "Hello world!", "post")]
        else:
            try:
                if MODE == "vuln":
                    sql = ("SELECT id, post_title, post_type FROM wp_posts WHERE post_status = 'publish' "
                           "AND find_in_set(post_type, 'post,page" + custs + "') ORDER BY id")
                    rows = db().execute(sql).fetchall()
                else:
                    rows = db().execute(
                        "SELECT id, post_title, post_type FROM wp_posts WHERE post_status = 'publish' "
                        "AND find_in_set(post_type, ?) ORDER BY id", ("post,page" + custs,)).fetchall()
            except sqlite3.Error:
                rows = []  # wpdb hides the error, get_results returns null
        records = [{"id": str(r[0]), "title": r[1], "type": "Post" if r[2] == "post" else "Page", "recid": i + 1}
                   for i, r in enumerate(rows)]
        out = {"status": "success", "total": len(records), "records": records}
        self._send(200, json.dumps(out, separators=(",", ":")), "application/json; charset=UTF-8")

    def _handle(self, params):
        path = urlsplit(self.path).path
        if path not in SCRIPTS:
            return self._send(404, "<html><body>Page not found</body></html>")
        action = params.get("action", [None])[0]
        if action is None:
            return self._send(200, "-1")
        if action == "load_posts":
            return self._load_posts(params)
        self._send(200, json.dumps({"status": "error", "message": "Error"}), "application/json")

    def do_GET(self):
        self._handle(parse_qs(urlsplit(self.path).query, keep_blank_values=True))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("latin-1") if n else ""
        params = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        params.update(parse_qs(body, keep_blank_values=True))
        self._handle(params)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
