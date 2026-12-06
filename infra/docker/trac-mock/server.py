#!/usr/bin/env python3
"""Edgewall Trac 0.9 ticket query module mock (CVE-2005-3980).

The /query handler rebuilds the SQL the way trac/ticket/query.py
(Query.get_sql) does in Trac 0.9 and runs it on a real in-memory SQLite
database holding two open tickets. In Trac 0.9 the ``group`` argument is
pasted unchecked into the SELECT list (``t.<group> AS <group>``) and the
ORDER BY clause; Trac 0.9.1 drops a ``group`` that is not a ticket field.
A database error is rendered like Trac's internal-error page
("<title>Oops - <project> - Trac</title>" + "Trac detected an internal error").

TRAC_MODE: vuln     Trac 0.9, group pasted into the SQL
           patched  Trac 0.9.1, group not naming a ticket field is dropped
           oops     honeypot: internal-error page for any unknown group
TRAC_DIR:  install prefix of the Trac environment ("" or e.g. "/trac")
"""
import os
import sqlite3
import threading
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("TRAC_MODE", "patched")
PREFIX = os.environ.get("TRAC_DIR", "").rstrip("/")
PROJECT = "Noctis Lab"

FIELDS = ["summary", "reporter", "owner", "description", "type", "status",
          "priority", "milestone", "component", "version", "severity",
          "resolution", "keywords", "cc"]
DEFAULT_COLS = ["id", "summary", "status", "type", "priority", "milestone",
                "component"]

LOCK = threading.Lock()
DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.executescript("""
CREATE TABLE ticket (id integer PRIMARY KEY, type text, time integer,
  changetime integer, component text, severity text, priority text,
  owner text, reporter text, cc text, version text, milestone text,
  status text, resolution text, summary text, description text,
  keywords text);
CREATE TABLE enum (type text, name text, value text);
INSERT INTO enum VALUES ('priority','blocker','1'),('priority','critical','2'),
  ('priority','major','3'),('priority','minor','4'),('priority','trivial','5');
INSERT INTO ticket (id,type,time,changetime,component,priority,owner,reporter,
  milestone,status,summary) VALUES
  (1,'defect',1133000000,1133000000,'component1','major','somebody','alice',
   'milestone1','new','Login page shows a blank form'),
  (2,'task',1133100000,1133100000,'component2','minor','somebody','bob',
   'milestone2','assigned','Document the backup procedure');
""")


def get_sql(group, order="priority"):
    """Trac 0.9 Query.get_sql for the default open-ticket query."""
    cols = DEFAULT_COLS[:]
    if group in cols:
        cols.remove(group)

    def add_cols(*args):
        for c in args:
            if c not in cols:
                cols.append(c)
    if group:
        add_cols(group)
    add_cols("priority", "time", "changetime", order)

    sql = ["SELECT " + ",".join("t.%s AS %s" % (c, c) for c in cols)]
    sql.append(",priority.value AS priority_value")
    sql.append("\nFROM ticket AS t")
    for col in [c for c in ("status", "resolution", "priority", "severity")
                if c == order or c == group or c == "priority"]:
        sql.append("\n  LEFT OUTER JOIN enum AS %s ON (%s.type='%s' AND %s.name=%s)"
                   % (col, col, col, col, col))
    sql.append("\nWHERE COALESCE(t.status,'') IN ('new','assigned','reopened')")
    sql.append("\nORDER BY ")
    order_cols = [(order, 0)]
    if group and group != order:
        order_cols.insert(0, (group, 0))
    for name, _desc in order_cols:
        col = "t." + name
        if name == "id":
            sql.append("COALESCE(%s,0)=0," % col)
        else:
            sql.append("COALESCE(%s,'')=''," % col)
        if name in ("status", "resolution", "priority", "severity"):
            sql.append("%s.value" % name)
        else:
            sql.append(col)
        if name == group and name != order:
            sql.append(",")
    if order != "id":
        sql.append(",t.id")
    return "".join(sql)


def page(title, body):
    return ("<!DOCTYPE html>\n<html><head><title>%s - %s - Trac</title>"
            '<link rel="stylesheet" href="%s/chrome/common/css/trac.css" type="text/css" />'
            "</head><body>\n<div id=\"banner\"><h1><a id=\"logo\" href=\"%s/\">%s</a></h1></div>\n"
            "%s\n<div id=\"footer\"><a id=\"tracpowered\" href=\"http://trac.edgewall.com/\">"
            "Powered by Trac 0.9</a></div></body></html>\n"
            % (title, PROJECT, PREFIX, PREFIX, PROJECT, body))


def oops(message):
    return page("Oops", '<div id="content" class="error">\n <h3>Oops...</h3>\n'
                ' <div class="message">\n  <strong>Trac detected an internal error:</strong>\n'
                "  <pre>%s</pre>\n </div>\n</div>" % escape(message))


def query_page(group, rows):
    opts = "".join('<option value="%s"%s>%s</option>' % (
        f, ' selected="selected"' if f == group else "", f) for f in FIELDS)
    trs = "".join('<tr><td class="id"><a href="%s/ticket/%d">#%d</a></td><td>%s</td></tr>'
                  % (PREFIX, r[0], r[0], escape(str(r[1]))) for r in rows)
    return page("Custom Query",
                '<div id="content" class="query">\n<h1>Custom Query (%d matches)</h1>\n'
                '<form id="query" method="post" action="%s/query">\n'
                '<label for="group">Group results by</label>\n<select name="group" id="group">'
                '<option></option>%s</select>\n</form>\n<table class="listing tickets">%s</table>\n</div>'
                % (len(rows), PREFIX, opts, trs))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PREFIX + "/query":
            if url.path in (PREFIX + "/", PREFIX or "/"):
                return self._send(200, page("Welcome", "<h1>Welcome to Trac 0.9</h1>"))
            return self._send(404, page("Error", "<h3>Not Found</h3>"))
        args = parse_qs(url.query, keep_blank_values=True)
        group = args.get("group", [None])[0] or None
        if MODE != "vuln" and group not in FIELDS:
            if MODE == "oops" and group:
                return self._send(500, oops('near "%s": syntax error' % group[:20]))
            group = None
        with LOCK:
            try:
                rows = DB.execute(get_sql(group)).fetchall()
            except sqlite3.Error as e:
                return self._send(500, oops(str(e)))
        self._send(200, query_page(group, rows))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
