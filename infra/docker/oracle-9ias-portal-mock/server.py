#!/usr/bin/env python3
"""Oracle 9iAS Portal mock — PORTAL_DEMO.ORG_CHART hierarchy demo (CVE-2003-1193).

/pls/portal/PORTAL_DEMO.ORG_CHART.SHOW renders the Portal "Organization Chart"
hierarchy demo. Its p_arg_names / p_arg_values pairs set the hierarchy options;
the value paired with _start_with_value is spliced inside a quoted literal of
the hierarchy query's START WITH clause.

PORTAL_MODE:
  vuln      the _start_with_value value is concatenated into the SQL: a quote
            closes the literal, and an appended
            "union select <expr>,null,null,null,null from dual--" adds a row
            whose first column is shown as an employee name. <expr> is
            evaluated for the forms the probe uses: 'text'||to_char(A+B).
            An unbalanced quote answers the mod_plsql error page (ORA-01756).
  fixed     the demo is still executable by PUBLIC, but the value is bound:
            the chart is rendered and the injected text only matches no row.
  patched   EXECUTE on PORTAL_DEMO.ORG_CHART revoked from PUBLIC: mod_plsql
            answers 404 for the procedure.
  reflector honeypot: every path answers 200 with an "Organization Chart"
            title and echoes the decoded query string.

PORTAL_LAYOUT:
  90        (default) Portal 9.0.x: /pls/portal/PORTAL_DEMO.ORG_CHART.SHOW
  30        Portal 3.0.x: /pls/portal30/PORTAL30_DEMO.ORG_CHART.SHOW
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote

from mocklib import serve

MODE = os.environ.get("PORTAL_MODE", "patched")
LAYOUT = os.environ.get("PORTAL_LAYOUT", "90")
DEMO = "/pls/portal30/portal30_demo.org_chart.show" if LAYOUT == "30" else "/pls/portal/portal_demo.org_chart.show"
OWNER = "PORTAL30" if LAYOUT == "30" else "PORTAL"

EMPLOYEES = [("KING", "PRESIDENT"), ("JONES", "MANAGER"), ("BLAKE", "MANAGER"),
             ("CLARK", "MANAGER"), ("SCOTT", "ANALYST"), ("FORD", "ANALYST")]

UNION = re.compile(
    r"^(?P<lit>[^']*)'\s*union\s+select\s+(?P<expr>.+?)\s*,\s*null\s*,\s*null\s*,\s*null\s*,\s*null\s+"
    r"from\s+dual\s*--.*$", re.I | re.S)
CONCAT_SUM = re.compile(r"^'([^']*)'\s*\|\|\s*to_char\(\s*(\d+)\s*\+\s*(\d+)\s*\)$", re.I)


def chart(rows):
    cells = "".join("<TR><TD><A HREF=\"#\">%s</A></TD><TD>%s</TD></TR>\n" % (html.escape(n), html.escape(j))
                    for n, j in rows)
    return ("<HTML><HEAD><TITLE>Organization Chart</TITLE></HEAD>\n<BODY>\n"
            "<H2>Organization Chart</H2>\n<TABLE BORDER=1>\n" + cells +
            "</TABLE>\n<HR><FONT SIZE=-1>Oracle Portal hierarchy component PORTAL_DEMO.ORG_CHART</FONT>\n"
            "</BODY></HTML>\n")


def ora_error(code, msg):
    return ("<HTML><HEAD><TITLE>Error</TITLE></HEAD><BODY><H2>Error</H2>\n"
            "<PRE>ORA-%05d: %s\nORA-06512: at \"%s.WWV_HIERARCHY\", line 1021</PRE>\n"
            "</BODY></HTML>\n" % (code, msg, OWNER))


class Handler(BaseHTTPRequestHandler):
    server_version = "Oracle HTTP Server Powered by Apache/1.3.22 (Unix) mod_plsql/3.0.9.8.3b"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self, path):
        self._send(404, "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY><H1>Not Found</H1>"
                   "The requested URL " + html.escape(unquote(path)) + " was not found on this server.</BODY></HTML>\n")

    def _start_with_value(self, query):
        pairs = parse_qsl(query, keep_blank_values=True)
        names = [v for k, v in pairs if k.lower() == "p_arg_names"]
        values = [v for k, v in pairs if k.lower() == "p_arg_values"]
        for n, v in zip(names, values):
            if n.lower() == "_start_with_value":
                return v
        return None

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "reflector":
            self._send(200, "<HTML><HEAD><TITLE>Organization Chart</TITLE></HEAD><BODY>"
                       + unquote(path) + " " + unquote(query.replace("+", " ")) + "</BODY></HTML>\n")
            return
        if path.lower() == DEMO and MODE in ("vuln", "fixed"):
            value = self._start_with_value(query)
            if value is None or MODE == "fixed":
                self._send(200, chart(EMPLOYEES))
                return
            m = UNION.match(value)
            if m:
                expr = m.group("expr").strip()
                c = CONCAT_SUM.match(expr)
                if c:
                    self._send(200, chart(EMPLOYEES + [(c.group(1) + str(int(c.group(2)) + int(c.group(3))), "")]))
                else:
                    self._send(404, ora_error(904, "invalid identifier"))
                return
            if value.count("'") % 2:
                self._send(404, ora_error(1756, "quoted string not properly terminated"))
                return
            self._send(200, chart(EMPLOYEES))
            return
        if path == "/":
            self._send(200, "<HTML><BODY><H1>Oracle9i Application Server</H1></BODY></HTML>\n")
            return
        self._not_found(path)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
