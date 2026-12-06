#!/usr/bin/env python3
# Mock for Bacula-Web SQL injections.
#
# CVE-2014-8295 — /joblogs.php: vuln mode reflects the raw 'jobid' value into a
# MySQL syntax error, mimicking the unsanitised query. Patched mode:
# parameterised query → a benign page with no SQL error, so zero findings.
#
# CVE-2017-15367 — <BACULA_PREFIX>/client-report.php: vuln mode evaluates
#   SELECT name, uname FROM Client WHERE clientid = <client_id>
# for a "-1 UNION ALL SELECT a*b,c*d" (BACULA_DB=mysql, also SQLite) or
# "-1 UNION ALL SELECT CAST(a*b AS TEXT),CAST(c*d AS TEXT)" (BACULA_DB=pgsql)
# client_id and renders the client details like the 7.x template; the other
# form gets the PDO error the real database gives. Patched mode: the 8.0
# integer check ("Critical: provided parameter (client_id) is not valid").
# BACULA_TPL=td renders the 5.x-7.0.1 table template instead of the <dl> one.
import os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qsl

VULN_MODE = os.environ.get("BACULA_MODE", "patched") == "vuln"
CERT_DIR = os.environ.get("CERT_DIR", "/certs")
PORT_HTTP = int(os.environ.get("PORT_HTTP", "80"))
PORT_HTTPS = int(os.environ.get("PORT_HTTPS", "443"))
DB = os.environ.get("BACULA_DB", "mysql")
PREFIX = os.environ.get("BACULA_PREFIX", "")
# "td": the 5.x-7.0.1 template (table cells) instead of the 7.0.2+ <dl> list.
TPL = os.environ.get("BACULA_TPL", "dl")

UNION_NUM = re.compile(r"^-?\d+ UNION ALL SELECT (\d+)\*(\d+),(\d+)\*(\d+)$")
UNION_TXT = re.compile(
    r"^-?\d+ UNION ALL SELECT CAST\((\d+)\*(\d+) AS TEXT\),CAST\((\d+)\*(\d+) AS TEXT\)$")


def client_report_page(client_id):
    """Bacula-Web 7.x client-report.php over a catalog with one client (id 1)."""
    name, version, error = "", "", ""
    num, txt = UNION_NUM.match(client_id), UNION_TXT.match(client_id)
    if client_id == "1":
        name, version = "backup-fd", "9.0.6"
    elif num and DB == "mysql":
        name, version = str(int(num[1]) * int(num[2])), str(int(num[3]) * int(num[4]))
    elif txt and DB == "pgsql":
        name, version = str(int(txt[1]) * int(txt[2])), str(int(txt[3]) * int(txt[4]))
    elif num:
        error = ("SQLSTATE[42804]: Datatype mismatch: 7 ERROR:  UNION types "
                 "character varying and integer cannot be matched")
    elif txt:
        error = ("SQLSTATE[42000]: Syntax error or access violation: 1064 You have "
                 "an error in your SQL syntax; check the manual that corresponds to "
                 "your MySQL server version for the right syntax to use near "
                 "'TEXT),CAST(")
    err_html = ""
    if error:
        err_html = ("<table><tr> <th colspan='2'>Database error</th> \n </tr> \n"
                    "<tr> <td><b>Exception message</b> </td> <td>" + error +
                    "</td> \n </tr> \n</table>")
    if TPL == "td":
        details = (
            "<table><tr>\n\t\t<td>Client name:</td> <td class=\"strong\">" + name + "</td>\n"
            "\t</tr><tr>\n\t\t<td>Client version:</td> <td class=\"strong\">" + version +
            "</td>\n\t</tr></table>"
        )
    else:
        details = (
            "<dl class=\"dl-horizontal\">"
            "<dt>Client name</dt> <dd>" + name + "</dd>"
            "<dt>Client version</dt> <dd>" + version + "</dd>"
            "<dt>Client os</dt> <dd></dd>"
            "<dt>Client arch<dt> <dd></dd>"
            "</dl>"
        )
    return (
        "<!DOCTYPE html><html><head><title>Bacula-Web - Client report</title></head>"
        "<body>" + err_html +
        "<div class=\"container-fluid\"><h3>Client report</h3>"
        + details + "</div></body></html>"
    )


PATCHED_CLIENT_REPORT = (
    "<table><tr> <th colspan='2'>Application error</th> \n </tr> \n"
    "<tr> <td><b>Exception message</b> </td> <td>Critical: provided parameter "
    "(client_id) is not valid</td> \n </tr> \n</table>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == "/joblogs.php":
            # parse_qsl collapses %-encoding; keep the raw jobid so the
            # injected single quote and marker are reflected verbatim.
            jobid = ""
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "jobid":
                    jobid = v
            if VULN_MODE:
                body = (
                    "<html><body>"
                    "You have an error in your SQL syntax; check the manual that "
                    "corresponds to your MySQL server version for the right syntax "
                    "to use near '" + jobid + "' at line 1"
                    "</body></html>"
                )
                self._send(200, body)
            else:
                # Patched: jobid is cast/validated → no backend error leaked.
                self._send(200, "<html><body>No job logs found.</body></html>")
        elif parts.path == PREFIX + "/client-report.php":
            client_id = ""
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == "client_id":
                    client_id = v
            if VULN_MODE or client_id.isdigit():
                self._send(200, client_report_page(client_id))
            else:
                self._send(200, PATCHED_CLIENT_REPORT)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


def _make_https_server(port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(os.path.join(CERT_DIR, "server.crt"),
                        os.path.join(CERT_DIR, "server.key"))
    srv = HTTPServer(("0.0.0.0", port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


if __name__ == "__main__":
    if PORT_HTTPS:
        threading.Thread(
            target=lambda: _make_https_server(PORT_HTTPS).serve_forever(),
            daemon=True,
        ).start()
    if PORT_HTTP:
        HTTPServer(("0.0.0.0", PORT_HTTP), Handler).serve_forever()
    else:
        threading.Event().wait()
