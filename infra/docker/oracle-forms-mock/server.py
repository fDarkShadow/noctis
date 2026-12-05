#!/usr/bin/env python3
"""Oracle Forms 10g Listener Servlet mock — CVE-2014-4278.

/forms/lservlet?ifcmd=getinfo&ifip=<ip>,<logfile> starts a frmweb process whose
command line is built from the unvalidated ifip value; the part after the comma
becomes the frmweb log file, written relative to the forms directory, so
./java/<name>.jsp lands in the web-served /forms/java/ folder. The log quotes
its own file name ("Server Log Filename: ..."), so a name that holds a JSP
scriptlet turns the log into a running JSP.

Modes (ORACLE_FORMS_MODE):
  vuln    — writes the log and "runs" /forms/java/*.jsp: each NOCTIS sum
            print is evaluated, and the self-delete (rm of the JSP's real
            path) removes the stored file.
  static  — writes the log but serves /forms/java/ files as plain text (no JSP
            engine), so the scriptlet source comes back unevaluated.
  patched — getinfo answers but ifip is validated: no log file is written.
"""
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("ORACLE_FORMS_MODE", "patched")
FILES = {}
LOCK = threading.Lock()

LSERVLET_UP = (
    "<HTML><HEAD><TITLE>Oracle Forms Services</TITLE></HEAD><BODY>"
    "<H2>Forms Services</H2><P>Listener servlet is up</P></BODY></HTML>"
)

PRINT_RE = re.compile(r'out\.print\("NOCTIS"\+\((\d+)\+(\d+)\)\+"END"\);')
RM_RE = re.compile(
    r'if\(application\.getRealPath\(request\.getServletPath\(\)\)!=null\)'
    r'Runtime\.getRuntime\(\)\.exec\("rm"\+\(char\)32\+'
    r'application\.getRealPath\(request\.getServletPath\(\)\)\);'
)


def log_content(logfile):
    stamp = time.strftime("%a %b %d %H:%M:%S %Y")
    return (
        "FORMS CONNECTION ACTIVITY LOG FILE\n"
        "Developer:Forms/LogRecord\n"
        "[%s EDT]::Server Start-up Data:\n"
        "\tServer Log Filename: %s\n"
        "\tServer Hostname: oraforms10g\n"
        "\tServer Port: 0\n"
        "\tServer Pool: 1\n"
        "\tServer Process Id: %d\n" % (stamp, logfile, os.getpid())
    )


def run_jsp(name, content):
    """Emulate the JSP engine for the scriptlets this mock understands."""
    out = []
    pos = 0
    delete = False
    for m in re.finditer(r"<%(.*?)%>", content, re.S):
        out.append(content[pos:m.start()])
        code = m.group(1)
        p = PRINT_RE.search(code)
        if p:
            out.append("NOCTIS%dEND" % (int(p.group(1)) + int(p.group(2))))
        if RM_RE.search(code):
            delete = True
        pos = m.end()
    out.append(content[pos:])
    if delete:
        with LOCK:
            FILES.pop(name, None)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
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

    def _query(self):
        q = self.path.split("?", 1)[1] if "?" in self.path else ""
        params = {}
        for part in q.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                params[k] = unquote(v)
        return params

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/forms/lservlet":
            params = self._query()
            if params.get("ifcmd") != "getinfo":
                self._send(200, LSERVLET_UP)
                return
            ifip = params.get("ifip", "")
            if MODE != "patched" and "," in ifip:
                logfile = ifip.split(",", 1)[1]
                # frmweb refuses whitespace; the file must land under ./java/.
                if logfile.startswith("./java/") and not re.search(r"\s", logfile):
                    name = logfile[len("./java/"):]
                    if "/" not in name:
                        with LOCK:
                            FILES[name] = log_content(logfile)
            sid = "%032x" % (int(time.time() * 1e6) & ((1 << 128) - 1))
            self._send(
                200,
                "<HTML><BODY>serverURL=/forms/lservlet;jsessionid=%s"
                "<BR>ifcmd=getinfo OK</BODY></HTML>" % sid,
            )
            return
        if path.startswith("/forms/java/"):
            name = unquote(path[len("/forms/java/"):])
            with LOCK:
                content = FILES.get(name)
            if content is None:
                self._send(404, "<HTML><BODY>404 Not Found</BODY></HTML>")
            elif MODE == "static":
                self._send(200, content, "text/plain")
            else:
                self._send(200, run_jsp(name, content))
            return
        self._send(404, "<HTML><BODY>404 Not Found</BODY></HTML>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
