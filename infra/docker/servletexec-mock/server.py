#!/usr/bin/env python3
"""Unify eWave ServletExec 3.0C /servlet/ invoker mock — CVE-2000-1024.

ServletExec runs any class named in /servlet/<class>, including the
unregistered UploadServlet (multipart `uploadDir` + `File1` → file written
anywhere). Unknown classes answer 404.

Modes (SERVLETEXEC_MODE):
  vuln          — com.unify.servletexec.UploadServlet answers GET with 200 and
                  the upload form (the NASL's class name)
  vuln_ewave    — only the advisory's class name
                  com.unify.ewave.servletexec.UploadServlet is present and
                  answers GET with 400 "HTTP method GET is not supported"
  patched       — ServletExec 3.0E: UploadServlet is not invocable (404 like
                  any unknown class)
  patched_catchall — invoker that answers 200 for every /servlet/ path (the
                  NASL's random-servlet control must stop the check)
  patched_pkg500   — invoker that answers 500 "class not found" for every
                  com.unify.* class (the same-package control must stop it)

CVE-2002-0892 (JSP10Servlet physical path disclosure) modes:
  vuln_pathdisc     — JSP10Servlet and any missing *.jsp answer with the
                      "Error. The file was not found. (filename = <web root path>)"
                      page (ServletExec ISAPI filter on IIS)
  vuln_pathdisc_jsp — only a missing *.jsp discloses (JSP10Servlet invocation is
                      blocked: 404)
  patched_pathdisc_catchall — every request answers with that error text (the
                      random-servlet control must stop the check)

CVE-2002-0893 (ServletExec 4.1 ISAPI JSP10Servlet file read):
  jsp10_vuln     — /servlet/com.newatlanta.servletexec.JSP10Servlet/..%5c..%5cglobal.asa
                   returns the global.asa source; any other file 404
  jsp10_catchall — returns the global.asa text for every file (control must stop it)
  patched        — JSP10Servlet traversal refused (404)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SERVLETEXEC_MODE", "patched")

UPLOAD_FORM = (
    "<html><head><title>UploadServlet</title></head><body>\n"
    "<form method=POST enctype='multipart/form-data'>\n"
    "Upload Directory: <input type=text size=35 name=uploadDir><br>\n"
    "File to Upload: <input type=file size=35 name=File1><br>\n"
    "<input type=submit name=\"Upload Files\" value=\"Upload Files\">\n"
    "</form></body></html>\n"
)
PATH_ERR = (
    "<html><head><title>ServletExec Error</title></head><body>\n"
    "<h3>com.newatlanta.servletexec.JSP10Servlet</h3>\n"
    "<p>Error. The file was not found. (filename = C:\\Inetpub\\wwwroot\\%s)</p>\n"
    "</body></html>\n"
)
GLOBAL_ASA = (
    '<OBJECT RUNAT=Server SCOPE=Application ID=Counter PROGID="MSWC.Counters">\n'
    "</OBJECT>\n"
    "<SCRIPT LANGUAGE=VBScript RUNAT=Server>\n"
    "Sub Application_OnStart\nEnd Sub\n</SCRIPT>\n"
)
NOT_FOUND = "<html><body><h1>404 Not Found</h1>Servlet not found</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "ServletExec/3.0"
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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path.startswith("/servlet/com.newatlanta.servletexec.JSP10Servlet/"):
            tail = path.rsplit("/", 1)[-1].lower()
            if MODE == "jsp10_catchall" or (MODE == "jsp10_vuln" and tail.endswith("global.asa")):
                self._send(200, GLOBAL_ASA, "text/plain")
            else:
                self._send(404, NOT_FOUND)
            return
        jsp10 = "/servlet/com.newatlanta.servletexec.JSP10Servlet"
        if MODE == "patched_pathdisc_catchall":
            self._send(200, PATH_ERR % "x.jsp")
        elif MODE == "vuln_pathdisc" and path == jsp10:
            self._send(200, PATH_ERR % "")
        elif MODE in ("vuln_pathdisc", "vuln_pathdisc_jsp") and path.endswith(".jsp"):
            self._send(500, PATH_ERR % path.lstrip("/").replace("/", "\\"))
        elif MODE == "vuln" and path == "/servlet/com.unify.servletexec.UploadServlet":
            self._send(200, UPLOAD_FORM)
        elif MODE == "vuln_ewave" and path == "/servlet/com.unify.ewave.servletexec.UploadServlet":
            self._send(400, "<html><body>HTTP method GET is not supported by this URL</body></html>")
        elif MODE == "patched_catchall" and path.startswith("/servlet/"):
            self._send(200, "<html><body>ServletExec</body></html>")
        elif MODE == "patched_pkg500" and path.startswith("/servlet/com.unify."):
            self._send(500, "<html><body>500 Internal Server Error: class not found</body></html>")
        elif path == "/":
            self._send(200, "<html><body>It works</body></html>")
        else:
            self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
