#!/usr/bin/env python3
"""Apache Tomcat 4.x invoker servlet error page XSS mock (CVE-2002-0682).

The error pages follow jakarta-tomcat-4.0.3 ErrorReportValve.java: the status message
is filtered (RequestUtil.filter), the exception stack trace inside <pre> is not.
InvokerServlet throws "Cannot allocate servlet instance for path <requestURI>" when a
container interface (org.apache.catalina.ContainerServlet / Context) cannot be
instantiated; getRequestURI() is the raw, undecoded request path.

TOMCAT_0682_MODE:
  vuln       Tomcat 4.0.3: /servlet/org.apache.catalina.<iface>/... (ROOT and /examples)
             answers 500 with the raw URI in the stack trace
  patched    Tomcat 4.0.5 / 4.1.12: org.apache.catalina.* through the invoker is 404,
             message filtered
  reflector  honeypot: every path answers the vulnerable-looking 500 page with the raw
             URI, so the absent-path control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOMCAT_0682_MODE", "patched")
SERVER_INFO = "Apache Tomcat/4.0.3" if MODE != "patched" else "Apache Tomcat/4.0.5"
IFACES = ("org.apache.catalina.ContainerServlet", "org.apache.catalina.Context")

HEAD = ("<html><head><title>{info} - Error report</title><STYLE><!--H1{{font-family : "
        "sans-serif,Arial,Tahoma;color : white;background-color : #0086b2;}} --></STYLE> "
        "</head><body><h1>{info} - HTTP Status {code} - {msg}</h1><HR size=\"1\" noshade>")


def filt(s):
    """RequestUtil.filter()"""
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def page_500(uri):
    msg = "Cannot allocate servlet instance for path " + uri
    iface = uri.split("/servlet/", 1)[-1].split("/", 1)[0]
    return (HEAD.format(info=SERVER_INFO, code=500, msg=filt(msg))
            + "<p><b>type</b> Exception report</p><p><b>message</b> <u>" + filt(msg)
            + "</u></p><p><b>description</b> <u>The server encountered an internal error ("
            + filt(msg) + ") that prevented it from fulfilling this request.</u></p>"
            "<p><b>exception</b> <pre>javax.servlet.ServletException: " + msg + "\n"
            "\tat org.apache.catalina.servlets.InvokerServlet.serveRequest(InvokerServlet.java:415)\n"
            "\tat org.apache.catalina.servlets.InvokerServlet.doGet(InvokerServlet.java:180)\n"
            "\tat javax.servlet.http.HttpServlet.service(HttpServlet.java:740)\n"
            "</pre></p><p><b>root cause</b> <pre>java.lang.InstantiationException: " + iface + "\n"
            "\tat java.lang.Class.newInstance0(Class.java:291)\n"
            "\tat org.apache.catalina.core.StandardWrapper.loadServlet(StandardWrapper.java:819)\n"
            "</pre></p><HR size=\"1\" noshade></body></html>")


def page_404(uri):
    return (HEAD.format(info=SERVER_INFO, code=404, msg=filt(uri))
            + "<p><b>type</b> Status report</p><p><b>message</b> <u>" + filt(uri)
            + "</u></p><p><b>description</b> <u>The requested resource (" + filt(uri)
            + ") is not available.</u></p><HR size=\"1\" noshade></body></html>")


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Apache Tomcat/4.0.3 (HTTP/1.1 Connector)"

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
        uri = self.path.split("?", 1)[0]
        if MODE == "reflector":
            self._send(500, page_500(uri))
            return
        for ctx in ("", "/examples"):
            for iface in IFACES:
                if uri.startswith(ctx + "/servlet/" + iface + "/") or uri == ctx + "/servlet/" + iface:
                    if MODE == "vuln":
                        self._send(500, page_500(uri))
                    else:
                        self._send(404, page_404(uri))
                    return
        if uri in ("/", "/index.html"):
            self._send(200, "<html><head><title>Jakarta Project - Tomcat</title></head>"
                            "<body>Tomcat Version 4.0</body></html>")
            return
        self._send(404, page_404(uri))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
