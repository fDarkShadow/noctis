#!/usr/bin/env python3
"""Mort Bay Jetty 6.x demo ("test") webapp mock.

Pages of the demo webapp shipped with Jetty 6.0.0-6.1.21 / 7.0.0:
  /dump/*                 Dump Servlet — request table incl. getPathTranslated (CVE-2009-4609)
  /jsp/dump.jsp           JSP Dump — parameter names/values unescaped (CVE-2009-4610)
  /test/jsp/dump.jsp      same page under a /test context
  /jsp/expr.jsp           JSP 2.0 expressions — ${param["A"]} unescaped
  /jspsnoop/*             JSP Snoop — PATH_INFO unescaped (CVE-2009-4612)

JETTY_TW_MODE:
  vuln       pages as shipped by Jetty 6.1.21 (unescaped echoes, Dump servlet deployed)
  patched    demo webapp removed (every page 404), as recommended by the vendor
  escaped    JSP pages present but every echo HTML-escaped (Jetty 6.1.22 JSP fixes);
             the Dump servlet is unchanged (still discloses getPathTranslated)
  reflector  generic honeypot: any path and query echoed back raw, Dump-like
             headings included but no real Dump table → must stay clean
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, parse_qsl
from mocklib import serve

MODE = os.environ.get("JETTY_TW_MODE", "patched")
WEBROOT = "/opt/jetty-6.1.21/webapps/test"


def esc(s):
    return html.escape(s, quote=False) if MODE == "escaped" else s


class Handler(BaseHTTPRequestHandler):
    server_version = "Jetty(6.1.21)"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=ISO-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _404(self, path):
        self._send(404, "<html><head><title>Error 404 NOT_FOUND</title></head><body>"
                        "<h2>HTTP ERROR: 404</h2><p>NOT_FOUND</p><p>RequestURI=%s</p>"
                        "<p><i><small><a href=\"http://jetty.mortbay.org/\">Powered by jetty://"
                        "</a></small></i></p></body></html>" % html.escape(path))

    def do_GET(self):
        raw = self.path
        path, _, query = raw.partition("?")

        if MODE == "reflector":
            self._send(200, "<html><body><h1>Dump Servlet</h1><p>getPathTranslated: %s</p>"
                            "<p>getQueryString: %s</p><p>%s</p></body></html>"
                       % (unquote(path), query, unquote(raw)))
            return
        if MODE == "patched":
            self._404(path)
            return

        if path.startswith("/dump/") or path == "/dump":
            info = unquote(path[len("/dump"):]) or None
            if info is None:
                translated = "null"
            else:
                translated = WEBROOT + info
            q = query if query else "null"
            q = q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            rows = [
                ("getMethod", "GET"),
                ("getContentLength", "-1"),
                ("getContentType", "null"),
                ("getRequestURI", html.escape(path, quote=False)),
                ("getContextPath", ""),
                ("getServletPath", "/dump"),
                ("getPathInfo", html.escape(info or "null", quote=False)),
                ("getPathTranslated", translated),
                ("getQueryString", q),
                ("getProtocol", "HTTP/1.1"),
            ]
            body = "<html><head><title>Dump Servlet</title></head><body>\n<h1>Dump Servlet</h1>\n" \
                   "<table width=\"95%\"><tr>\n"
            body += "</tr><tr>\n".join(
                "<th align=\"right\">%s:&nbsp;</th><td>%s</td>" % r for r in rows)
            body += "</tr></table></body></html>"
            self._send(200, body)
            return

        if path in ("/jsp/dump.jsp", "/test/jsp/dump.jsp"):
            params = parse_qsl(query, keep_blank_values=True)
            body = "<html><head>\n</head><body>\n<h1>JSP Dump</h1>\n\n<table border=\"1\">\n" \
                   "<tr><th>Request URI:</th><td>%s</td></tr>\n" \
                   "<tr><th>ServletPath:</th><td>%s</td></tr>\n" \
                   "<tr><th>PathInfo:</th><td>null</td></tr>\n" % (path, path)
            for name, value in params:
                body += "<tr>\n  <th>getParameter(\"%s\")</th>\n  <td>%s</td></tr>\n" % (esc(name), esc(value))
            body += "\n</table>\n</body></html>\n"
            self._send(200, body)
            return

        if path == "/jsp/expr.jsp":
            a = dict(parse_qsl(query, keep_blank_values=True)).get("A", "")
            body = "<html>\n<h1>JSP2.0 Expressions</h1>\n\n<table border=\"1\">\n" \
                   "  <tr><th>Expression</th><th>Result</th></tr>\n  <tr>\n" \
                   "    <td>\\${param[\"A\"]}</td>\n    <td>%s&nbsp;</td>\n  </tr><tr>\n" \
                   "    <td>\\${1+1}</td>\n    <td>2</td>\n  </tr>\n</table>\n</html>\n" % esc(a)
            self._send(200, body)
            return

        if path.startswith("/jspsnoop/"):
            info = unquote(path[len("/jspsnoop"):])
            body = "<html><head><title>JSP Snoop page</title></head><body>\n" \
                   "<h1>WebApp JSP Snoop page</h1>\n<h2>Request information</h2>\n<dl>\n" \
                   "<dt>Requested URL:<dd>%s\n<dt>Request method:<dd>GET\n" \
                   "<dt>Servlet path:<dd>/jspsnoop\n<dt>Path info:<dd>%s\n</dl>\n</body></html>\n" \
                   % (html.escape(path, quote=False), esc(info))
            self._send(200, body)
            return

        self._404(path)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
