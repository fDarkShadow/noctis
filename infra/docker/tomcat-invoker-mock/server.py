#!/usr/bin/env python3
"""Apache Tomcat 4.x invoker servlet mock — JSP source disclosure (CVE-2002-1148 / CVE-2002-1394).

The JSP sources below are excerpts of the files shipped in jakarta-tomcat-4.1.10
(webapps/ROOT/index.jsp, webapps/examples/jsp/snp/snoop.jsp, jsp/num/numguess.jsp).

TOMCAT_INVOKER_MODE:
  vuln       Tomcat 4.1.10: /servlet/org.apache.catalina.servlets.DefaultServlet/<f> and
             /servlet/default/<f> return the raw source (ROOT and /examples contexts)
  named      Tomcat 4.0.5: the class-name URL is refused (404), /servlet/default/<f>
             still returns the source (CVE-2002-1394 only); no ROOT index.jsp (4.0.x)
  patched    Tomcat 4.0.6 / 4.1.12+ with the invoker disabled: /servlet/* is 404
  reflector  honeypot / server that does not run JSPs: every request returns JSP source
  catchall   /servlet/* answers JSP source for any path, every other path is 404
             (the JSP does not exist: the direct-fetch control must reject it)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOMCAT_INVOKER_MODE", "patched")
SERVER = "Apache Tomcat/4.0.5 (HTTP/1.1 Connector)" if MODE == "named" else "Apache Coyote/1.0"

INDEX_SRC = """<!doctype html public "-//w3c//dtd html 4.0 transitional//en" "http://www.w3.org/TR/REC-html40/strict.dtd">
<html>
    <head>
    <meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1">
    <title><%= application.getServerInfo() %></title>
    </head>
<body>
<table width="100%" cellspacing="4">
                <tr><td align="left" valign="top"><b><%= application.getServerInfo() %></b></td></tr>
</table>
<p>If you're seeing this page via a web browser, it means you've setup Tomcat successfully. Congratulations!</p>
</body>
</html>
"""

SNOOP_SRC = """<html>
<!--
  Copyright (c) 1999 The Apache Software Foundation.  All rights
  reserved.
-->

<body bgcolor="white">
<h1> Request Information </h1>
<font size="4">
JSP Request Method: <%= request.getMethod() %>
<br>
Request URI: <%= request.getRequestURI() %>
<br>
Path info: <% out.print(util.HTMLFilter.filter(request.getPathInfo())); %>
<hr>
</font>
</body>
</html>
"""

NUMGUESS_SRC = """<!--
  Number Guess Game
  Written by Jason Hunter, CTO, K&A Software
-->

<%@ page import = "num.NumberGuessBean" %>

<jsp:useBean id="numguess" class="num.NumberGuessBean" scope="session"/>
<jsp:setProperty name="numguess" property="*"/>

<html>
<head><title>Number Guess</title></head>
<body bgcolor="white">
<font size=4>
<% if (numguess.getSuccess()) { %>
  Congratulations!  You got it.
<% } %>
</font>
</body>
</html>
"""

# (context, file) -> (source, rendered page)
PAGES = {
    ("", "/index.jsp"): (
        INDEX_SRC,
        INDEX_SRC.replace("<%= application.getServerInfo() %>", "Apache Tomcat/4.1.10"),
    ),
    ("/examples", "/jsp/snp/snoop.jsp"): (
        SNOOP_SRC,
        "<html>\n<body bgcolor=\"white\">\n<h1> Request Information </h1>\n<font size=\"4\">\n"
        "JSP Request Method: GET\n<br>\nRequest URI: /examples/jsp/snp/snoop.jsp\n<br>\n"
        "Path info: null\n<hr>\n</font>\n</body>\n</html>\n",
    ),
    ("/examples", "/jsp/num/numguess.jsp"): (
        NUMGUESS_SRC,
        "<html>\n<head><title>Number Guess</title></head>\n<body bgcolor=\"white\">\n"
        "<font size=4>\nWelcome to the Number Guess game.<p>\n</font>\n</body>\n</html>\n",
    ),
}

if MODE == "named":
    # Tomcat 4.0.x ships webapps/ROOT/index.html, no index.jsp: only the examples remain.
    del PAGES[("", "/index.jsp")]

CLASSNAME = "/servlet/org.apache.catalina.servlets.DefaultServlet"
NAMED = "/servlet/default"

NOT_FOUND = ("<html><head><title>Apache Tomcat/4.1.10 - Error report</title></head><body>"
             "<h1>HTTP Status 404 - {}</h1><HR size=\"1\" noshade><p><b>type</b> Status report</p>"
             "<p><b>description</b> <u>The requested resource ({}) is not available.</u></p>"
             "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return SERVER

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
        self._send(404, NOT_FOUND.format(path, path))

    def _invoker(self, path):
        """(source, allowed) for an invoker URL, or None when the path is not one."""
        for ctx in ("", "/examples"):
            for prefix, kind in ((CLASSNAME, "classname"), (NAMED, "named")):
                head = ctx + prefix
                if path.startswith(head + "/"):
                    page = PAGES.get((ctx, path[len(head):]))
                    allowed = (MODE == "vuln") or (MODE == "named" and kind == "named")
                    return page, allowed
        return None

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "reflector":
            self._send(200, NUMGUESS_SRC)
            return
        if MODE == "catchall":
            if path.startswith("/servlet/") or path.startswith("/examples/servlet/"):
                self._send(200, SNOOP_SRC, ct="text/plain")
            else:
                self._not_found(path)
            return
        inv = self._invoker(path)
        if inv is not None:
            page, allowed = inv
            if allowed and page is not None:
                # DefaultServlet: raw file bytes; .jsp has no mime mapping in Tomcat 4.
                self._send(200, page[0], ct="text/plain")
            else:
                self._not_found(path)
            return
        for (ctx, f), (_src, rendered) in PAGES.items():
            if path == ctx + f:
                self._send(200, rendered)
                return
        self._not_found(path)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
