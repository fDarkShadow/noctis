#!/usr/bin/env python3
"""Atlassian Jira '/_/' static-resource disclosure mock (CVE-2019-8442, JRASERVER-69241).

Responses modelled on real atlassian/jira-software images (checked 2026-12-02):

vuln         — Jira 7.13.0: /s/<anything>/_/META-INF/maven/com.atlassian.jira/
               atlassian-jira-webapp/pom.xml is served (200, the webapp pom.xml), while
               /s/<x>/_/WEB-INF/... still answers 503 and the plain paths answer 404.
vuln_webinf  — another servlet container with the generic '/_/WEB-INF/' flaw the OpenVAS
               NASL looks for: /_/WEB-INF/web.xml returns the deployment descriptor.
patched      — Jira 7.13.4: every /s/<x>/_/... request answers 503, plain paths 404.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JIRA8442_MODE", "patched")

POM_BODY = (
    '<project xmlns="http://maven.apache.org/POM/4.0.0" '
    'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
    'xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 '
    'http://maven.apache.org/maven-v4_0_0.xsd">\n'
    '  <modelVersion>4.0.0</modelVersion>\n'
    '  <parent>\n'
    '    <groupId>com.atlassian.jira</groupId>\n'
    '    <artifactId>jira-components</artifactId>\n'
    '    <version>7.13.0</version>\n'
    '  </parent>\n'
    '  <artifactId>atlassian-jira-webapp</artifactId>\n'
    '  <packaging>war</packaging>\n'
    '  <name>Atlassian JIRA - Webapp</name>\n'
    '</project>\n'
)

WEBXML_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<web-app xmlns="http://java.sun.com/xml/ns/javaee" version="3.0">\n'
    '  <display-name>noctis-demo</display-name>\n'
    '  <servlet>\n'
    '    <servlet-name>default</servlet-name>\n'
    '  </servlet>\n'
    '</web-app>\n'
)

NOT_FOUND = "<!DOCTYPE html><html lang=\"en\"><head><title>Oops, you've found a dead link. - JIRA</title></head></html>"

# /s/<anything>/_/<rest> — Jira's cached static-resource URL form.
S_PREFIX = re.compile(r"^/s/[^/]+/_/(.*)$")
WEBAPP_POM = "META-INF/maven/com.atlassian.jira/atlassian-jira-webapp/pom.xml"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        m = S_PREFIX.match(path)
        if MODE == "vuln" and m and m.group(1) == WEBAPP_POM:
            self._send(200, POM_BODY, "application/xml")
        elif MODE == "vuln_webinf" and path == "/_/WEB-INF/web.xml":
            self._send(200, WEBXML_BODY, "application/xml")
        elif m:
            self._send(503, "")
        elif path == "/":
            self.send_response(302)
            self.send_header("Location", "/secure/SetupMode!default.jspa")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, NOT_FOUND, "text/html;charset=UTF-8")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
