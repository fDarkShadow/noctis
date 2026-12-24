#!/usr/bin/env python3
"""HPE Insight CMU web launcher and RMI port (CVE-2024-13804). CMU_RMI: open | closed (port 1099 not listening).
OTHER: a different product's launcher on the same paths."""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

RMI = os.environ.get("CMU_RMI", "open") == "open"
OTHER = os.environ.get("OTHER")
TITLE = "Other Cluster Tool" if OTHER else "HPE Insight Cluster Management Utility"
JAR = "other.jar" if OTHER else "cmugui_standalone.jar"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><title>Insight CMU</title><body><a href=\"cmugui.jnlp\">Launch Cluster Management Utility GUI</a></body></html>")
        elif self.path == "/cmugui.jnlp":
            self._send(200, "<?xml version=\"1.0\"?><jnlp spec=\"1.0\"><information><title>%s</title></information>"
                       "<resources><jar href=\"%s\" main=\"true\"/></resources><application-desc>"
                       "<argument>CMUServerIP=127.0.0.1</argument><argument>CMUServerPort=1099</argument></application-desc></jnlp>"
                       % (TITLE, JAR), "application/x-java-jnlp-file")
        else:
            self._send(404, "Not found")


def rmi():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 1099))
    s.listen(8)
    while True:
        c, _ = s.accept()
        c.settimeout(5)
        try:
            if c.recv(7).startswith(b"JRMI"):
                c.sendall(b"N" + (9).to_bytes(2, "big") + b"127.0.0.1" + (40000).to_bytes(4, "big"))
        except OSError:
            pass
        c.close()


if __name__ == "__main__":
    if RMI:
        threading.Thread(target=rmi, daemon=True).start()
    serve(Handler, HTTPServer)
