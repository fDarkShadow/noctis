#!/usr/bin/env python3
"""Vivotek IP7137 mock (CVE-2025-66049): web server with the model name, plus RTSP on 554 and 8554.
Modes: vuln, patched (RTSP asks for a login), other (another model with an open stream)."""
import os, socketserver, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IP7137_MODE", "patched")
MODEL = "IP8161" if MODE == "other" else "IP7137"
SDP = "v=0\r\no=RTSP 1 1 IN IP4 0.0.0.0\r\ns=RTSP server\r\nt=0 0\r\nm=video 0 RTP/AVP 96\r\na=control:trackID=1\r\n"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_GET(self):
        ok = self.path == "/cgi-bin/anonymous/getparam.cgi?system_info_modelname"
        body = ("system_info_modelname='%s'\r\n" % MODEL if ok else "Not found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class Rtsp(socketserver.StreamRequestHandler):
    timeout = 10

    def handle(self):
        request = self.rfile.readline().decode("latin-1")
        while self.rfile.readline() not in (b"\r\n", b""):
            pass
        if not request.startswith("DESCRIBE "):
            return
        if MODE == "patched":
            reply = 'RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\nWWW-Authenticate: Basic realm="streaming_server"\r\n\r\n'
        else:
            reply = ("RTSP/1.0 200 OK\r\nCSeq: 1\r\nContent-Type: application/sdp\r\nContent-Length: %d\r\n\r\n%s"
                     % (len(SDP), SDP))
        self.wfile.write(reply.encode())

def rtsp(port):
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    server = socketserver.ThreadingTCPServer(("0.0.0.0", port), Rtsp)
    threading.Thread(target=server.serve_forever, daemon=True).start()

if __name__ == "__main__":
    for port in (554, 8554):
        rtsp(port)
    serve(Handler, HTTPServer)
