#!/usr/bin/env python3
"""Eclipse Equinox OSGi console: plain "osgi>" console (3.7) or telnet + Gogo (3.8+)."""
import os
import socketserver

VERSION = os.environ.get("OSGI_VERSION", "3.18.0")
MODE = os.environ.get("OSGI_MODE", "vuln")  # vuln | locked | echo
TELNET = os.environ.get("OSGI_TELNET", "1") == "1"


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        prompt = b"g! " if TELNET else b"osgi> "
        if MODE == "echo":
            while data := self.request.recv(1024):
                self.request.sendall(data)
            return
        if MODE == "locked":
            self.request.sendall(b"login: ")
            while self.request.recv(1024):
                self.request.sendall(b"login: ")
            return
        if TELNET:
            self.request.sendall(bytes.fromhex("fffb01fffb03fffd1ffffd18"))
            self.request.recv(1024)
            self.request.sendall(bytes.fromhex("fffa1801fff0") + b"Welcome to Apache Felix Gogo\r\n\r\n" + prompt)
        else:
            self.request.sendall(b"\r\n" + prompt)
        while data := self.request.recv(1024):
            command = data.decode("latin-1").strip()
            echo = (command + "\r\n").encode() if TELNET else b""
            if command == "ss":
                body = ('\r\nFramework is launched.\r\n\r\nid\tState       Bundle\r\n'
                        '0\tACTIVE      org.eclipse.osgi_%s.v2011\r\n' % VERSION).encode()
            elif command == "fork hostname":
                body = b'Started(hostname) in Process[pid=4242, exitValue="not exited"]\r\n'
            else:
                body = b"gogo: CommandNotFoundException\r\n"
            self.request.sendall(echo + body + prompt)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", int(os.environ.get("OSGI_PORT", "5555"))), Handler).serve_forever()
