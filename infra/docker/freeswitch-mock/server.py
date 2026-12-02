#!/usr/bin/env python3
"""FreeSWITCH mod_event_socket mock for CVE-2019-19492 (default password).

Speaks the event-socket text protocol on TCP/8021: on connect the server sends
"Content-Type: auth/request", the client answers "auth <password>\\n\\n", and a
logged-in client can send "api <command>\\n\\n". Messages are header blocks
ended by a blank line, with an optional Content-Length body (as FreeSWITCH).

FREESWITCH_MODE:
  vuln        password is the shipped default "ClueCon"; `api version` answers
              with a FreeSWITCH version line                 -> QoD 97 finding
  vuln_noapi  "ClueCon" is accepted, but `api version` is refused
              ("-ERR version Command not found!")            -> QoD 75 finding
  patched     the password was changed: "-ERR invalid" + disconnect -> clean
  acl         the client address is outside apply-inbound-acl: FreeSWITCH
              sends a rude-rejection and closes before any auth -> clean
"""
import os
import socketserver

MODE = os.environ.get("FREESWITCH_MODE", "patched")
PASSWORD = "ClueCon" if MODE in ("vuln", "vuln_noapi") else "N0ct1s-Strong-Secret"
PORT = int(os.environ.get("FREESWITCH_ES_PORT", "8021"))
VERSION = "1.10.7-release~64bit (-release 64bit)"


def message(headers, body=b""):
    out = b"".join(f"{k}: {v}\n".encode() for k, v in headers)
    if body:
        out += f"Content-Length: {len(body)}\n".encode()
    return out + b"\n" + body


DISCONNECT = message(
    [("Content-Type", "text/disconnect-notice")],
    b"Disconnected, goodbye.\nSee you at ClueCon! http://www.cluecon.com/\n",
)


class Handler(socketserver.BaseRequestHandler):
    def send(self, data):
        self.request.sendall(data)

    def read_command(self, buf):
        """Return (command, rest) once a full "...\\n\\n" command arrived."""
        while b"\n\n" not in buf.replace(b"\r\n", b"\n"):
            chunk = self.request.recv(4096)
            if not chunk:
                return None, buf
            buf += chunk
        norm = buf.replace(b"\r\n", b"\n")
        cmd, rest = norm.split(b"\n\n", 1)
        return cmd.decode(errors="replace").strip(), rest

    def handle(self):
        if MODE == "acl":
            self.send(message([("Content-Type", "text/rude-rejection")],
                              b"Access Denied, go away.\n"))
            return
        self.send(message([("Content-Type", "auth/request")]))
        authed = False
        buf = b""
        while True:
            cmd, buf = self.read_command(buf)
            if cmd is None:
                return
            if not authed:
                if cmd.startswith("auth ") and cmd[5:] == PASSWORD:
                    authed = True
                    self.send(message([("Content-Type", "command/reply"),
                                       ("Reply-Text", "+OK accepted")]))
                    continue
                self.send(message([("Content-Type", "command/reply"),
                                   ("Reply-Text", "-ERR invalid")]))
                self.send(DISCONNECT)
                return
            if cmd == "exit":
                self.send(message([("Content-Type", "command/reply"),
                                   ("Reply-Text", "+OK bye")]))
                self.send(DISCONNECT)
                return
            if cmd == "api version":
                if MODE == "vuln":
                    body = f"FreeSWITCH Version {VERSION}\n".encode()
                else:
                    body = b"-ERR version Command not found!\n"
                self.send(message([("Content-Type", "api/response")], body))
                continue
            self.send(message([("Content-Type", "command/reply"),
                               ("Reply-Text", "-ERR command not found")]))


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    with Server(("0.0.0.0", PORT), Handler) as srv:
        srv.serve_forever()
