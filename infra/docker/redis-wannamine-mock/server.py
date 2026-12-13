#!/usr/bin/env python3
"""Redis RESP mock for the RedisWannaMine indicators — TCP 6379.

REDISWM_MODE:
  vuln     CONFIG GET dir -> /var/spool/cron, KEYS * lists trojan1 / backup1 keys, other patterns empty
  patched  CONFIG GET dir -> /data, KEYS * lists a normal key
  always   honeypot: every command is answered with the indicators
"""
import os
import socketserver

MODE = os.environ.get("REDISWM_MODE", "vuln")
PORT = int(os.environ.get("REDISWM_PORT", "6379"))


def bulk(s):
    return b"$%d\r\n%s\r\n" % (len(s), s)


def arr(items):
    return b"*%d\r\n" % len(items) + b"".join(bulk(i) for i in items)


class H(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(10)
        try:
            for raw in self.rfile:
                line = raw.strip().decode("latin-1")
                up = line.upper()
                if up.startswith("CONFIG GET DIR"):
                    d = b"/var/spool/cron" if MODE in ("vuln", "always") else b"/data"
                    self.wfile.write(arr([b"dir", d]))
                elif up == "KEYS *":
                    k = [b"trojan1", b"backup1"] if MODE in ("vuln", "always") else [b"session:1"]
                    self.wfile.write(arr(k))
                elif up.startswith("KEYS "):
                    self.wfile.write(arr([b"trojan1"]) if MODE == "always" else b"*0\r\n")
                else:
                    self.wfile.write(b"-ERR unknown command\r\n")
                self.wfile.flush()
        except OSError:
            return


class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    S(("0.0.0.0", PORT), H).serve_forever()
