#!/usr/bin/env python3
"""Mock of the Siklu EtherHaul rfpiped service on TCP 555 (CVE-2025-57174).

The frames are AES-256-CBC with a fixed key and IV, so the "mo-info system" request and its reply are constants
(produced with `openssl enc -aes-256-cbc -nopad`); the mock needs no crypto library.
SIKLU_MODE  "vuln" answers the request, "patched" drops it (another key), "other" echoes the bytes back
"""
import os
import socketserver

MODE = os.environ.get("SIKLU_MODE", "patched")
REQUEST = bytes.fromhex("b3cd2cc127490df79297dd1e298cad71c0c3795bad8f71420fe80f2b30fdcc64066dea44021ae4d1c0aeef92216ed3940b2ad7476d266398abb05713961b74e93ee279ce61b507a47281340fb8d3dc9a26d47c49f35ba1f49a0231a47f7721766dcfc476b884e5cad1c2610b05f1705f01b20627a55f4f36062ba341a6548d0bb2cf4b918a3095785dc0f2a7837711874a33d54ed0dd37e308d45e6601e147ac")
REPLY = bytes.fromhex("bcc0fe64821c6b1b7448a8d8357bf59f480b2df93c15f511bed80cff7e17696dde9e157302b2099210fae81dabc1dfe0564df5102d39c439601f7e06caba4b40a01f69c0d262bc936bf06ad58dad1d6a3aec9b109bc5df16fd2a5e9a644013684d4c6ab99d508d0784c06f43af987a82aa08de96d689b10f538654aec565333a12abc6efb1e2968dfbd21216b9809f35bbf94c389fc7bac0fc35f41074abc4a1ce5329e4bf7db9743b8c3680172600ea54564dcc5ddce794c02ce6f338bff09254f295c5da61072e1ee13ecd801e1505000cf19a45ece80741ef62206afa0b48c7ea5708b4d34a4bb9b2ef1185a78baf0a70bfbcd2b7691d8c69f355171034ba448e3f08d51a971f86f6b4240d2712e0af775e972a2bd0a5fa55870198ecd6ee062472425c9036cc9cd6fd825500b870caab5e6fe07a0b770a5bc5be6a432e4c")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        data = b""
        try:
            while len(data) < len(REQUEST):
                chunk = self.request.recv(len(REQUEST) - len(data))
                if not chunk:
                    break
                data += chunk
            if MODE == "vuln" and data == REQUEST:
                self.request.sendall(REPLY)
            elif MODE == "other":
                self.request.sendall(data)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("", int(os.environ.get("SIKLU_PORT", "555"))), Handler).serve_forever()
