# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# HTTPS echo server for tests/secrets.sh: echoes the request, logs every request head to a file,
# serves /stream as a slow chunked event stream and /chunked?n=BYTES as a chunked body.
# Usage: echo_https.py CERT KEY PORTFILE LOGFILE [PORT]
import http.server, socketserver, ssl, sys, time

cert, key, portfile, logfile = sys.argv[1:5]


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True  # head and body are separate writes; Nagle + delayed ACK would add 40 ms on a reused connection

    def log_message(self, *a):
        pass

    def body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            data = b""
            while True:
                n = int(self.rfile.readline().strip() or b"0", 16)
                if n == 0:
                    self.rfile.readline()
                    return data
                data += self.rfile.read(n)
                self.rfile.readline()
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def serve(self):
        data = self.body()
        head = "%s %s\n" % (self.command, self.path) + "".join("%s: %s\n" % kv for kv in self.headers.items())
        with open(logfile, "a") as f:
            f.write("--REQ\npeer: %d\n" % self.client_address[1] + head + "body: " + data.decode("latin-1") + "\n")
        if self.path.split("?")[0].endswith("/stall"):
            time.sleep(30)
            return
        if self.path.split("?")[0].endswith("/stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(4):
                ev = ("data: event%d\n\n" % i).encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(ev), ev))
                self.wfile.flush()
                time.sleep(0.6)
            self.wfile.write(b"0\r\n\r\n")
            self.close_connection = True
            return
        if self.path.split("?")[0].endswith("/chunked"):
            n = int(self.path.split("n=")[1]) if "n=" in self.path else 100000
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            blob = b"0123456789abcdef" * 4096
            while n > 0:
                part = blob[: min(n, 7001)]
                self.wfile.write(b"%x;ext=1\r\n%s\r\n" % (len(part), part))
                n -= len(part)
            self.wfile.write(b"0\r\nX-Trailer: t\r\n\r\n")
            return
        out = (head + "body: " + data.decode("latin-1") + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "1234")
        self.end_headers()

    do_GET = do_POST = do_PUT = serve


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


srv = S(("127.0.0.1", int(sys.argv[5]) if len(sys.argv) > 5 else 0), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
open(portfile, "w").write(str(srv.server_address[1]))
srv.serve_forever()
