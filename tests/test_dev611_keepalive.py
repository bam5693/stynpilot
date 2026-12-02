"""Dev61.1: both local HTTP listeners keep proxy connections alive."""
import http.client
import os
import socket
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import loopback
import test_startup as startup


class KeepAliveTests(startup.StartupTests):
    def test_same_connection_survives_old_idle_timeout(self):
        self.assertEqual(self.running.server.config.timeout_keep_alive, 120)
        if loopback.TCP:
            conn = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        else:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(10)
            conn.connect(loopback._socket_for(self.port))
        with conn:
            request = ("GET /.well-known/oauth-protected-resource/mcp HTTP/1.1\r\n"
                       "Host: %s\r\nConnection: keep-alive\r\n\r\n" % startup.HOST).encode()
            for index in range(2):
                if index:
                    time.sleep(6.5)
                conn.sendall(request)
                response = http.client.HTTPResponse(conn)
                try:
                    response.begin()
                    self.assertEqual(response.status, 200)
                    self.assertFalse(response.will_close)
                    self.assertIn(b"scopes_supported", response.read())
                finally:
                    response.close()

    def test_approval_listener_config(self):
        running = startup.run.start_approval(
            flow=self.approval_flow(), public_host=startup.HOST, port=loopback.free_port())
        self.addCleanup(running.stop)
        self.assertEqual(running.server.config.timeout_keep_alive, 120)
