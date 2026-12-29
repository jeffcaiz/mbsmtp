"""Loopback SMTP tests. Run via make test with a disposable HOME and binary."""
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time
from threading import Event
import unittest
from concurrent.futures import ThreadPoolExecutor

BIN = Path(sys.argv.pop(1)).resolve()
ROOT = BIN.parent
SYSTEM = ROOT / "system"
USER = ROOT / ".msmtprc"
HOST = "--host=127.0.0.1"
AUTH = ["--user=test", "--password=secret", "--allow-insecure-auth"]
CERT = ROOT / "cert.pem"
KEY = ROOT / "key.pem"


class Regression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if ROOT != Path.home() or ROOT == Path.cwd() or USER.exists() or SYSTEM.exists():
            raise RuntimeError("Use make test with a fresh temporary HOME")
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-x509", "-nodes",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", KEY, "-out", CERT, "-days", "1"],
                       check=True, stderr=subprocess.DEVNULL)
        cls.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.ctx.load_cert_chain(CERT, KEY)
        (ROOT / "sendmail").symlink_to(BIN)

    def setUp(self):
        SYSTEM.write_text("")
        USER.write_text("")

    def invoke(self, *args, data=b"", code=0, exe=BIN, timeout=5):
        env = dict(os.environ, USER="router", EMAIL="", SMTPSERVER="")
        p = subprocess.run([exe, *args], input=data, env=env, capture_output=True,
                           timeout=timeout, start_new_session=True)
        self.assertEqual(p.returncode, code, (args, p.stderr))
        return p

    def serve(self, listener, mode, auth, result, reject, slow, quit_drop):
        sock, _ = listener.accept()
        sock.settimeout(4)
        stream = None
        try:
            if slow:
                for _ in range(4):
                    sock.sendall(b"220-more\r\n")
                    time.sleep(.4)
                return
            if mode == "tls":
                sock = self.ctx.wrap_socket(sock, server_side=True)
            sock.sendall(b"220 ready\r\n")
            stream = sock.makefile("rb")
            while line := stream.readline():
                self.commands.append(line.rstrip())
                verb = line.split()[0]
                reply = b"250 ok"
                if verb == b"EHLO":
                    reply = b"250-test\r\n250-8BITMIME\r\n250 " + auth
                elif verb == b"STARTTLS":
                    sock.sendall(b"220 go\r\n")
                    stream.close()
                    sock = self.ctx.wrap_socket(sock, server_side=True)
                    stream = sock.makefile("rb")
                    continue
                elif verb == b"AUTH":
                    if result is None:
                        return
                    if line.startswith(b"AUTH LOGIN"):
                        for _ in range(2):
                            sock.sendall(b"334 challenge\r\n")
                            self.commands.append(stream.readline().rstrip())
                    reply = result
                elif verb == b"RCPT" and b"bad@" in line:
                    reply = reject
                elif verb == b"DATA":
                    if self.truncate:
                        self.truncate.write_bytes(b"")
                    sock.sendall(b"354 send\r\n")
                    for row in stream:
                        if row == b".\r\n":
                            self.complete = True
                            break
                        self.message.extend(row)
                        self.progress.set()
                    else:
                        return  # client aborted DATA
                elif verb == b"QUIT":
                    if not quit_drop:
                        sock.sendall(b"221 bye\r\n")
                    return
                sock.sendall(reply + b"\r\n")
        except (ssl.SSLError, ConnectionError):
            if not slow and mode == "plain":
                raise
        finally:
            if stream:
                stream.close()
            sock.close()

    def smtp(self, *args, mode="plain", auth=b"AUTH PLAIN", result=b"235 ok",
             reject=b"550 denied", slow=False, quit_drop=False, truncate=None, **kwargs):
        self.truncate = truncate
        self.commands, self.message = [], bytearray()
        self.complete, self.progress = False, Event()
        with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            server = pool.submit(self.serve, listener, mode, auth, result, reject, slow, quit_drop)
            p = self.invoke(HOST, f"--port={listener.getsockname()[1]}", f"--security={mode}",
                            "--tls-host-override=localhost", f"--tls-trust-file={CERT}",
                            *args, **kwargs)
            server.result()
            return p

    def test_version(self):
        self.assertEqual(self.invoke("--version").stdout, b"mbsmtp 0.5.0\n")

    def test_ports(self):
        for flags, port in [([], 25), (["--starttls"], 587), (["--tls"], 25),
                            (["--tls", "--tls-starttls=off"], 465),
                            (["--security=tls"], 465), (["--security=starttls"], 587),
                            (["--security=plain"], 25), (["--security=tls", "--port=42"], 42)]:
            with self.subTest(flags=flags):
                self.assertIn(f"port {port}\n".encode(), self.invoke(HOST, "-P", *flags).stdout)

    def test_bad_flags(self):
        for args in [["--security=auto"], ["--port=0"], ["--timeout=off"], ["--subject=x"],
                     ["--check", "-P"], ["--check", "a"], ["--body=x", "-t"],
                     ["--password-stdin"], ["--body-file=-", "--password-stdin"],
                     ["--password=x", "--password-file=x"], ["-a", "default"]]:
            with self.subTest(args=args):
                self.invoke(HOST, *args, code=64)

    def test_sendmail_lock(self):
        self.invoke(HOST, "--body=x", exe=ROOT / "sendmail", code=64)

    def test_config_scope(self):
        SYSTEM.write_text("account default\nhost main\naccount backup\nhost alt\n")
        USER.write_text("host override\n")
        self.assertIn(b"host override\n", self.invoke("-P").stdout)
        self.assertIn(b"host alt\n", self.invoke("-P", "-a", "backup").stdout)

    def test_inheritance(self):
        SYSTEM.write_text("defaults\nsecurity starttls\naccount base\nhost relay\nuser test\n")
        USER.write_text(f"account default : base\npasswordeval touch {ROOT}/marker\n")
        out = self.invoke("-P").stdout
        for val in (b"account default", b"host relay", b"port 587", b"password_source passwordeval",
                    str(USER).encode(), b"password *"):
            self.assertIn(val, out)
        self.assertNotIn(b"touch", out)
        self.assertFalse((ROOT / "marker").exists())

    def test_bad_config(self):
        for line in ["account x : missing", "account x : default,other", "invalid", "host a\0b"]:
            USER.write_text("host relay\n" + line)
            self.invoke("-P", code=78)
        self.invoke("-C", ROOT, "-P", code=78)
        self.invoke("-C", ROOT / "missing", "-P", code=66)
        self.invoke(HOST, "-P")

    def test_plaintext_policy(self):
        self.invoke(HOST, "--user=x", "--check", code=78)
        out = self.invoke(HOST, "--user=x", "--password=secret", "-P").stdout
        self.assertIn(b"blocked", out)
        self.assertNotIn(b"secret", out)

    def test_malformed_addresses(self):
        for tail in ['Bob <b@example.org', '"Bob', 'a (open', 'a\\', '<a> x', 'a@b@c',
                     'a..b@c', 'a@-b', '@x', 'x@', 'a <b,c>', '<a> <b>', 'a b']:
            with self.subTest(tail=tail):
                self.invoke(HOST, "-t", data=f"To: a@example.org, {tail}\n\nx".encode(), code=65)

    def test_recipient_limit(self):
        self.invoke(HOST, "--body=x", ",".join(f"u{i}" for i in range(1025)), code=67)

    def test_many_recipients(self):
        names = [f"u{i}" for i in range(50)]
        self.smtp("--body=x", ",".join(names * 2))
        self.assertEqual([x for x in self.commands if x.startswith(b"RCPT")],
                         [f"RCPT TO:<{x}>".encode() for x in names])

    def test_system_defaults(self):
        SYSTEM.write_text("defaults\nsecurity tls\nmax_size 4096\n")
        USER.write_text("host relay\n")
        out = self.invoke("-P").stdout
        self.assertIn(b"port 465", out)
        self.assertIn(b"max_size 4096", out)

    def test_optional_file_error(self):
        USER.unlink()
        USER.symlink_to(USER)
        self.addCleanup(USER.unlink)
        self.invoke("-P", code=78)

    def test_check_no_mail(self):
        p = self.smtp("--check")
        self.assertIn(b"TCP connection", p.stdout)
        self.assertEqual(self.commands, [b"EHLO localhost", b"QUIT"])

    def test_password_sources(self):
        args = ["--check", "--user=test", "--allow-insecure-auth"]
        self.invoke(HOST, *args, "--password-file=/missing", code=66)
        self.smtp(*args, "--passwordeval=printf secret")
        self.assertEqual(self.commands[1], b"AUTH PLAIN AHRlc3QAc2VjcmV0")

    def test_input(self):
        self.invoke(HOST, "-t", data=b"To: a\n\nx\0y", code=65)
        self.invoke(HOST, "--body-file=-", "a", data=b"\0", code=65)
        self.invoke(HOST, "--max-size=3", "--body-file=-", "a", data=b"1234", code=65)
        self.invoke(HOST, "--body-file=/does-not-exist", "a", code=66)
        self.invoke(HOST, "a", data=b"bad header\n", code=65)

    def test_stream_before_eof(self):
        # A producer can wait for the first rows to reach the relay before
        # generating the rest. Buffering the whole input would deadlock.
        self.truncate = None
        self.commands, self.message = [], bytearray()
        self.complete, self.progress = False, Event()
        with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            server = pool.submit(self.serve, listener, "plain", b"SIZE", None, None, False, False)
            args = [BIN, HOST, f"--port={listener.getsockname()[1]}", "-t"]
            with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=dict(os.environ, EMAIL="router@example.org")) as client:
                try:
                    client.stdin.write(b"To: root\r\n\r\n" + b"row\n" * 4096)
                    client.stdin.flush()
                    self.assertTrue(self.progress.wait(3), "DATA stalled until stdin EOF")
                    _, err = client.communicate(b".end\r", timeout=4)
                    self.assertEqual(client.returncode, 0, err)
                finally:
                    if client.poll() is None:
                        client.kill()
            server.result()
        self.assertTrue(self.complete)
        self.assertTrue(self.message.endswith(b"row\r\n" * 4096 + b"..end\r\n"))

    def test_late_input_errors(self):
        prefix = b"row\n" * 6000
        for suffix, limit in [(b"\0", 30000), (b"x", len(prefix))]:
            with self.subTest(limit=limit):
                self.smtp("--body-file=-", "root", f"--max-size={limit}",
                          data=prefix + suffix, code=65)
                self.assertGreater(len(self.message), 0)
                self.assertFalse(self.complete)
                self.assertNotIn(b"QUIT", self.commands)

    def test_truncated_file(self):
        path = ROOT / "shrinking"
        path.write_bytes(b"row\n" * 8192)
        self.smtp("--body-file", path, "root", code=74, truncate=path)
        self.assertFalse(self.complete)
        self.assertNotIn(b"QUIT", self.commands)

    def test_file_boundaries(self):
        path = ROOT / "boundaries"
        raw = b"x" * 8191 + b"\r\n." + b"z" * 8189 + b"\r.next\r\r\n."
        path.write_bytes(raw)
        self.smtp("--body-file", path, "root", f"--max-size={len(raw)}")
        self.assertTrue(self.complete)
        self.assertEqual(self.message.split(b"\r\n\r\n", 1)[1],
                         b"x" * 8191 + b"\r\n.." + b"z" * 8189 + b"\r\n..next\r\n\r\n..\r\n")
        self.invoke(HOST, "--body-file", path, "root", f"--max-size={len(raw)-1}", code=65)

    def test_header_boundaries(self):
        for size in (8191, 8192, 8193, 16384):
            prefix = b"To: root\r\nX-Pad: "
            msg = prefix + b"x" * (size - len(prefix) - 4) + b"\r\n\r\n.body"
            self.smtp("-t", data=msg, mode="tls")
            self.assertEqual(self.message.split(b"\r\n\r\n", 1)[1], b"..body\r\n")
        self.invoke(HOST, "-t", data=b"To: root\nX: " + b"x" * 262144, code=65)

    def test_prebuilt_attachment(self):
        from email.message import EmailMessage
        from email.parser import BytesParser
        from email.policy import SMTP
        msg = EmailMessage()
        msg["To"] = "ops@example.org"
        msg.set_content("report")
        payload = bytes(range(256)) * 256
        msg.add_attachment(payload, maintype="application", subtype="octet-stream",
                           filename="report.bin")
        self.smtp("-t", data=msg.as_bytes(policy=SMTP))
        parsed = BytesParser(policy=SMTP).parsebytes(self.message)
        attachment, = parsed.iter_attachments()
        self.assertEqual(attachment.get_filename(), "report.bin")
        self.assertEqual(attachment.get_payload(decode=True), payload)

    def test_empty_body(self):
        for raw in (b"To: root", b"To: root\r\n\r\n"):
            self.smtp("-t", data=raw)
            self.assertTrue(self.complete)
            self.assertTrue(self.message.endswith(b"\r\n\r\n"))

    def test_envelope(self):
        self.smtp("-t", data=b'To: "Team, <old@x>" <new@x>\nCc: new@x,\n b@x\n'
                             b'Bcc: c@x (hidden)\n.X: yes\n\n.\r\n..done')
        self.assertEqual([x for x in self.commands if x.startswith(b"RCPT")],
                         [b"RCPT TO:<new@x>", b"RCPT TO:<b@x>", b"RCPT TO:<c@x>"])
        self.assertNotIn(b"c@x", self.message)
        self.assertIn(b"..X: yes\r\n", self.message)
        self.assertTrue(self.message.endswith(b"\r\n\r\n..\r\n...done\r\n"))

    def test_compose(self):
        body = b"x" * 32768 + b"\r.test\n"
        self.smtp("--body-file=-", "--subject=告警", "root", data=body)
        self.assertIn(b"Subject: =?UTF-8?B?", self.message)
        self.assertRegex(bytes(self.message), rb"Message-ID: <[a-f0-9]{32}@localhost>")
        self.assertTrue(self.message.endswith(b"x" * 32768 + b"\r\n..test\r\n"))

    def test_rejection(self):
        for reply, code in [(b"451 later", 75), (b"550 denied", 69)]:
            self.smtp("--body=x", "ok@x", "bad@x", reject=reply, code=code)
            self.assertNotIn(b"DATA", self.commands)

    def test_quit(self):
        self.smtp("--body=x", "a", quit_drop=True)

    def test_auth(self):
        for reply, code in [(None, 75), (b"454 later", 75), (b"535 denied", 77), (b"235 ok", 0)]:
            p = self.smtp("--check", *AUTH, "-v", result=reply, code=code)
            self.assertNotIn(b"MAIL", b" ".join(self.commands))
            self.assertNotIn(self.commands[1], p.stderr)

    def test_login(self):
        self.smtp("--check", *AUTH, auth=b"AUTH LOGIN")
        self.assertIn(b"AUTH LOGIN", self.commands)

    def test_unsupported_auth(self):
        self.smtp("--check", *AUTH, auth=b"SIZE 12345", code=69)
        self.assertEqual(self.commands, [b"EHLO localhost"])

    def test_login_disconnect(self):
        self.smtp("--check", *AUTH, auth=b"AUTH LOGIN", result=None, code=75)
        self.assertIn(b"AUTH LOGIN", self.commands)

    def test_no_auth_after_starttls(self):
        self.smtp("--check", "--user=test", "--password=secret", auth=b"STARTTLS",
                  mode="starttls", code=69)
        self.assertFalse(any(cmd.startswith(b"AUTH") for cmd in self.commands))

    def test_file_body(self):
        path = ROOT / "body"
        path.write_bytes(b".abc\rnext")
        self.smtp("--body-file", path, "root")
        self.assertTrue(self.message.endswith(b"..abc\r\nnext\r\n"))

    def test_tls(self):
        for mode in ["tls", "starttls"]:
            with self.subTest(mode=mode):
                self.smtp("--check", "--user=test", "--password-stdin", mode=mode, data=b"pw\n")
                self.assertEqual(self.commands.count(b"EHLO localhost"), 2 if mode == "starttls" else 1)
                self.assertNotIn(b"DATA", self.commands)
                self.smtp("--body=x", "root", mode=mode)
                self.smtp("--check", "--tls-host-override=wrong.example", mode=mode, code=69)
                self.smtp("--check", "--tls-certcheck=off", "--ca-file=/missing", mode=mode)

    def test_response_timeout(self):
        p = self.smtp("--timeout=1", "--check", slow=True, code=75)
        self.assertIn(b"timed out", p.stderr)

    def test_eval_deadline(self):
        p = self.invoke(HOST, "--check", "--user=test", "--allow-insecure-auth",
                        "--passwordeval=echo test; exec 1>&-; exec sleep 30", timeout=14, code=78)
        self.assertIn(b"timed out", p.stderr)


if __name__ == "__main__":
    unittest.main()
