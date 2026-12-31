import os, subprocess, sys, tempfile, unittest

def run(auth, web=""):
    with tempfile.TemporaryDirectory() as d:
        paths = [os.path.join(d, n) for n in ("auth.log", "web.log")]
        for path, text in zip(paths, (auth, web)):
            with open(path, "w") as f:
                f.write(text)
        return subprocess.run([sys.executable, "kit.py"] + paths,
                              capture_output=True, text=True, check=True).stdout

def login(sec, result, ip):
    return f"Dec 22 10:00:{sec:02d} pc sshd[1]: {result} password for amna from {ip} port 1 ssh2\n"

class KitTests(unittest.TestCase):
    def test_five_failures_alert(self):
        out = run("".join(login(i, "Failed", "10.0.0.9") for i in range(5)))
        self.assertIn("ALERT brute-force: 10.0.0.9", out)

    def test_four_failures_silent(self):
        out = run("".join(login(i, "Failed", "10.0.0.9") for i in range(4)))
        self.assertNotIn("ALERT", out)

    def test_new_ip_alert(self):
        out = run(login(1, "Accepted", "10.0.0.1") + login(2, "Accepted", "10.0.0.2"))
        self.assertIn("ALERT new-ip-login: amna from 10.0.0.2", out)

    def test_bad_web_request_alert(self):
        out = run("", '10.0.0.9 - - [x] "GET /.env HTTP/1.1" 404 1\n')
        self.assertIn("ALERT suspicious-web: 10.0.0.9", out)

    def test_normal_traffic_silent(self):
        out = run(login(1, "Accepted", "10.0.0.1"),
                  '10.0.0.1 - - [x] "GET /index.html HTTP/1.1" 200 1\n')
        self.assertNotIn("ALERT", out)

if __name__ == "__main__":
    unittest.main()
