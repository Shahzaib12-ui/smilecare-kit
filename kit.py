"""SmileCare detection kit: python3 kit.py AUTH_LOG WEB_LOG"""
import os, subprocess, sys

RULES = ["brute-force", "new-ip-login", "suspicious-web"]

if len(sys.argv) != 3 or not all(os.path.isfile(p) for p in sys.argv[1:]):
    sys.exit("Usage: python3 kit.py AUTH_LOG WEB_LOG (both files must exist)")

detect = os.path.join(os.path.dirname(os.path.abspath(__file__)), "detect.py")
run = subprocess.run([sys.executable, detect] + sys.argv[1:],
                     capture_output=True, text=True)
if run.returncode != 0:
    sys.exit("Detection failed:\n" + run.stderr)

print(run.stdout, end="")
print("\n=== SUMMARY ===")
for rule in RULES:
    print(f"{rule:15} {run.stdout.count(f'ALERT {rule}:')}")
print(f"{'TOTAL':15} {run.stdout.count('ALERT ')}")
