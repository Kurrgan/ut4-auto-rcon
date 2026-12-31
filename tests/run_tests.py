"""Build and run the offline tests of Rules.h (clang, no game needed):  python3 -B tests/run_tests.py"""
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
out = ROOT / "build" / "tests"
out.mkdir(parents=True, exist_ok=True)
exe = out / "RulesTest"
subprocess.run(["clang++", "-std=c++14", "-g", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all", "-I", str(ROOT / "AutoRcon/Source/AutoRcon/Private"),
                str(ROOT / "tests/RulesTest.cpp"), "-o", str(exe)], check=True)
failed = subprocess.run([str(exe)]).returncode
texts = ["x" * n for n in range(1, 200)]  # every padding case, against Python's own SHA-256
wrong = [t for t in texts if subprocess.run([str(exe), t], capture_output=True, text=True).stdout.strip()
         != hashlib.sha256(t.encode()).hexdigest()]
print(f"SHA-256 compared with Python: {len(texts) - len(wrong)} of {len(texts)} equal")
sys.exit(bool(failed or wrong))
