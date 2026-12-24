#!/usr/bin/env python3
"""Run every test class at the same time. Exits with 1 if any of them fails."""

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(name):
    done = subprocess.run([sys.executable, "-m", "unittest", name], cwd=HERE, text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return name, done.returncode, done.stdout


names = [f"{path.stem}.{found}" for path in sorted(HERE.glob("test_*.py"))
         for found in re.findall(r"^class (\w+)\(unittest", path.read_text("utf-8"), re.M)]
failed = 0
with ThreadPoolExecutor(os.cpu_count()) as pool:
    for name, code, output in pool.map(run, names):
        failed += code != 0
        summary = output.strip().splitlines()[-1]
        print(output if code else f"{summary:<16} {name} "
              f"({re.search(r'Ran .*', output).group()})")
print(f"{len(names) - failed} of {len(names)} test classes passed")
sys.exit(failed > 0)
