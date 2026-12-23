"""Print the SHA-256 of the pinned setup inputs, in installation order.

Usage: python scripts/dependency-stamp.py [1]   (1 = include developer inputs)
Used by setup.sh to write .venv/.pqc-stamp and by doctor.sh to check it.
"""
import hashlib
import sys
from pathlib import Path

files = ["requirements.txt", "collections/requirements.yml"]
if sys.argv[1:] == ["1"]:
    files += ["requirements-dev.txt"]

digest = hashlib.sha256()
for name in files:
    digest.update(Path(name).read_bytes())
print(digest.hexdigest())
