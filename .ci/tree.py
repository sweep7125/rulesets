#!/usr/bin/env python3
"""Store a directory in Git and print its tree ID, without touching the index.

fast-import writes one pack; "git add" would write a loose object for each of 80,000 files.
"""
from pathlib import Path
import subprocess
import sys

REF = "refs/build/tree"


def main(root):
    files = sorted(path for path in root.rglob("*") if path.is_file())
    if not files:
        return f"no files to publish in {root}"  # an empty tree would wipe the branch
    importer = subprocess.Popen(["git", "fast-import", "--quiet", "--force"], stdin=subprocess.PIPE)
    with importer.stdin as stream:
        stream.write(f"commit {REF}\ncommitter build <> 0 +0000\ndata 0\ndeleteall\n".encode())
        for path in files:
            content = path.read_bytes()
            stream.write(f"M 100644 inline {path.relative_to(root).as_posix()}\ndata {len(content)}\n".encode())
            stream.write(content + b"\n")
    if importer.wait():
        return "git fast-import failed"
    print(subprocess.check_output(["git", "rev-parse", f"{REF}^{{tree}}"], text=True).strip())


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
