"""Run Volatility on an approved genuine Windows memory image; never acquire RAM."""
import argparse
import hashlib
import importlib.metadata
import json
import re
import subprocess
from pathlib import Path


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024*1024), b""):
            digest.update(block)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--symbols", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--expected-process", default="System")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-fA-F0-9]{64}", args.sha256):
        parser.error("expected a reviewed SHA-256")
    image = args.image.resolve()
    if not image.is_file() or image.is_symlink() or not args.symbols.is_dir():
        parser.error("regular image file and matching symbol directory required")
    if sha(image) != args.sha256.lower():
        parser.error("image hash mismatch")
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    result = {"scope": "approved genuine image; not an acquisition", "status": "error",
              "image_sha256": args.sha256.lower(), "plugins": {},
              "version": importlib.metadata.version("volatility3")}
    try:
        for plugin in ("windows.info.Info", "windows.pslist.PsList"):
            proc = subprocess.run(["vol", "--offline", "-s", str(args.symbols.resolve()),
                                   "-q", "-r", "json", "-f", str(image), plugin],
                                  capture_output=True, text=True, timeout=600, check=True)
            rows = json.loads(proc.stdout)
            if not isinstance(rows, list) or not rows:
                raise ValueError("empty plugin output: "+plugin)
            (args.output/(plugin+".json")).write_text(proc.stdout, encoding="utf-8")
            result["plugins"][plugin] = {"rows": len(rows), "output_sha256": sha(args.output/(plugin+".json"))}
            if plugin == "windows.pslist.PsList":
                if not any(str(row.get("ImageFileName", "")).lower() == args.expected_process.lower()
                           for row in rows):
                    raise ValueError("expected process not present")
        if sha(image) != args.sha256.lower():
            raise ValueError("image modified during analysis")
        result["status"] = "pass"
    except Exception as exc:
        result["error"] = type(exc).__name__
        raise
    finally:
        (args.output/"evidence.json").write_text(json.dumps(result, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
