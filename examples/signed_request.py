#!/usr/bin/env python3
"""Example: send an HMAC-signed command to RconGuard's /v1/command endpoint.

Usage:
  python signed_request.py --secret <secret> --command "save-all" [--url http://127.0.0.1:8765/v1/command] [--dry-run]
Python 3.9+ standard library only.
"""
import argparse
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
import uuid

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8765/v1/command")
    ap.add_argument("--key-id", default="default")
    ap.add_argument("--secret", required=True, help="the shared secret (same content of secret.key)")
    ap.add_argument("--command", required=True)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    body = json.dumps({"command": args.command, "dry-run": args.dry_run})
    ts = str(int(time.time()))
    nonce = str(uuid.uuid4())

    body_hash = hashlib.sha256(body.encode()).hexdigest()
    canonical = f"v1:{ts}:{nonce}:{body_hash}"
    signature = hmac.new(args.secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()

    req = urllib.request.Request(
        args.url,
        data=body.encode(),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Key-Id": args.key_id,
            "X-Timestamp": ts,
            "X-Nonce": nonce,
            "X-Signature-256": f"sha256={signature}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(resp.status, resp.read().decode())
    except urllib.error.HTTPError as e:
        print(e.code, e.read().decode())

if __name__ == "__main__":
    main()
