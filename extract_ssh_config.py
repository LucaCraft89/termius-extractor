#!/usr/bin/env python3
"""
extract_ssh_config.py — generate a ~/.ssh/config from your Termius data.

Usage:
    python3 extract_ssh_config.py [--output PATH] [--db-dir PATH]

Output defaults to ~/termius_ssh_config. Review it before applying.
"""

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from lib.termius import (
    get_local_key,
    read_db_bytes,
    extract_blobs,
    decrypt_all,
    categorise,
    build_ssh_config,
    DEFAULT_DB_DIR,
)

DEFAULT_OUTPUT = os.path.expanduser("~/termius_ssh_config")


def main():
    parser = argparse.ArgumentParser(description="Generate ~/.ssh/config from Termius data")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="Output file path")
    parser.add_argument("--db-dir", default=DEFAULT_DB_DIR, help="Termius LevelDB directory")
    args = parser.parse_args()

    print("1. Reading encryption key from GNOME keyring...")
    try:
        key = get_local_key()
    except RuntimeError as e:
        print(f"   ERROR: {e}")
        sys.exit(1)
    print(f"   Got key ({len(key)} bytes) ✓")

    print("2. Reading Termius database...")
    try:
        raw = read_db_bytes(args.db_dir)
    except FileNotFoundError as e:
        print(f"   ERROR: {e}")
        sys.exit(1)
    print(f"   Read {len(raw):,} bytes")

    print("3. Scanning for encrypted blobs...")
    blobs = extract_blobs(raw)
    print(f"   Found {len(blobs)} candidates")

    print("4. Decrypting records...")
    records = decrypt_all(key, blobs)
    print(f"   Decrypted {len(records)} records")

    cats = categorise(records)
    print(f"   Hosts: {len(cats['hosts'])}  |  Keys: {len(cats['keys'])}  |  "
          f"Identities: {len(cats['identities'])}  |  Snippets: {len(cats['snippets'])}")

    if not cats["hosts"]:
        print("\n   No hosts found. Make sure Termius is closed and try again.")
        sys.exit(1)

    print("5. Generating SSH config...")
    config = build_ssh_config(cats)

    with open(args.output, "w") as f:
        f.write(config)
    print(f"\n✓ Written to {args.output}")
    print()
    print("   Review the file, then apply with:")
    print(f"   cp ~/.ssh/config ~/.ssh/config.bak && cat {args.output} > ~/.ssh/config")
    print()
    print("   Note: hosts that used password auth in Termius will still prompt for")
    print("   a password. Use ssh-copy-id to deploy your key to those hosts.")


if __name__ == "__main__":
    main()
