#!/usr/bin/env python3
"""
dump_all.py — decrypt and print all records from your Termius database.

Usage:
    python3 dump_all.py [--db-dir PATH]
    python3 dump_all.py > termius_dump.txt

WARNING: Output contains plaintext passwords and private keys.
Do not share or commit this output.
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from lib.termius import (
    get_local_key,
    read_db_bytes,
    extract_blobs,
    decrypt_all,
    decrypt_blob,
    categorise,
    DEFAULT_DB_DIR,
)


def print_section(title: str, items: list[dict]):
    if not items:
        return
    bar = "=" * 70
    print(f"\n{bar}")
    print(f"  {title.upper()}  ({len(items)} items)")
    print(bar)
    for obj in items:
        print(json.dumps(obj, indent=2))
        print()


def main():
    parser = argparse.ArgumentParser(description="Dump all decrypted Termius records")
    parser.add_argument("--db-dir", default=DEFAULT_DB_DIR, help="Termius LevelDB directory")
    args = parser.parse_args()

    print("Reading key from keyring...", file=sys.stderr)
    try:
        key = get_local_key()
    except RuntimeError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    print("Reading database...", file=sys.stderr)
    try:
        raw = read_db_bytes(args.db_dir)
    except FileNotFoundError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)

    blobs = extract_blobs(raw)
    print(f"Scanning {len(blobs)} blobs...", file=sys.stderr)

    records = decrypt_all(key, blobs)
    cats = categorise(records)

    # Non-JSON decrypted blobs (raw strings like public keys, snippets)
    raw_strings = []
    seen_raw: set[bytes] = set()
    for b64 in blobs:
        plain = decrypt_blob(key, b64)
        if plain and plain not in seen_raw:
            seen_raw.add(plain)
            try:
                json.loads(plain)
            except Exception:
                decoded = plain.decode("utf-8", errors="replace").strip()
                if decoded and len(decoded) > 3:
                    raw_strings.append(decoded)

    print_section("hosts", cats["hosts"])
    print_section("ssh keys", cats["keys"])
    print_section("identities (passwords)", cats["identities"])
    print_section("snippets", cats["snippets"])
    print_section("known_hosts", cats["known_hosts"][:10])  # first 10 only, there are many
    if len(cats["known_hosts"]) > 10:
        print(f"  ... and {len(cats['known_hosts']) - 10} more known_hosts entries (truncated)")

    if raw_strings:
        print("\n" + "=" * 70)
        print(f"  RAW DECRYPTED STRINGS  ({len(raw_strings)} items)")
        print("=" * 70)
        for s in raw_strings:
            print(repr(s[:200]))
            print()

    print(f"\n{'=' * 70}", file=sys.stderr)
    print(f"  Summary: {len(cats['hosts'])} hosts, {len(cats['keys'])} keys, "
          f"{len(cats['identities'])} identities, {len(cats['snippets'])} snippets, "
          f"{len(cats['known_hosts'])} known_hosts", file=sys.stderr)


if __name__ == "__main__":
    main()
