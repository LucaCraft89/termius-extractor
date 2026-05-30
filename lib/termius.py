"""
termius.py — core decryption and extraction logic for Termius IndexedDB.

Termius desktop (Linux) stores all data encrypted with XSalsa20-Poly1305.
The encryption key is held in the GNOME keyring under:
  service: termius-app  account: localKey

Data format per record:
  byte 0:     version  (0x04)
  byte 1:     options
  bytes 2-25: nonce    (24 bytes)
  bytes 26+:  ciphertext + poly1305 tag
"""

import base64
import json
import os
import re

import nacl.secret
import secretstorage

DEFAULT_DB_DIR = os.path.expanduser(
    "~/.config/Termius/IndexedDB/file__0.indexeddb.leveldb"
)


def get_local_key(db_conn=None) -> bytes:
    """Retrieve the Termius localKey from the GNOME keyring. Returns 32 raw bytes."""
    conn = db_conn or secretstorage.dbus_init()
    coll = secretstorage.get_default_collection(conn)
    for item in coll.get_all_items():
        attrs = item.get_attributes()
        if attrs.get("service") == "termius-app" and attrs.get("account") == "localKey":
            raw = item.get_secret()
            return base64.b64decode(raw.decode("utf-8"))
    raise RuntimeError(
        "termius-app/localKey not found in keyring.\n"
        "Make sure Termius has been run and logged in at least once on this machine."
    )


def decrypt_blob(key: bytes, b64: str) -> bytes | None:
    """Decrypt a single base64-encoded Termius ciphertext blob. Returns plaintext or None."""
    try:
        data = base64.b64decode(b64 + "==")
        if len(data) < 28 or data[0] != 0x04:
            return None
        nonce = data[2:26]
        ciphertext = data[26:]
        box = nacl.secret.SecretBox(key)
        return box.decrypt(ciphertext, nonce)
    except Exception:
        return None


def read_db_bytes(db_dir: str = DEFAULT_DB_DIR) -> bytes:
    """Read all raw bytes from .log and .ldb files in the LevelDB directory."""
    if not os.path.isdir(db_dir):
        raise FileNotFoundError(
            f"Termius IndexedDB not found at: {db_dir}\n"
            "Is Termius installed and have you logged in at least once?"
        )
    buf = bytearray()
    for fname in os.listdir(db_dir):
        if fname.endswith((".log", ".ldb")):
            with open(os.path.join(db_dir, fname), "rb") as f:
                buf += f.read()
    return bytes(buf)


def extract_blobs(raw: bytes) -> list[str]:
    """Scan raw bytes for base64 strings decoding to Termius ciphertext (starts 0x04)."""
    seen: set[str] = set()
    results: list[str] = []
    for m in re.finditer(rb"[A-Za-z0-9+/]{40,}={0,2}", raw):
        b = m.group(0).decode("ascii")
        if b in seen:
            continue
        seen.add(b)
        try:
            decoded = base64.b64decode(b + "==")
            if len(decoded) >= 28 and decoded[0] == 0x04:
                results.append(b)
        except Exception:
            pass
    return results


def decrypt_all(key: bytes, blobs: list[str]) -> list[dict]:
    """Decrypt all blobs and return those that parse as JSON dicts."""
    results = []
    seen_raw: set[bytes] = set()
    for b64 in blobs:
        plain = decrypt_blob(key, b64)
        if plain is None or plain in seen_raw:
            continue
        seen_raw.add(plain)
        try:
            obj = json.loads(plain)
            if isinstance(obj, dict):
                results.append(obj)
        except Exception:
            pass
    return results


def categorise(records: list[dict]) -> dict[str, list[dict]]:
    """Sort decrypted records into categories based on their fields."""
    cats: dict[str, list[dict]] = {
        "hosts": [],
        "keys": [],
        "identities": [],
        "snippets": [],
        "known_hosts": [],
        "other": [],
    }
    for obj in records:
        keys = set(obj.keys())
        if "address" in keys or "hostname" in keys:
            cats["hosts"].append(obj)
        elif "private_key" in keys or "public_key" in keys or "passphrase" in keys:
            cats["keys"].append(obj)
        elif "hostnames" in keys and "key" in keys:
            cats["known_hosts"].append(obj)
        elif "script" in keys or "snippet" in keys:
            cats["snippets"].append(obj)
        elif "username" in keys and "password" in keys and "address" not in keys:
            cats["identities"].append(obj)
        else:
            cats["other"].append(obj)
    return cats


def build_ssh_config(cats: dict[str, list[dict]]) -> str:
    """Build a ~/.ssh/config string from categorised Termius records."""
    # key_id -> label mapping from stored keys
    key_id_map: dict[int, str] = {}
    for k in cats["keys"]:
        kid = k.get("id") or k.get("local_id")
        label = k.get("label", "termius_key")
        if kid:
            key_id_map[kid] = f"~/.ssh/{label}"

    # host_id -> key_id from session history
    host_key_map: dict[int, int] = {}
    for obj in cats["other"]:
        hid = obj.get("host_id")
        kid = obj.get("key_id")
        if hid and kid and hid not in host_key_map:
            host_key_map[hid] = kid

    lines = [
        "# Generated by termius-extractor",
        "# https://github.com/your-username/termius-extractor",
        "# Review before applying — passwords are NOT included (SSH config doesn't support them).",
        "",
    ]

    seen_ids: set = set()
    for h in sorted(cats["hosts"], key=lambda x: x.get("label", "").lower()):
        addr = h.get("address") or h.get("hostname") or h.get("host", "")
        if not addr or addr in ("localhost", "local", "telnet") or addr.startswith("http"):
            continue

        label = h.get("label") or h.get("name") or addr
        user = h.get("username") or h.get("user") or "root"
        port = h.get("port")
        uid = h.get("id") or h.get("local_id") or (addr + str(port))

        if uid in seen_ids:
            continue
        seen_ids.add(uid)

        alias = re.sub(r"[^\w\-.]", "_", label)

        lines.append(f"Host {alias}")
        lines.append(f"    HostName {addr}")
        lines.append(f"    User {user}")
        if port and str(port) not in ("22", ""):
            lines.append(f"    Port {port}")

        hid = h.get("id") or h.get("local_id")
        kid = host_key_map.get(hid) if hid else None
        if kid and kid in key_id_map:
            lines.append(f"    IdentityFile {key_id_map[kid]}")

        lines.append("")

    return "\n".join(lines)
