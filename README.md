# termius-extractor

> **⚠️ Linux only** — relies on the GNOME keyring (libsecret) to retrieve the Termius encryption key. Does not work on macOS or Windows.
>
> **⚠️ No guarantees** — this is a reverse-engineered tool. Termius may change their encryption scheme, database format, or key storage at any time, breaking this completely. Use at your own risk.

A set of Python scripts to extract your SSH host configuration and credentials from a locally installed Termius desktop app on Linux, and convert them into a standard `~/.ssh/config` file.

---

## Background

Termius stores all data encrypted at rest in a Chromium IndexedDB (LevelDB) database. The encryption uses **XSalsa20-Poly1305** (libsodium), with the master key stored in the GNOME keyring under `termius-app / localKey`. This toolset reads that key, decrypts all records, and extracts hosts, SSH keys, identities, and snippets.

---

## Requirements

- Linux with GNOME keyring (or any libsecret-compatible keyring)
- Termius desktop app installed and having been logged in at least once
- Python 3.10+
- The following Python packages:

```bash
pip install pynacl secretstorage
```

You also need the LevelDB development headers to build `pynacl`'s dependency:

```bash
sudo apt install libleveldb-dev libsecret-tools
```

---

## Usage

### 1. Close Termius

The LevelDB database must not be locked by a running Termius instance:

```bash
pkill -f Termius
```

### 2. Install dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pynacl secretstorage
```

### 3. Dump everything (optional inspection step)

```bash
python3 dump_all.py
```

This decrypts and categorises every record in the database into:
- **hosts** — SSH host entries
- **keys** — stored SSH private/public keys
- **identities** — username/password pairs
- **snippets** — saved commands
- **known_hosts** — trusted server fingerprints
- **other** — session history and connection metadata

Output goes to stdout. Redirect to a file if needed:

```bash
python3 dump_all.py > termius_dump.txt
```

### 4. Generate `~/.ssh/config`

```bash
python3 extract_ssh_config.py
```

This writes a ready-to-use SSH config to `~/termius_ssh_config`. Review it, then apply:

```bash
# Back up your existing config first
cp ~/.ssh/config ~/.ssh/config.bak

# Apply
cat ~/termius_ssh_config > ~/.ssh/config
```

---

## Notes on passwords

SSH `~/.ssh/config` does **not** support storing passwords — this is intentional in the SSH protocol. For hosts that used password authentication in Termius, you have two options:

**Option A (recommended): deploy your key to those hosts**
```bash
ssh-copy-id -i ~/.ssh/your_key user@host
```

**Option B: use `sshpass` for one-off connections**
```bash
sudo apt install sshpass
sshpass -p 'yourpassword' ssh user@host
```

The `dump_all.py` script will print all stored identities (username + password) so you have them available.

---

## File structure

```
termius-extractor/
├── README.md
├── extract_ssh_config.py   # Main script: generates ~/.ssh/config
├── dump_all.py             # Dumps all decrypted records for inspection
└── lib/
    └── termius.py          # Shared decryption and extraction logic
```

---

## How it works

1. Reads the `termius-app / localKey` secret from the GNOME keyring via `secretstorage`
2. The key is a base64-encoded 32-byte XSalsa20 key
3. Scans all `.log` and `.ldb` files in the Termius IndexedDB LevelDB directory
4. Finds every base64 blob starting with `0x04` (Termius version byte)
5. Decrypts each blob: `version(1) + options(1) + nonce(24) + ciphertext`
6. Parses the resulting JSON and categorises records by their fields
7. Cross-references session history to determine which SSH key each host uses
8. Outputs a clean `~/.ssh/config`

---

## Tested on

- Termius 9.x / 10.x on Ubuntu 24.04, Debian Trixie
- GNOME keyring 3.x / 4x
- Python 3.11, 3.12, 3.13

---

## Disclaimer

This tool is provided **as-is**, for legitimate data recovery and migration purposes only — specifically to help users reclaim their own SSH configuration data from a proprietary application.

- No guarantee of correctness, completeness, or continued functionality
- Termius may change their storage format at any time
- Always back up your existing `~/.ssh/config` before applying output
- Do not share the output of `dump_all.py` — it contains plaintext passwords and private keys

---

## License

MIT
