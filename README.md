# SRS Secure File Upload (Activity 2)

Client on **PC1 (192.168.101.10)** uploads any file type to the Secure Reporting System server on **PC9 (192.168.103.100), TCP 7878**. It's built on the Tutorial 6 secure-download code, reversed into an upload, with client authentication added.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `server-side/server.py` | PC9 | receives, decrypts, authenticates, verifies, then stores or rejects |
| `client-side/client.py` | PC1 | authenticates, encrypts, signs, uploads |

## Setup (each machine makes its OWN keys)

1. **Install:** `pip install cryptography` (or use the lab VM, which has it).
2. **PC9:** run `python server.py` once. It finds no keys, so it generates its own 3072-bit pair in `server_keys/`. It asks you to choose a password (twice) and prints the key's SHA-256 fingerprint.
3. **PC1:** run `python client.py --server 192.168.103.100 --file x.txt` once. It generates its own pair in `client_keys/` the same way, then stops because it doesn't trust the server yet.
4. **Out-of-band registration (USB, not the network). Copy PUBLIC keys only:**
   - PC1 `client_keys/client_public.pem` → PC9 `registered_clients/client.pem` (the file name is the client ID)
   - PC9 `server_keys/server_public.pem` → PC1 `trusted_server/server_public.pem`

Private keys are created on their owner's machine and are never copied or sent anywhere.

```
PC9  server-side/
       server.py
       server_keys/server_private.pem      <- made here, stays here
       server_keys/server_public.pem
       registered_clients/client.pem       <- the client's PUBLIC key
       received_files/                     <- created automatically
       server.log                          <- created automatically (evidence)

PC1  client-side/
       client.py
       client_keys/client_private.pem      <- made here, stays here
       client_keys/client_public.pem
       trusted_server/server_public.pem    <- the server's PUBLIC key
```

The server only trusts clients listed in `registered_clients/`, and it re-reads that folder for every connection, so you can register a client without restarting. The client only trusts the server key in `trusted_server/`.

## Running it

```
PC9:  python3 server.py
PC1:  python3 client.py --server 192.168.103.100 --file report.pdf
```

Options: `--client-id NAME` (default `client`), `--port` (default 7878).

Allow inbound TCP 7878 through PC9's firewall. Activity 1's ACL only lets PC1 reach port 7878.

## How it meets the brief

| Brief | How |
|---|---|
| **Step 1:** own RSA pair each, private never sent | Each program generates its OWN 3072-bit pair on its own machine on first run. Private keys are PKCS8 PEM, password-encrypted, chmod 600, and never copied or sent. Only public keys go over the network. |
| **Step 1:** exchange public keys | `CLIENT_HELLO` carries the client's public key; `SERVER_HELLO` carries the server's. Each side checks the received key against its registered/pinned copy, so a swapped key (man-in-the-middle) is detected. |
| **Step 2:** fresh AES-256 key per session | The client makes `os.urandom(32)` for every connection. |
| **Step 2:** AES key protected with the server's RSA key | RSA-OAEP with the server's public key; only the server's private key recovers it. |
| **Step 2:** file encrypted with AES | AES-256-GCM per 64 KB chunk, unique nonce per message, and a tag that detects any change. |
| **Step 3:** SHA-512 then sign | Client: file → SHA-512 digest → RSA-PSS signature with the client's private key (`Prehashed(SHA512)`). |
| **Step 3:** server recomputes and verifies | The server recomputes SHA-512 from the decrypted file and verifies the signature with the client's **registered** public key. |
| **Step 4:** authenticate the source | Unknown client ID → reject. Offered key ≠ registered key → reject. The client must sign a fresh random 32-byte challenge (plus the wrapped key and both public keys) with its private key, which proves possession and stops replays. |
| **Step 4:** accept only if authenticated and verified | Data goes to a hidden temp file and is only renamed into `received_files/` once every check passes. Otherwise it's deleted. |

## Rejection tests (all run and passed)

| Brief's reject case | How to demo | Server result |
|---|---|---|
| Client not recognised | `--client-id pc5` | `Client 'pc5' is not recognised or authorised.` |
| Source authentication fails | registered ID, different key pair (`--key-dir` pointing at another key) | `Public key does not match the key registered for 'client'.` |
| Source authentication fails (stolen public key, no private key, or a replayed handshake) | scripted test | `Source authentication failed (challenge signature invalid).` |
| Signature can't be verified | `--demo-attack tamper-signature` | `Digital signature could not be verified.` |
| File modified, attacker recomputes SHA-512 (only the signature can catch this) | `--demo-attack modify-file` | `Digital signature could not be verified.` |
| SHA-512 integrity fails | `--demo-attack wrong-hash` | `SHA-512 integrity verification failed (file modified or corrupted).` |
| File modified or corrupted in transit | `--demo-attack tamper-data` | `Encrypted data was modified or corrupted (AES-GCM tag check failed).` |
| Invalid keys or parameters | garbage PEM / 1024-bit key / garbage wrapped AES key | `Invalid cryptographic key presented.` / `Could not recover the AES key` |
| Wrong server (man-in-the-middle) | client given the wrong trusted server key | client aborts before sending anything |
| Path traversal | filename `../../evil.py` | `Invalid filename (paths are not allowed).` |
| Wrong private-key password | wrong password at prompt | key won't load |

Also passed (24/24 automated checks):
- 64 KB file gives 1 chunk, 64 KB + 1 byte gives 2 chunks
- `.txt`, binary (300 KB) and empty files arrive byte-identical, with matching SHA-512 on both sides
- 5 clients uploading at once all succeed (thread per client)
- no unverified temp files are left behind
- a capture of the traffic contains no plaintext from the file

All accepts and rejects are written to `server.log`.

## Notes

- Uses Python 3.5-compatible syntax (no f-strings), so it also runs on the lab VM.
- OAEP uses SHA-1 internally, kept from Tutorial 6 for the lab's older `cryptography` builds. OAEP-SHA-1 is still considered safe for key wrapping. If the lab has a modern `cryptography`, change `oaep()` to SHA-256 **in both files**.
- `SRS_KEY_PASSWORD` (environment variable) is only there so automated tests can run without typing the password.
