# SRS Secure File Upload (Activity 2)

Client on **PC1 (192.168.101.10)** uploads any file type to the Secure Reporting System server on **PC9 (192.168.103.100), TCP 7878**. It's built on the Tutorial 6 secure-download code, reversed into an upload, with client authentication added.

## Files

| File | Runs on | Purpose |
|---|---|---|
| `server-side/server.py` | PC9 | Generates the server's keys, receives, decrypts, authenticates, verifies, then stores or rejects |
| `client-side/client.py` | PC1 | Generates the client's keys, authenticates, encrypts, signs, uploads |
| `server-side/authorised_clients.txt` | PC9 | Client IDs allowed to upload, one per line. Created automatically with `client` on first run |
| `server-side/server_bans.json` | PC9 | Activity 3: blocked IP addresses, created automatically |
| `attack-test/bruteforce_test.py` | any PC | Activity 3: attack simulator for the before/after evidence (lab use only) |

## Setup: nothing to copy

1. **Install:** `pip install cryptography` (or use the lab VM, which has it).
2. **PC9:** `python server.py`. On first run it generates its own 3072-bit RSA key pair, asks you to choose a password (twice) and prints the key's SHA-256 fingerprint.
3. **PC1:** `python client.py --server 192.168.103.100 --file report.pdf`. On first run it generates its own key pair the same way, then uploads.

The public keys are exchanged **automatically** in the handshake. On the first connection, each side trusts and saves the other's key (trust on first use, like SSH), then pins it:

- the server saves the client's key in `registered_clients/client.pem`, but only after the client proves it owns the private key (signed challenge)
- the client saves the server's key in `trusted_server/server_public.pem`, but only after the server proves it owns its private key (it could unwrap the AES key)

From then on, a **different key** for the same client or server is rejected as a possible man-in-the-middle. Private keys are created on their owner's machine and never leave it.

```
PC9  server-side/
       server.py
       authorised_clients.txt              <- which client IDs may upload
       server_keys/server_private.pem      <- made here, stays here
       server_keys/server_public.pem       <- sent to clients in the handshake
       registered_clients/client.pem       <- client key, saved on first verified use
       received_files/                     <- created automatically
       server.log                          <- created automatically (evidence)

PC1  client-side/
       client.py
       client_keys/client_private.pem      <- made here, stays here
       client_keys/client_public.pem       <- sent to the server in the handshake
       trusted_server/server_public.pem    <- server key, saved on first verified use
```

## Running it

```
PC9:  python server.py
PC1:  python client.py --server 192.168.103.100 --file report.pdf
```

Options: `--client-id NAME` (default `client`; must be listed in `authorised_clients.txt`), `--port` (default 7878).

Allow inbound TCP 7878 through PC9's firewall. Activity 1's ACL only lets PC1 reach port 7878.

## How it meets the brief

| Brief | How |
|---|---|
| **Step 1:** own RSA pair each, private never sent | Each program generates its OWN 3072-bit pair on its own machine on first run. Private keys are PKCS8 PEM, password-encrypted, chmod 600, and never copied or sent. |
| **Step 1:** exchange public keys | Automatic: `CLIENT_HELLO` carries the client's public key, `SERVER_HELLO` the server's. Each side saves the other's key on first verified use and checks it on every later connection. |
| **Step 2:** fresh AES-256 key per session | The client makes `os.urandom(32)` for every connection. |
| **Step 2:** AES key protected with the server's RSA key | RSA-OAEP with the server's public key; only the server's private key recovers it. |
| **Step 2:** file encrypted with AES | AES-256-GCM per 64 KB chunk, unique nonce per message, and a tag that detects any change. |
| **Step 3:** SHA-512 then sign | Client: file → SHA-512 digest → RSA-PSS signature with the client's private key (`Prehashed(SHA512)`). |
| **Step 3:** server recomputes and verifies | The server recomputes SHA-512 from the decrypted file and verifies the signature with the client's **registered** public key. |
| **Step 4:** client identity tied to its registered key | ID must be in `authorised_clients.txt`. Its key is registered on first verified use and pinned; a different key later → reject. |
| **Step 4:** authenticate the source | The client must sign a fresh random 32-byte challenge (plus the wrapped key and both public keys) with its private key: proves possession and stops replays. |
| **Step 4:** accept only if authenticated and verified | Data goes to a hidden temp file and is only renamed into `received_files/` once every check passes. Otherwise it's deleted. |

## Rejection tests (all run and passed, 25/25 automated checks)

| Brief's reject case | How to demo | Server result |
|---|---|---|
| Client not recognised or authorised | `--client-id pc5` | `Client 'pc5' is not recognised or authorised.` |
| Source authentication fails (another machine claims to be `client`) | run a second client copy with its own keys | `Public key does not match the key registered for 'client'.` |
| Source authentication fails (stolen public key, no private key, or replayed handshake) | scripted test | `Source authentication failed (challenge signature invalid).` |
| Signature can't be verified | `--demo-attack tamper-signature` | `Digital signature could not be verified.` |
| File modified, attacker recomputes SHA-512 (only the signature can catch this) | `--demo-attack modify-file` | `Digital signature could not be verified.` |
| SHA-512 integrity fails | `--demo-attack wrong-hash` | `SHA-512 integrity verification failed (file modified or corrupted).` |
| File modified or corrupted in transit | `--demo-attack tamper-data` | `Encrypted data was modified or corrupted (AES-GCM tag check failed).` |
| Invalid keys or parameters | garbage PEM / 1024-bit key / garbage wrapped AES key | `Invalid cryptographic key presented.` / `Could not recover the AES key` |
| Fake server (man-in-the-middle) | server key changed after first use | client aborts: `SERVER KEY HAS CHANGED` |
| Path traversal | filename `../../evil.py` | `Invalid filename (paths are not allowed).` |
| Wrong private-key password | wrong password at prompt | key won't load |

Also passed:
- `.txt`, binary, empty, 64 KB (1 chunk) and 64 KB + 1 (2 chunks) files arrive byte-identical, with matching SHA-512 on both sides
- 5 clients uploading at once all succeed (thread per client)
- a first connection with a bad challenge signature is rejected **and its key is not registered**
- no unverified temp files are left behind
- a capture of the traffic contains no plaintext from the file

All accepts and rejects are written to `server.log`.

## Activity 3: brute-force protection

One feature, at application level: `BruteForceGuard` in `server.py`.

**What it does (per source IP address):**

| Mechanism | Default | Flag to change it |
|---|---|---|
| Failed attempts allowed inside a sliding window | 5 in 300 s | `--max-failures`, `--window` |
| First block when the limit is hit | 60 s | `--ban-time` |
| Each repeat block doubles (exponential back-off), capped | up to 3600 s | `--max-ban` |
| Open connections allowed per IP at once | 5 | `--max-parallel` |
| Blocked IPs refused straight after `accept()`, before any parsing or RSA work | always | |
| Blocks saved to `server_bans.json`, so they survive a restart | always | |
| A successful upload clears that IP's failure history | always | |

**What counts as a failed attempt:** any rejection (unknown client ID, wrong key, failed challenge, bad signature, SHA-512 mismatch, tampered data, invalid keys or parameters), plus connecting and dropping or stalling before authenticating (port probing).

Every failure, block and refused connection is logged with a `[SECURITY]` tag in `server.log`.

**Admin commands:**
```
python server.py --show-bans          # list blocked IPs
python server.py --unban 192.168.101.10   # lift a block (works while the server is running)
python server.py --no-guard           # protection OFF, only for the "before" demo
```

**Before/after demo:**
```
# BEFORE  (PC9)  python server.py --no-guard
#         (PC1)  python bruteforce_test.py --server 192.168.103.100 --mode enumerate --attempts 34
# AFTER   (PC9)  python server.py
#         (PC1)  same attack command again
```
Modes: `enumerate` (guess client IDs), `impersonate` (claim to be `client` with an attacker's own key), `probe` (connect and drop). On one machine, `--source-ip 127.0.0.2` attacks from a different loopback address, so you can show a legitimate client on 127.0.0.1 still working while the attacker is blocked.

**Results (all tests run and passed):**

| Test | Without guard | With guard |
|---|---|---|
| ID enumeration, 34 attempts | all 34 reached the security checks; real ID `client` discovered | blocked at attempt 6; 29 turned away; **no IDs discovered** |
| Impersonation (attacker's own key as `client`) | unlimited attempts | blocked at attempt 6 |
| Repeat attack after the first block expires | | second block twice as long (5 s → 10 s with `--ban-time 5`) |
| Server restarted during a block | | block still in force ("Still blocked from before restart") |
| Port probing (connect and drop) | unlimited | blocked after 5–6 probes |
| 6 simultaneous connections from one IP | | 6th refused: "Too many simultaneous connections" |
| Legitimate client on another IP during the attack | | ACCEPTED as normal |
| 4 failures, then a good upload, then 4 failures | | never blocked (success resets the count) |
| `--unban` while the server is running | | next attempt allowed straight away |
| Original Activity 2 suite with the guard on | | 17/17 passed |

## Notes

- **Trust on first use:** the very first connection must happen on the trusted lab network. For extra assurance, compare the SHA-256 fingerprints printed at key generation with the ones shown in the handshake. To re-register a client (e.g. after it regenerates its keys), delete its file in `registered_clients/`.
- Uses Python 3.5-compatible syntax (no f-strings), so it also runs on the lab VM.
- OAEP uses SHA-1 internally, kept from Tutorial 6 for the lab's older `cryptography` builds. OAEP-SHA-1 is still considered safe for key wrapping. With a modern `cryptography`, change `oaep()` to SHA-256 **in both files**.
- `SRS_KEY_PASSWORD` (environment variable) is only there so automated tests can run without typing the password.
