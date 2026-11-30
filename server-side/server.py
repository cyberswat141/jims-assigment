"""SRS secure upload SERVER (Activity 2) - runs on PC9 (192.168.103.100), TCP 7878.

Built on the Tutorial 6 secure-download code, reversed into an UPLOAD:
the client sends a file, and this server only stores it if EVERY check passes.

  Step 1  RSA keys: on first run the server generates ITS OWN key pair here
          (private key password-protected, never sent over the network).
          Public keys are exchanged over the network, then CHECKED against
          copies registered out-of-band (so an attacker can't swap keys in).
  Step 2  The client makes a fresh AES-256 session key, wraps it with THIS
          server's RSA public key (RSA-OAEP); only our private key unwraps it.
          File chunks are encrypted + authenticated with AES-256-GCM.
  Step 3  The client signs the file's SHA-512 digest (RSA-PSS). We recompute
          SHA-512 from the decrypted file and verify the signature with the
          client's REGISTERED public key.
  Step 4  Source authentication: unknown client ID -> reject; offered key not
          the registered key -> reject; the client must sign a fresh random
          challenge with its private key -> proves it is really that client.

Python 3.5-compatible syntax (no f-strings), like the lab tutorials.
Run:  python3 server.py            (listens on 0.0.0.0:7878)
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import socket
import struct
import tempfile
import threading
from datetime import datetime

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "0.0.0.0"          # listen on every interface so PC1 can reach PC9
PORT = 7878               # the SRS port (the only port the ACL permits for PC1)
BLOCK_SIZE = 64 * 1024    # file bytes per encrypted chunk (AES's own block is 16 bytes)
MAX_FRAME = 2 * 1024 * 1024
MAX_FILE_BYTES = 100 * 1024 * 1024   # refuse huge uploads (disk / memory DoS)
AAD = b"SRS-UPLOAD-1"     # extra authenticated data bound into every GCM message

BASE = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(BASE, "server_keys")
REGISTRY_DIR = os.path.join(BASE, "registered_clients")   # <client_id>.pem files
SAVE_DIR = os.path.join(BASE, "received_files")
LOG_FILE = os.path.join(BASE, "server.log")
CLIENT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

print_lock = threading.Lock()


class Rejected(Exception):
    """A submission was refused. The message is sent back to the client."""


# ---------------------------------------------------------------- utilities
def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")


def log(label, message):
    """Print AND append to server.log, so every accept/reject is evidence."""
    line = "[{}] {} {}".format(now(), label, message)
    with print_lock:
        print(line, flush=True)
        with open(LOG_FILE, "a", encoding="utf-8") as target:
            target.write(line + "\n")


def json_bytes(value):
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def parse_json(data):
    value = json.loads(data.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object.")
    return value


def b64(data):
    return base64.b64encode(data).decode("ascii")


def unb64(value):
    if not isinstance(value, str):
        raise ValueError("Expected Base64 text.")
    return base64.b64decode(value.encode("ascii"), validate=True)


# --------------------------------------------- framing (TCP is a byte stream)
def receive_exact(connection, count):
    # One recv() can return only PART of a message, so keep reading.
    result = bytearray()
    while len(result) < count:
        block = connection.recv(min(65536, count - len(result)))
        if not block:
            raise ConnectionError("Connection closed before the message was complete.")
        result.extend(block)
    return bytes(result)


def send_frame(connection, payload):
    # Every message = [4-byte length][payload], so the receiver knows where it ends.
    if not 1 <= len(payload) <= MAX_FRAME:
        raise ValueError("Frame length outside the permitted range.")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def receive_frame(connection):
    length = struct.unpack("!I", receive_exact(connection, 4))[0]
    if not 1 <= length <= MAX_FRAME:
        raise ValueError("Invalid frame length.")
    return receive_exact(connection, length)


# ------------------------------------------------------------ RSA helpers
def oaep():
    # RSA-OAEP padding for wrapping the AES key. SHA-1 inside OAEP matches the
    # lab's older cryptography builds (as in Tutorial 6); BOTH sides must match.
    # File digests and signatures still use SHA-512.
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)


def pss():
    # RSA-PSS: the modern, randomised signature padding (safer than PKCS1v15).
    return padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64)


def rsa_verify(key, signature, data):
    """Verify a PSS/SHA-512 signature over small data (raises InvalidSignature)."""
    if hasattr(key, "verifier"):          # old cryptography API
        verifier = key.verifier(signature, pss(), hashes.SHA512())
        verifier.update(data)
        verifier.verify()
    else:
        key.verify(signature, data, pss(), hashes.SHA512())


def verify_file_signature(key, signature, path):
    """Recompute SHA-512 of the decrypted file and verify the client's signature on it."""
    if hasattr(key, "verifier"):          # old API hashes internally while streaming
        context = key.verifier(signature, pss(), hashes.SHA512())
        with open(path, "rb") as source:
            for chunk in iter(lambda: source.read(BLOCK_SIZE), b""):
                context.update(chunk)
        context.verify()
    else:
        from cryptography.hazmat.primitives.asymmetric import utils
        digest = hashes.Hash(hashes.SHA512(), backend=default_backend())
        with open(path, "rb") as source:
            for chunk in iter(lambda: source.read(BLOCK_SIZE), b""):
                digest.update(chunk)
        # File -> SHA-512 -> digest -> verify signature using the CLIENT public key
        key.verify(signature, digest.finalize(), pss(), utils.Prehashed(hashes.SHA512()))


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def public_der(key):
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def key_fingerprint(key):
    # SHA-256 of the public key = its short identity. (Different from the file's SHA-512.)
    return hashlib.sha256(public_der(key)).hexdigest()


def load_public(pem):
    """Load a PEM public key; reject anything that isn't RSA >= 2048 bits."""
    key = serialization.load_pem_public_key(pem, backend=default_backend())
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < 2048:
        raise ValueError("Expected an RSA public key of at least 2048 bits.")
    return key


KEY_SIZE = 3072  # RSA key size; 3072-bit (>= 2048 required)


def new_key_password(role):
    """Ask twice so a typo can't lock the owner out of their own key."""
    value = os.environ.get("SRS_KEY_PASSWORD")   # only for automated tests
    if value is not None:
        return value.encode()
    while True:
        first = getpass.getpass("Choose a password for the NEW {} private key: ".format(role))
        if len(first) < 8:
            print("Use at least 8 characters.")
            continue
        if first != getpass.getpass("Repeat password: "):
            print("Passwords did not match, try again.")
            continue
        return first.encode()


def generate_key_pair(role, key_dir):
    """Step 1: THIS machine generates ITS OWN RSA key pair on first run.
    The private key is created here and never leaves this machine."""
    os.makedirs(key_dir, exist_ok=True)
    private_path = os.path.join(key_dir, "{}_private.pem".format(role))
    public_path = os.path.join(key_dir, "{}_public.pem".format(role))
    print("No {} keys found - generating a new {}-bit RSA key pair...".format(role, KEY_SIZE))
    password = new_key_password(role)
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE,
                                   backend=default_backend())
    # Private key: PEM + PKCS8, encrypted with the owner's password (secure storage)
    with open(private_path, "wb") as target:
        target.write(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password)))
    try:
        os.chmod(private_path, 0o600)   # owner-only (no real effect on Windows)
    except OSError:
        pass
    # Public key: PEM + SubjectPublicKeyInfo, no password (it is meant to be shared)
    with open(public_path, "wb") as target:
        target.write(public_pem(key.public_key()))
    print("Saved {} (password protected) and {}".format(private_path, public_path))
    print("{} public-key SHA-256 fingerprint: {}".format(role, key_fingerprint(key.public_key())))
    return key


def load_own_private_key(role, key_dir):
    """Load this machine's private key, generating the pair first if it doesn't exist."""
    private_path = os.path.join(key_dir, "{}_private.pem".format(role))
    public_path = os.path.join(key_dir, "{}_public.pem".format(role))
    if not os.path.exists(private_path) and not os.path.exists(public_path):
        return generate_key_pair(role, key_dir), True
    if not os.path.exists(private_path) or not os.path.exists(public_path):
        raise ValueError("Only half of the {} key pair exists in {} - move it away and "
                         "run again to generate a fresh pair.".format(role, key_dir))
    password = os.environ.get("SRS_KEY_PASSWORD")
    if password is None:
        password = getpass.getpass("Password for {} private key: ".format(role))
    with open(private_path, "rb") as source:
        private = serialization.load_pem_private_key(
            source.read(), password=password.encode(), backend=default_backend())
    if not isinstance(private, rsa.RSAPrivateKey) or private.key_size < 2048:
        raise ValueError("Expected an RSA private key of at least 2048 bits.")
    with open(public_path, "rb") as source:
        if key_fingerprint(load_public(source.read())) != key_fingerprint(private.public_key()):
            raise ValueError("{}_private.pem and {}_public.pem do not match.".format(role, role))
    return private, False


def load_registered_key(client_id):
    """Step 4: the ONLY trusted copy of a client's key is the one registered here."""
    path = os.path.join(REGISTRY_DIR, client_id + ".pem")
    if not os.path.isfile(path):
        raise Rejected("Client '{}' is not recognised or authorised.".format(client_id))
    with open(path, "rb") as source:
        return load_public(source.read())


# ------------------------------------------------------- AES-256-GCM messages
def make_nonce(direction, sequence):
    # 4-byte direction + 8-byte counter = a unique 12-byte nonce for every message
    # under this session key (a GCM nonce must NEVER repeat with the same key).
    return direction + struct.pack("!Q", sequence)


def encrypt_message(connection, key, direction, sequence, plaintext):
    nonce = make_nonce(direction, sequence)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend()).encryptor()
    encryptor.authenticate_additional_data(AAD + nonce)
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    send_frame(connection, nonce + ciphertext + encryptor.tag)


def decrypt_packet(key, direction, sequence, packet):
    nonce = make_nonce(direction, sequence)
    if len(packet) < 29 or packet[:12] != nonce:
        raise ValueError("Invalid nonce or out-of-order message (possible replay).")
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, packet[-16:]),
                       backend=default_backend()).decryptor()
    decryptor.authenticate_additional_data(AAD + nonce)
    # finalize() checks the 16-byte tag -> InvalidTag if ANY byte was changed.
    return decryptor.update(packet[12:-16]) + decryptor.finalize()


def safe_filename(name):
    # Keep only a bare filename: blocks "../../evil.py" style path traversal.
    if (not isinstance(name, str) or not name or len(name) > 200 or name in (".", "..") or
            "/" in name or "\\" in name or "\x00" in name or ":" in name):
        raise Rejected("Invalid filename (paths are not allowed).")
    return name


# ------------------------------------------------------------ one client
def drain(connection):
    """After rejecting, read whatever the client is still sending so it gets our reply."""
    try:
        connection.shutdown(socket.SHUT_WR)
        connection.settimeout(5)
        while connection.recv(65536):
            pass
    except OSError:
        pass


def handle_client(connection, address, server_private, server_public):
    label = "[SERVER <- CLIENT {}:{}]".format(address[0], address[1])
    session_key = None
    sequence_out = 0
    temporary_path = None
    client_id = "?"
    try:
        connection.settimeout(120)
        log(label, "Connection accepted.")

        # ---- Step 1 + 4: client says who it is and offers its public key
        hello = parse_json(receive_frame(connection))
        if hello.get("type") != "CLIENT_HELLO" or hello.get("version") != 1:
            raise Rejected("Invalid handshake.")
        client_id = hello.get("client_id")
        if not isinstance(client_id, str) or not CLIENT_ID_PATTERN.match(client_id):
            raise Rejected("Invalid client ID.")
        try:
            offered_key = load_public(hello["pem"].encode("ascii"))
        except (ValueError, KeyError, AttributeError):
            raise Rejected("Invalid cryptographic key presented.")
        registered_key = load_registered_key(client_id)          # unknown -> Rejected
        if key_fingerprint(offered_key) != key_fingerprint(registered_key):
            raise Rejected("Public key does not match the key registered for '{}'.".format(client_id))
        log(label, "Client '{}' key matches registry (SHA-256 {}).".format(
            client_id, key_fingerprint(registered_key)))

        # ---- Step 1: send our public key + a fresh random challenge
        challenge = os.urandom(32)
        send_frame(connection, json_bytes({
            "type": "SERVER_HELLO", "version": 1,
            "pem": public_pem(server_public).decode("ascii"),
            "challenge": b64(challenge),
        }))

        # ---- Step 2 + 4: wrapped AES key + challenge signature
        session = parse_json(receive_frame(connection))
        if session.get("type") != "SESSION_KEY":
            raise Rejected("Expected the session key.")
        try:
            wrapped = unb64(session["wrapped_key"])
            proof = unb64(session["auth_signature"])
        except (KeyError, ValueError):
            raise Rejected("Invalid cryptographic parameters.")
        # The client signs challenge + wrapped key + both public keys. Only the real
        # owner of the registered private key can do this, and the fresh challenge
        # means an old recorded session can't be replayed.
        proof_data = (b"AUTH1" + challenge + wrapped +
                      public_der(registered_key) + public_der(server_public))
        try:
            rsa_verify(registered_key, proof, proof_data)
        except InvalidSignature:
            raise Rejected("Source authentication failed (challenge signature invalid).")
        try:
            recovered = server_private.decrypt(wrapped, oaep())   # needs OUR private key
        except ValueError:
            raise Rejected("Could not recover the AES key (invalid cryptographic parameters).")
        if len(recovered) != 32:
            raise Rejected("Session key is not AES-256 (32 bytes).")
        session_key = recovered
        log(label, "Client '{}' AUTHENTICATED; fresh AES-256 session key recovered.".format(client_id))
        encrypt_message(connection, session_key, b"S2C!", sequence_out,
                        b"K" + json_bytes({"message": "Authenticated. Send the file."}))
        sequence_out += 1

        # ---- File metadata (encrypted)
        sequence_in = 0
        meta_plain = decrypt_packet(session_key, b"C2S!", sequence_in, receive_frame(connection))
        sequence_in += 1
        if meta_plain[:1] != b"M":
            raise Rejected("Expected file metadata.")
        meta = parse_json(meta_plain[1:])
        name = safe_filename(meta.get("filename"))
        size = meta.get("size")
        claimed_sha512 = meta.get("sha512")
        if type(size) is not int or not 0 <= size <= MAX_FILE_BYTES:
            raise Rejected("File size missing or above the {} MB limit.".format(MAX_FILE_BYTES // (1024 * 1024)))
        if not isinstance(claimed_sha512, str) or not re.match(r"^[0-9a-f]{128}$", claimed_sha512):
            raise Rejected("Invalid SHA-512 value.")
        log(label, "Receiving '{}' ({} bytes) from '{}'.".format(name, size, client_id))

        # ---- Encrypted chunks -> temporary file (NOT published until verified)
        os.makedirs(SAVE_DIR, exist_ok=True)
        digest = hashlib.sha512()
        received = 0
        chunks = 0
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".unverified_", dir=SAVE_DIR,
                                         delete=False) as target:
            temporary_path = target.name
            while True:
                data = decrypt_packet(session_key, b"C2S!", sequence_in, receive_frame(connection))
                sequence_in += 1
                if data[:1] == b"D":
                    chunk = data[1:]
                    expected = min(BLOCK_SIZE, size - received)
                    if expected <= 0 or len(chunk) != expected:
                        raise Rejected("Unexpected chunk length or extra data.")
                    target.write(chunk)          # binary mode keeps ANY file type intact
                    digest.update(chunk)
                    received += len(chunk)
                    chunks += 1
                    continue
                if data[:1] != b"F":
                    raise Rejected("Unexpected message type.")
                finish = parse_json(data[1:])
                break

        if received != size or finish.get("chunks") != chunks:
            raise Rejected("File incomplete or chunk count mismatch.")

        # ---- Step 3: integrity + authenticity
        recomputed = digest.hexdigest()
        log(label, "RECEIVED file SHA-512 (recomputed): " + recomputed)
        if recomputed != claimed_sha512:
            raise Rejected("SHA-512 integrity verification failed (file modified or corrupted).")
        try:
            signature = unb64(finish.get("signature"))
            verify_file_signature(registered_key, signature, temporary_path)
        except (InvalidSignature, ValueError):
            raise Rejected("Digital signature could not be verified.")
        log(label, "RSA-PSS / SHA-512 signature VALID for client '{}'.".format(client_id))

        # ---- Everything passed: publish under a unique name
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        final_name = "{}_{}_{}".format(client_id, stamp, name)
        final_path = os.path.join(SAVE_DIR, final_name)
        if os.path.exists(final_path):
            raise Rejected("Destination already exists, try again.")
        os.rename(temporary_path, final_path)
        temporary_path = None
        log(label, "ACCEPTED and stored: " + final_path)
        encrypt_message(connection, session_key, b"S2C!", sequence_out, b"A" + json_bytes({
            "status": "ACCEPTED", "stored_as": final_name, "sha512": recomputed,
            "message": "File authenticated, verified and stored."}))

    except (Rejected, InvalidTag, ValueError, KeyError, TypeError) as error:
        if isinstance(error, InvalidTag):
            reason = "Encrypted data was modified or corrupted (AES-GCM tag check failed)."
        elif isinstance(error, Rejected):
            reason = str(error)
        else:
            reason = "Invalid message or cryptographic parameters ({}).".format(error)
        log(label, "REJECTED (client '{}'): {}".format(client_id, reason))
        try:
            if session_key is not None:
                encrypt_message(connection, session_key, b"S2C!", sequence_out,
                                b"R" + json_bytes({"status": "REJECTED", "message": reason}))
            else:
                send_frame(connection, json_bytes({"type": "REJECTED", "message": reason}))
            drain(connection)
        except OSError:
            pass
    except OSError as error:
        log(label, "Connection error: {}".format(error))
    finally:
        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)    # never keep an unverified upload
        connection.close()


def start_server(host, port):
    server_private, created = load_own_private_key("server", KEY_DIR)
    server_public = server_private.public_key()
    if created:
        print("\nNEXT: copy server_keys/server_public.pem to the client PC as "
              "trusted_server/server_public.pem (USB / out-of-band, NOT the private key).\n")
    os.makedirs(REGISTRY_DIR, exist_ok=True)
    os.makedirs(SAVE_DIR, exist_ok=True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen(10)
        log("[SERVER]", "SRS listening on {}:{}".format(host, port))
        log("[SERVER]", "Server public-key SHA-256 fingerprint: " + key_fingerprint(server_public))
        registered = sorted(f[:-4] for f in os.listdir(REGISTRY_DIR) if f.endswith(".pem"))
        log("[SERVER]", "Registered clients: {}".format(", ".join(registered) or "(none)"))
        try:
            while True:
                connection, address = listener.accept()
                # One thread per client so several can upload at once.
                worker = threading.Thread(target=handle_client,
                                          args=(connection, address, server_private, server_public))
                worker.daemon = True
                worker.start()
        except KeyboardInterrupt:
            log("[SERVER]", "Stopped.")


def main():
    parser = argparse.ArgumentParser(description="SRS secure upload server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    try:
        start_server(args.host, args.port)
    except (OSError, ValueError, TypeError) as error:
        parser.exit(1, "Server failed: {}\n".format(error))


if __name__ == "__main__":
    main()
