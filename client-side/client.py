"""SRS secure upload CLIENT (Activity 2) - runs on PC1 (192.168.101.10).

Sends ANY file type to the SRS server on PC9 port 7878:
  0. on first run, generates ITS OWN RSA key pair (private key never leaves PC1)
  1. proves its identity (client ID + registered RSA key + signed challenge)
  2. receives the server's public key AUTOMATICALLY; trusts it on first use
     (saved once the server proves it holds the private key), then pins it
  3. makes a fresh AES-256 key, wraps it with the SERVER's RSA public key
  4. File -> SHA-512 -> digest -> RSA-PSS signature with the CLIENT private key
  5. sends the file as AES-256-GCM encrypted chunks + the signature
  6. prints the server's ACCEPTED / REJECTED verdict

Run:
  python3 client.py --server 192.168.103.100 --file report.pdf
Demo a rejection (evidence for the brief's reject list):
  python3 client.py --server 192.168.103.100 --file report.pdf --demo-attack tamper-data
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import socket
import struct
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PORT = 7878
BLOCK_SIZE = 64 * 1024          # must match the server
MAX_FRAME = 2 * 1024 * 1024
AAD = b"SRS-UPLOAD-1"           # must match the server

BASE = os.path.dirname(os.path.abspath(__file__))
KEY_DIR = os.path.join(BASE, "client_keys")
TRUSTED_SERVER_KEY = os.path.join(BASE, "trusted_server", "server_public.pem")

ATTACKS = ("tamper-data", "tamper-signature", "wrong-hash", "modify-file")


class ServerRejected(Exception):
    """The server refused the upload; the message says why."""


# ---------------------------------------------------------------- utilities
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
    result = bytearray()
    while len(result) < count:
        block = connection.recv(min(65536, count - len(result)))
        if not block:
            raise ConnectionError("Server closed the connection.")
        result.extend(block)
    return bytes(result)


def send_frame(connection, payload):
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
    # Must be IDENTICAL to the server's settings (see server.py for why SHA-1 here).
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None)


def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64)


class FileSigner:
    """File bytes -> SHA-512 digest -> RSA-PSS signature (works on old and new APIs)."""
    def __init__(self, key):
        self.key = key
        self.legacy = hasattr(key, "signer")
        if self.legacy:
            self.context = key.signer(pss(), hashes.SHA512())
        else:
            self.context = hashes.Hash(hashes.SHA512(), backend=default_backend())

    def update(self, data):
        self.context.update(data)

    def finalize(self):
        if self.legacy:
            return self.context.finalize()
        from cryptography.hazmat.primitives.asymmetric import utils
        # sign the already-computed SHA-512 digest with the CLIENT private key
        return self.key.sign(self.context.finalize(), pss(), utils.Prehashed(hashes.SHA512()))


def rsa_sign(key, data):
    signer = FileSigner(key)
    signer.update(data)
    return signer.finalize()


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def public_der(key):
    return key.public_bytes(serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def key_fingerprint(key):
    return hashlib.sha256(public_der(key)).hexdigest()


def load_public(pem):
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


# ------------------------------------------------------- AES-256-GCM messages
def make_nonce(direction, sequence):
    return direction + struct.pack("!Q", sequence)


def encrypt_packet(key, direction, sequence, plaintext):
    nonce = make_nonce(direction, sequence)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend()).encryptor()
    encryptor.authenticate_additional_data(AAD + nonce)
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return nonce + ciphertext + encryptor.tag


def decrypt_packet(key, direction, sequence, packet):
    nonce = make_nonce(direction, sequence)
    if len(packet) < 29 or packet[:12] != nonce:
        raise ValueError("Invalid nonce or out-of-order message.")
    decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, packet[-16:]),
                       backend=default_backend()).decryptor()
    decryptor.authenticate_additional_data(AAD + nonce)
    return decryptor.update(packet[12:-16]) + decryptor.finalize()


def read_verdict(frame, session_key, sequence):
    """A reply is plaintext JSON before the session key exists, encrypted after."""
    if frame[:1] == b"{":
        reply = parse_json(frame)
        raise ServerRejected(reply.get("message", "Rejected."))
    return decrypt_packet(session_key, b"S2C!", sequence, frame)


# ------------------------------------------------------------ the upload
def upload(server_ip, port, file_path, client_id, key_dir, server_key_path, attack=None):
    if not os.path.isfile(file_path):
        raise ValueError("File not found: " + file_path)
    client_private, created = load_own_private_key("client", key_dir)
    client_public = client_private.public_key()
    pinned_server_key = None
    if os.path.isfile(server_key_path):
        with open(server_key_path, "rb") as source:
            pinned_server_key = load_public(source.read())
    name = os.path.basename(file_path)

    # Step 3 (part 1): File -> SHA-512 -> digest -> sign with CLIENT private key
    digest = hashlib.sha512()
    signer = FileSigner(client_private)
    size = 0
    with open(file_path, "rb") as source:        # "rb" = binary, works for ANY file type
        for chunk in iter(lambda: source.read(BLOCK_SIZE), b""):
            digest.update(chunk)
            signer.update(chunk)
            size += len(chunk)
    file_sha512 = digest.hexdigest()
    signature = signer.finalize()
    if attack and size == 0:
        raise ValueError("Use a non-empty file for --demo-attack.")
    print("[CLIENT] File '{}' ({} bytes)".format(name, size))
    print("[CLIENT] BEFORE SENDING file SHA-512: " + file_sha512)
    print("[CLIENT] Signed SHA-512 digest with client private key (RSA-PSS).")

    with socket.create_connection((server_ip, port), timeout=120) as connection:
        print("[CLIENT {}:{} -> SERVER {}:{}] Connected.".format(
            *(connection.getsockname()[:2] + connection.getpeername()[:2])))

        # Step 1 + 4: identify ourselves and offer our public key (never the private one)
        send_frame(connection, json_bytes({
            "type": "CLIENT_HELLO", "version": 1, "client_id": client_id,
            "pem": public_pem(client_public).decode("ascii"),
        }))
        reply_frame = receive_frame(connection)
        reply = parse_json(reply_frame)
        if reply.get("type") == "REJECTED":
            raise ServerRejected(reply.get("message"))
        if reply.get("type") != "SERVER_HELLO":
            raise ValueError("Unexpected server reply.")

        # Step 1: server public key received AUTOMATICALLY over the network
        server_key = load_public(reply["pem"].encode("ascii"))
        print("[CLIENT] Received server public key automatically (SHA-256 {}).".format(
            key_fingerprint(server_key)))
        if pinned_server_key is None:
            print("[CLIENT] First connection: trusting this server key (trust on first use).")
        elif key_fingerprint(server_key) != key_fingerprint(pinned_server_key):
            raise ValueError("SERVER KEY HAS CHANGED since the first connection - possible "
                             "man-in-the-middle. Aborting before sending anything.")
        else:
            print("[CLIENT] Server key matches the key pinned on first use.")
        challenge = unb64(reply["challenge"])
        if len(challenge) != 32:
            raise ValueError("Invalid challenge.")

        # Step 2: fresh AES-256 key, protected with the SERVER's RSA public key
        session_key = os.urandom(32)
        wrapped = server_key.encrypt(session_key, oaep())
        # Step 4: prove we hold our private key by signing the server's fresh challenge
        proof = rsa_sign(client_private, b"AUTH1" + challenge + wrapped +
                         public_der(client_public) + public_der(server_key))
        send_frame(connection, json_bytes({
            "type": "SESSION_KEY", "wrapped_key": b64(wrapped), "auth_signature": b64(proof),
        }))
        print("[CLIENT] Fresh AES-256 key sent wrapped with server RSA key (never in plaintext).")

        welcome = read_verdict(receive_frame(connection), session_key, 0)
        if welcome[:1] == b"R":
            raise ServerRejected(parse_json(welcome[1:])["message"])
        if welcome[:1] != b"K":
            raise ValueError("Unexpected server message.")
        print("[SERVER] " + parse_json(welcome[1:])["message"])
        # The server could only send that encrypted reply if its private key unwrapped
        # our AES key, so it really owns this public key -> now safe to pin it.
        if pinned_server_key is None:
            os.makedirs(os.path.dirname(server_key_path), exist_ok=True)
            with open(server_key_path, "wb") as target:
                target.write(public_pem(server_key))
            print("[CLIENT] Server key saved and pinned at " + server_key_path)

        # Encrypted metadata, chunks, then the signature
        started = time.time()
        sequence = 0
        claimed = file_sha512 if attack != "wrong-hash" else "0" * 128
        if attack == "modify-file":
            # DEMO ONLY: an attacker changes the file AND recomputes a matching SHA-512.
            # The hash check passes, but they can't re-sign without our private key.
            forged = hashlib.sha512()
            with open(file_path, "rb") as source:
                first = True
                for chunk in iter(lambda: source.read(BLOCK_SIZE), b""):
                    if first:
                        chunk = bytes([chunk[0] ^ 0x01]) + chunk[1:]
                        first = False
                    forged.update(chunk)
            claimed = forged.hexdigest()
            print("[DEMO] Modified the file's first byte and sent a recomputed SHA-512.")
        send_frame(connection, encrypt_packet(session_key, b"C2S!", sequence, b"M" + json_bytes({
            "filename": name, "size": size, "sha512": claimed})))
        sequence += 1
        check = hashlib.sha512()
        chunks = 0
        try:
            with open(file_path, "rb") as source:
                for chunk in iter(lambda: source.read(BLOCK_SIZE), b""):
                    check.update(chunk)
                    if attack == "modify-file" and chunks == 0:
                        chunk = bytes([chunk[0] ^ 0x01]) + chunk[1:]
                    packet = encrypt_packet(session_key, b"C2S!", sequence, b"D" + chunk)
                    if attack == "tamper-data" and chunks == 0:
                        # DEMO ONLY: flip one ciphertext byte "in transit"
                        packet = packet[:20] + bytes([packet[20] ^ 0x01]) + packet[21:]
                        print("[DEMO] Flipped one byte of the first encrypted chunk.")
                    send_frame(connection, packet)
                    sequence += 1
                    chunks += 1
            if check.hexdigest() != file_sha512:
                raise ValueError("File changed while it was being sent.")
            sent_signature = signature
            if attack == "tamper-signature":
                sent_signature = bytes([signature[0] ^ 0x01]) + signature[1:]
                print("[DEMO] Flipped one byte of the digital signature.")
            send_frame(connection, encrypt_packet(session_key, b"C2S!", sequence, b"F" + json_bytes({
                "chunks": chunks, "signature": b64(sent_signature)})))
        except OSError:
            pass   # the server may have rejected early; read its verdict below
        elapsed = max(time.time() - started, 1e-6)

        verdict = read_verdict(receive_frame(connection), session_key, 1)
        result = parse_json(verdict[1:])
        if verdict[:1] == b"R":
            raise ServerRejected(result["message"])
        if verdict[:1] != b"A":
            raise ValueError("Unexpected server verdict.")
        print("[SERVER] ACCEPTED - stored as " + result["stored_as"])
        print("[SERVER] Server-side SHA-512: " + result["sha512"])
        print("[CLIENT] SHA-512 match: {}".format(result["sha512"] == file_sha512))
        print("[CLIENT] {} chunks, {:.4f} s, {:.2f} Mbit/s".format(
            chunks, elapsed, size * 8 / elapsed / 1e6))
        return result


def main():
    parser = argparse.ArgumentParser(description="SRS secure upload client")
    parser.add_argument("--server", default=None, help="server IP, e.g. 192.168.103.100")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--file", default=None, help="any file type to upload")
    parser.add_argument("--client-id", default="client", help="ID registered on the server")
    parser.add_argument("--key-dir", default=KEY_DIR)
    parser.add_argument("--server-key", default=TRUSTED_SERVER_KEY,
                        help="where the server key is pinned after the first connection")
    parser.add_argument("--demo-attack", choices=ATTACKS, default=None,
                        help="deliberately break one thing to show the server rejects it")
    args = parser.parse_args()
    server_ip = args.server or input("Server IP: ").strip()
    file_path = args.file or input("File to upload: ").strip()
    try:
        upload(server_ip, args.port, file_path, args.client_id, args.key_dir,
               args.server_key, args.demo_attack)
    except ServerRejected as error:
        parser.exit(2, "[SERVER] REJECTED: {}\n".format(error))
    except (OSError, ValueError, TypeError, KeyError, InvalidTag) as error:
        parser.exit(1, "[CLIENT] Upload failed: {}: {}\n".format(type(error).__name__, error))


if __name__ == "__main__":
    main()
