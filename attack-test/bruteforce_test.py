"""Activity 3 test tool: simulate a brute-force attack on YOUR OWN SRS server.

Use it to show the server BEFORE (server.py --no-guard) and AFTER (normal) the
brute-force protection. Only run it against the lab server you control.

Modes:
  enumerate    guess client IDs (admin, root, pc1 ...) to find which ones exist
  impersonate  keep claiming to be 'client' with an attacker's own RSA key
  probe        open and drop connections without finishing the handshake

Examples:
  python bruteforce_test.py --server 192.168.103.100 --mode enumerate
  python bruteforce_test.py --server 127.0.0.1 --mode impersonate --attempts 40
  python bruteforce_test.py --server 127.0.0.1 --source-ip 127.0.0.2   (Linux: act as another IP)
"""
import argparse
import json
import socket
import struct
import time

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

GUESSES = ["admin", "root", "test", "user", "guest", "srs", "server", "pc1", "pc2", "pc3",
           "cyber", "forensic", "network", "client1", "client2", "backup", "client"]


def receive_exact(connection, count):
    data = bytearray()
    while len(data) < count:
        block = connection.recv(count - len(data))
        if not block:
            raise ConnectionError("closed")
        data.extend(block)
    return bytes(data)


def send_frame(connection, payload):
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def receive_frame(connection):
    return receive_exact(connection, struct.unpack("!I", receive_exact(connection, 4))[0])


def one_attempt(server, port, source_ip, client_id, pem, mode):
    """Returns (category, server message). Categories:
    'reached-checks' = the server spent work checking us; 'blocked' = turned away by the guard."""
    connection = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connection.settimeout(10)
    try:
        if source_ip:
            connection.bind((source_ip, 0))
        connection.connect((server, port))
        if mode == "probe":
            connection.settimeout(0.5)
            try:
                frame = receive_frame(connection)          # a blocked IP is told straight away
                return "blocked", json.loads(frame.decode("utf-8")).get("message", "")
            except (socket.timeout, ConnectionError):
                return "reached-checks", "connected, then dropped without a handshake"
        send_frame(connection, json.dumps({"type": "CLIENT_HELLO", "version": 1,
                                           "client_id": client_id, "pem": pem}).encode("utf-8"))
        reply = json.loads(receive_frame(connection).decode("utf-8"))
        message = reply.get("message", reply.get("type", ""))
        if "Too many" in message:
            return "blocked", message
        if reply.get("type") == "SERVER_HELLO":
            return "reached-checks", "server sent a challenge (needs the private key to go further)"
        return "reached-checks", message
    except OSError as error:
        return "error", str(error)
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description="Brute-force simulator for the SRS (lab use only)")
    parser.add_argument("--server", required=True)
    parser.add_argument("--port", type=int, default=7878)
    parser.add_argument("--mode", choices=("enumerate", "impersonate", "probe"), default="enumerate")
    parser.add_argument("--attempts", type=int, default=30)
    parser.add_argument("--delay", type=float, default=0.0, help="seconds between attempts")
    parser.add_argument("--source-ip", default=None, help="local address to attack from")
    args = parser.parse_args()

    attacker_key = rsa.generate_private_key(65537, 2048, default_backend())
    pem = attacker_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")

    print("Attacking {}:{} in '{}' mode, {} attempts{}".format(
        args.server, args.port, args.mode, args.attempts,
        " from " + args.source_ip if args.source_ip else ""))
    counts = {"reached-checks": 0, "blocked": 0, "error": 0}
    first_blocked = None
    found_ids = []
    started = time.time()
    for number in range(1, args.attempts + 1):
        if args.mode == "enumerate":
            client_id = GUESSES[(number - 1) % len(GUESSES)]
        else:
            client_id = "client"
        category, message = one_attempt(args.server, args.port, args.source_ip,
                                        client_id, pem, args.mode)
        counts[category] += 1
        if category == "blocked" and first_blocked is None:
            first_blocked = number
        if args.mode == "enumerate" and "does not match the key registered" in message:
            if client_id not in found_ids:
                found_ids.append(client_id)
        print("#{:<3} id={:<9} {:<15} {}".format(number, client_id if args.mode != "probe" else "-",
                                                 category.upper(), message[:80]))
        if args.delay:
            time.sleep(args.delay)
    elapsed = max(time.time() - started, 1e-6)

    print("\n=== SUMMARY ===")
    print("Attempts made:                       {}".format(args.attempts))
    print("Reached the server's security checks: {}".format(counts["reached-checks"]))
    print("Turned away by brute-force guard:     {}".format(counts["blocked"]))
    print("Connection errors:                    {}".format(counts["error"]))
    print("First blocked at attempt:             {}".format(first_blocked or "never (no protection?)"))
    print("Time taken: {:.2f} s  ({:.1f} attempts/s)".format(elapsed, args.attempts / elapsed))
    if args.mode == "enumerate":
        print("Existing client IDs discovered:       {}".format(", ".join(found_ids) or "none"))


if __name__ == "__main__":
    main()
