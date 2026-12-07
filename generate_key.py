"""
generate_key.py — Utility to generate a new 256-bit AES-256-GCM key or Post-Quantum Hybrid KEM keypair.
"""

import argparse
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from src.pqc import DEFAULT_PQ_SCHEME, SUPPORTED_PQ_SCHEMES, generate_pq_keypair


def main():
    parser = argparse.ArgumentParser(description="Generate encryption keys for Encrypted SQLite System")
    parser.add_argument("--pq", action="store_true", help="Generate a post-quantum hybrid KEM keypair")
    parser.add_argument(
        "--scheme",
        default=DEFAULT_PQ_SCHEME,
        choices=list(SUPPORTED_PQ_SCHEMES.keys()),
        help=f"Post-quantum KEM scheme (default: {DEFAULT_PQ_SCHEME})",
    )
    args = parser.parse_args()

    if args.pq:
        priv, pub = generate_pq_keypair(args.scheme)
        print("\n" + "=" * 60)
        print(f" [KEY] NEW POST-QUANTUM KEYPAIR GENERATED ({pub.scheme})")
        print("=" * 60)
        print(f" Fingerprint: {pub.fingerprint()}")
        print(f"\nPQ_PRIVATE_KEY={priv.to_string()}")
        print(f"PQ_PUBLIC_KEY={pub.to_string()}\n")
        print("Instructions:")
        print("1. Store PQ_PRIVATE_KEY in your .env or OS KeyManager (never share it).")
        print("2. Use PQ_PUBLIC_KEY for encrypt-only cloud backups and recovery slots.")
        print("=" * 60 + "\n")
        return

    raw_key_bytes = AESGCM.generate_key(bit_length=256)
    key = base64.urlsafe_b64encode(raw_key_bytes).decode("utf-8")
    print("\n" + "=" * 60)
    print(" [KEY] NEW AES-256-GCM ENCRYPTION KEY GENERATED")
    print("=" * 60)
    print(f"\nENCRYPTION_KEY={key}\n")
    print("Instructions:")
    print("1. Add this key to your .env or bot.env file: ENCRYPTION_KEY=<key>")
    print("2. Or save it in 'secret.key' in the project root.")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
