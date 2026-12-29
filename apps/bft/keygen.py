"""Creates Ed25519 keys:  keygen.py replicas 4 operators alice bob  -> JSON on stdout (contains private keys)."""
import json
import sys

from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def pair():
    key = Ed25519PrivateKey.generate()
    return {"private": key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()).hex(),
            "public": key.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw).hex()}


if __name__ == "__main__":
    n, operators = int(sys.argv[2]), sys.argv[4:]
    print(json.dumps({"replicas": {str(i): pair() for i in range(n)}, "operators": {o: pair() for o in operators}}))
