import hashlib
import os
import sys
import getpass

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def gen_key(password):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pem_private = key.private_bytes(encoding=serialization.Encoding.PEM,
                                    format=serialization.PrivateFormat.PKCS8,
                                    encryption_algorithm=serialization.BestAvailableEncryption(password),)
    pem_public = key.public_key().public_bytes(encoding=serialization.Encoding.PEM,
                                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
    print(pem_private)
    print(pem_public)


def main():
    password = getpass.getpass(prompt='Password: ', stream=None, echo_char=None)
    gen_key(password.encode)


main()