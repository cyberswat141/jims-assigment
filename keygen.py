import hashlib
import getpass
from pathlib import Path

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def gen_key():
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    
    return key
   
def save_private_key(key, path, password):
    pem_private = key.private_bytes(encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=serialization.BestAvailableEncryption(password),)

    if path.exists():
        print("private key already exist")
    else:
        path.write_bytes(pem_private)

def save_pub_key(key, path):
    pem_public = key.public_key().public_bytes(encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo)

    if path.exists():
        print("public key already exists")
    else:
        path.write_bytes(pem_public)
       
    

    

def main():
    base = Path(__file__).parent
    folder = base / "rsa_Keys"
    priv_path = folder / "priv.pem"
    pub_path = folder / "pub.pem"
    folder.mkdir(exist_ok=True)
    password = getpass.getpass(prompt='Password: ').encode()
    key = gen_key()
    save_private_key(key, priv_path, password)
    save_pub_key(key, pub_path)
   


main()