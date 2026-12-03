"""Deliberately unsafe examples used to verify the protocol-rule coverage."""

from Crypto.Cipher import DES
from Crypto.Hash import SHA1
from Crypto.Protocol.KDF import PBKDF2
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from gmssl import Sm9EncMasterKey, Zuc


DES.new(b"12345678", DES.MODE_ECB)
PBKDF2(b"password", b"salt", dkLen=16, count=1000, hmac_hash_module=SHA1)

PBKDF2HMAC(
    algorithm=hashes.SHA1(),
    length=16,
    salt=b"fixed",
    iterations=1000,
).derive(b"password")

rsa.generate_private_key(public_exponent=3, key_size=1024)
Cipher(algorithms.AES(b"A" * 16), modes.ECB())

master = Sm9EncMasterKey()
master.encrypt(b"key material", "Alice")

zuc = Zuc(b"short", b"fixed-iv")
zuc.update(b"message")
zuc.finish()
