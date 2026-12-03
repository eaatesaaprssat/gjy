import hashlib
import os
from Crypto.Cipher import AES

key = os.urandom(32)
nonce = os.urandom(12)
cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
ciphertext, tag = cipher.encrypt_and_digest(b"important data")
digest = hashlib.sha256(b"important data").digest()
