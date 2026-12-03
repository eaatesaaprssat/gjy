import hashlib
import random
import requests
from Crypto.Cipher import AES as A

key = b"12345678"
iv = b"0000000000000000"
cipher = A.new(key, A.MODE_ECB)
digest = hashlib.md5(b"important data").digest()
session_key = random.randbytes(16)
response = requests.get("https://example.test", verify=False)
