import os
from gmssl import sm4


def configure(cipher, key):
    cipher.set_key(key, sm4.SM4_ENCRYPT)


def encrypt(cipher, data):
    return cipher.crypt_cbc(os.urandom(16), data)


def run(data):
    cipher = sm4.CryptSM4()
    configure(cipher, os.urandom(16))
    return encrypt(cipher, data)
