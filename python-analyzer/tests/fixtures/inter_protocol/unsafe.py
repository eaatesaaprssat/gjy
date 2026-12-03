from gmssl import sm4


def configure(cipher, key):
    cipher.set_key(key, sm4.SM4_ENCRYPT)


def encrypt(cipher, data):
    return cipher.crypt_cbc(b"fixed-iv-16byte", data)


def run(data):
    cipher = sm4.CryptSM4()
    encrypt(cipher, data)
    configure(cipher, b"0123456789abcdef")
