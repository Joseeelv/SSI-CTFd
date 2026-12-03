"""Helpers AES de referencia para la practica (solo `cryptography`)."""

from os import urandom

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def _pad(data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    return padder.update(data) + padder.finalize()


def _unpad(data: bytes) -> bytes:
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(data) + unpadder.finalize()


class AESLab:
    def __init__(self, key=None):
        self.key = key if key else urandom(16)

    def _cipher(self, mode):
        return Cipher(algorithms.AES(self.key), mode)

    def encrypt_ecb(self, plaintext):
        encryptor = self._cipher(modes.ECB()).encryptor()
        return encryptor.update(_pad(plaintext.encode())) + encryptor.finalize()

    def decrypt_ecb(self, ciphertext):
        decryptor = self._cipher(modes.ECB()).decryptor()
        return _unpad(decryptor.update(ciphertext) + decryptor.finalize()).decode()

    def encrypt_cbc(self, plaintext, iv=None):
        iv = iv if iv else urandom(16)
        encryptor = self._cipher(modes.CBC(iv)).encryptor()
        return iv, encryptor.update(_pad(plaintext.encode())) + encryptor.finalize()

    def decrypt_cbc(self, iv, ciphertext):
        decryptor = self._cipher(modes.CBC(iv)).decryptor()
        return _unpad(decryptor.update(ciphertext) + decryptor.finalize()).decode()

    def encrypt_cfb(self, plaintext, iv=None):
        iv = iv if iv else urandom(16)
        encryptor = self._cipher(modes.CFB(iv)).encryptor()
        return iv, encryptor.update(plaintext.encode()) + encryptor.finalize()

    def decrypt_cfb(self, iv, ciphertext):
        decryptor = self._cipher(modes.CFB(iv)).decryptor()
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode()

    def encrypt_ofb(self, plaintext, iv=None):
        iv = iv if iv else urandom(16)
        encryptor = self._cipher(modes.OFB(iv)).encryptor()
        return iv, encryptor.update(plaintext.encode()) + encryptor.finalize()

    def decrypt_ofb(self, iv, ciphertext):
        decryptor = self._cipher(modes.OFB(iv)).decryptor()
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode()

    def encrypt_ctr(self, plaintext, nonce=None):
        nonce = nonce if nonce else urandom(16)
        encryptor = self._cipher(modes.CTR(nonce)).encryptor()
        return nonce, encryptor.update(plaintext.encode()) + encryptor.finalize()

    def decrypt_ctr(self, nonce, ciphertext):
        decryptor = self._cipher(modes.CTR(nonce)).decryptor()
        return (decryptor.update(ciphertext) + decryptor.finalize()).decode()


if __name__ == "__main__":
    lab = AESLab()
    msg = "Hola SSI-CTF!"

    assert lab.decrypt_ecb(lab.encrypt_ecb(msg)) == msg
    for encrypt, decrypt in (
        (lab.encrypt_cbc, lab.decrypt_cbc),
        (lab.encrypt_cfb, lab.decrypt_cfb),
        (lab.encrypt_ofb, lab.decrypt_ofb),
        (lab.encrypt_ctr, lab.decrypt_ctr),
    ):
        iv, ct = encrypt(msg)
        assert decrypt(iv, ct) == msg
    print(f"AESLab OK: ECB/CBC/CFB/OFB/CTR -> {msg!r}")
