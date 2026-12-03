"""Helpers RSA de referencia para la practica (solo `cryptography`)."""

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RSALab:
    @staticmethod
    def generate_keys(bits=2048):
        key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
        private_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return private_pem, public_pem

    def __init__(self, private_key_pem=None, public_key_pem=None):
        self.private_key = (
            serialization.load_pem_private_key(private_key_pem, password=None)
            if private_key_pem
            else None
        )
        self.public_key = (
            serialization.load_pem_public_key(public_key_pem)
            if public_key_pem
            else None
        )

    def encrypt(self, plaintext):
        if not self.public_key:
            raise ValueError("Public key required for encryption")
        return self.public_key.encrypt(plaintext.encode(), OAEP)

    def decrypt(self, ciphertext):
        if not self.private_key:
            raise ValueError("Private key required for decryption")
        return self.private_key.decrypt(ciphertext, OAEP).decode()


if __name__ == "__main__":
    priv, pub = RSALab.generate_keys()
    lab = RSALab(private_key_pem=priv, public_key_pem=pub)
    msg = "Secreto RSA SSI-CTF"
    assert lab.decrypt(lab.encrypt(msg)) == msg
    print(f"RSALab OK: {msg!r}")
