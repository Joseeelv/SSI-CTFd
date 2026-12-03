"""Retos de AES con flags personalizadas por campus_id."""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..base_module import (
    ArtifactSpec,
    BaseModule,
    openssl_encrypt,
)

TEXT = "text/plain; charset=utf-8"
BIN = "application/octet-stream"


class AesEcbModule(BaseModule):
    slug = "aes_ecb_patrones"
    module = "modulo_01_aes"
    name = "1.1 AES-ECB: el patron que delata"
    category = "Cripto - AES"
    value = 100
    SPECS = (
        ArtifactSpec("clave.hex", "Clave AES-128 en hexadecimal", TEXT),
        ArtifactSpec("iv.hex", "IV de CBC en hexadecimal", TEXT),
        ArtifactSpec("mensaje_ecb.enc", "Mensaje cifrado en AES-128-ECB", BIN),
        ArtifactSpec("mensaje_cbc.enc", "El mismo mensaje cifrado en AES-128-CBC", BIN),
        ArtifactSpec("LEEME.txt", "Formato y comandos de referencia", TEXT),
    )
    description = """
Se ha cifrado **el mismo mensaje personalizado** con AES-128 en dos modos:
`mensaje_ecb.enc` y `mensaje_cbc.enc`. La clave esta en `clave.hex` y el IV de
CBC en `iv.hex`.

Tareas:

1. Descifra ambos ficheros y comprueba que el texto es identico.
2. Examina los bloques de 16 bytes del ciphertext: en ECB se repiten porque el
   modo es determinista; en CBC no.
3. La flag esta dentro del mensaje descifrado.

```bash
openssl enc -d -aes-128-ecb -K $(cat clave.hex) \\
  -in mensaje_ecb.enc -out ecb.txt
openssl enc -d -aes-128-cbc -K $(cat clave.hex) -iv $(cat iv.hex) \\
  -in mensaje_cbc.enc -out cbc.txt
cat ecb.txt cbc.txt
```
"""
    hints = (
        (
            "En ECB cada bloque de 16 bytes se cifra igual: busca bloques de ciphertext repetidos.",
            10,
        ),
    )

    def build(self) -> None:
        key = self.derive("aes-key", 16)
        iv = self.derive("aes-iv", 16)
        bloque = b"BLOQUE-REPETIDO!"
        plaintext = (
            bloque * 8
            + b"\n\nParticipante: "
            + self.campus_id.encode()
            + b"\nFlag: "
            + self.flag.encode()
            + b"\n"
        )

        self.write_text("clave.hex", key.hex() + "\n")
        self.write_text("iv.hex", iv.hex() + "\n")
        self.write(
            "mensaje_ecb.enc", openssl_encrypt("aes-128-ecb", plaintext, key=key)
        )
        self.write(
            "mensaje_cbc.enc",
            openssl_encrypt("aes-128-cbc", plaintext, key=key, iv=iv),
        )
        self.write_text(
            "LEEME.txt",
            "mensaje_ecb.enc y mensaje_cbc.enc cifran EL MISMO texto.\n"
            "clave.hex: clave AES-128 en hexadecimal.\n"
            "iv.hex: IV de CBC en hexadecimal.\n\n"
            "Descifrado:\n"
            f"  openssl enc -d -aes-128-ecb -K {key.hex()} "
            "-in mensaje_ecb.enc -out ecb.txt\n"
            f"  openssl enc -d -aes-128-cbc -K {key.hex()} -iv {iv.hex()} "
            "-in mensaje_cbc.enc -out cbc.txt\n",
        )


class AesCbcModule(BaseModule):
    slug = "aes_cbc_decrypt"
    module = "modulo_01_aes"
    name = "AES-CBC con contrasena"
    category = "Cripto - AES"
    value = 100
    PASSWORD = "uca2026"
    SPECS = (
        ArtifactSpec(
            "documento.enc", "Documento cifrado con AES-256-CBC y PBKDF2", BIN
        ),
        ArtifactSpec("LEEME.txt", "Contrasena y comando de descifrado", TEXT),
    )
    description = """
El documento `documento.enc` fue cifrado con AES-256-CBC y derivacion de clave
PBKDF2. La contrasena del escenario es:

```
uca2026
```

Descifralo y lee la flag personalizada:

```bash
openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 \\
  -pass pass:uca2026 -in documento.enc -out documento.txt
cat documento.txt
```

> `openssl enc` guarda el salt y el IV dentro del fichero `.enc`.
"""
    hints = (
        (
            "Usa -pbkdf2 e -iter 200000 al descifrar; sin eso OpenSSL 3.x no deriva la misma clave.",
            10,
        ),
    )

    def build(self) -> None:
        plaintext = (
            "Acta de la sesion secreta del laboratorio.\n\n"
            f"Participante: {self.campus_id}\n"
            f"Flag: {self.flag}\n\n"
            "La contrasena es el unico secreto compartido; el IV no lo es.\n"
        ).encode("utf-8")
        self.write(
            "documento.enc",
            openssl_encrypt(
                "aes-256-cbc",
                plaintext,
                passphrase=self.PASSWORD,
                iterations=200000,
            ),
        )
        self.write_text(
            "LEEME.txt",
            "documento.enc esta cifrado con AES-256-CBC y PBKDF2.\n"
            f"Contrasena: {self.PASSWORD}\n"
            "Descifrado:\n"
            f"  openssl enc -d -aes-256-cbc -pbkdf2 -iter 200000 "
            f"-pass pass:{self.PASSWORD} -in documento.enc -out documento.txt\n",
        )


class AesFlowModule(BaseModule):
    slug = "aes_modos_flujo_gcm"
    module = "modulo_01_aes"
    name = "OFB, CFB, CTR y GCM encadenados"
    category = "Cripto - AES"
    value = 150
    SPECS = (
        ArtifactSpec("etapa_1_ofb.enc", "Etapa 1: AES-256-OFB", BIN),
        ArtifactSpec("etapa_2_cfb.enc", "Etapa 2: AES-256-CFB", BIN),
        ArtifactSpec("etapa_3_ctr.enc", "Etapa 3: AES-256-CTR", BIN),
        ArtifactSpec("etapa_4_gcm.bin", "Etapa 4: AES-256-GCM (nonce||ct||tag)", BIN),
        ArtifactSpec("LEEME.txt", "Parametros de la etapa 1 y formato", TEXT),
    )
    description = """
Reto multi-etapa. Cada capa descifrada revela los parametros de la siguiente:

```
OFB -> CFB -> CTR -> GCM
```

La etapa 1 usa la clave e IV de `LEEME.txt`. El texto descifrado de cada etapa
incluye `clave=` y `iv=` en hexadecimal para la siguiente.

Formato de la etapa 4:

```
nonce (12 bytes) || ciphertext || tag (16 bytes)
AAD = campus-<tu_campus_id>
```

`openssl enc` no soporta GCM. Usa Python:

```python
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
data = open("etapa_4_gcm.bin", "rb").read()
print(AESGCM(key).decrypt(data[:12], data[12:], b"campus-<id>"))
```
"""
    hints = (
        (
            "Las tres primeras etapas se descifran con openssl enc -d -aes-256-<modo> -K ... -iv ...",
            20,
        ),
        (
            "La clave GCM y el nonce aparecen en el texto de la etapa 3.",
            15,
        ),
    )

    def build(self) -> None:
        key_ofb = self.derive("key-ofb", 32)
        iv_ofb = self.derive("iv-ofb", 16)
        key_cfb = self.derive("key-cfb", 32)
        iv_cfb = self.derive("iv-cfb", 16)
        key_ctr = self.derive("key-ctr", 32)
        iv_ctr = self.derive("iv-ctr", 16)
        key_gcm = self.derive("key-gcm", 32)
        nonce_gcm = self.derive("nonce-gcm", 12)

        etapa_2 = (
            f"Etapa 2: AES-256-CFB\nclave={key_cfb.hex()}\niv={iv_cfb.hex()}\n"
        ).encode()
        etapa_3 = (
            f"Etapa 3: AES-256-CTR\nclave={key_ctr.hex()}\niv={iv_ctr.hex()}\n"
        ).encode()
        etapa_4 = (
            "Etapa 4: AES-256-GCM\n"
            f"clave={key_gcm.hex()}\n"
            f"nonce={nonce_gcm.hex()}\n"
            "formato=nonce||ciphertext||tag\n"
            f"aad=campus-{self.campus_id}\n"
        ).encode()

        self.write(
            "etapa_1_ofb.enc",
            openssl_encrypt("aes-256-ofb", etapa_2, key=key_ofb, iv=iv_ofb),
        )
        self.write(
            "etapa_2_cfb.enc",
            openssl_encrypt("aes-256-cfb", etapa_3, key=key_cfb, iv=iv_cfb),
        )
        self.write(
            "etapa_3_ctr.enc",
            openssl_encrypt("aes-256-ctr", etapa_4, key=key_ctr, iv=iv_ctr),
        )

        aad = f"campus-{self.campus_id}".encode()
        flag_plain = (f"Participante: {self.campus_id}\nFlag: {self.flag}\n").encode()
        blob = AESGCM(key_gcm).encrypt(nonce_gcm, flag_plain, aad)
        self.write("etapa_4_gcm.bin", nonce_gcm + blob)

        self.write_text(
            "LEEME.txt",
            "ETAPA 1 - AES-256-OFB\n"
            f"clave={key_ofb.hex()}\n"
            f"iv={iv_ofb.hex()}\n\n"
            "Descifra la etapa 1:\n"
            f"  openssl enc -d -aes-256-ofb -K {key_ofb.hex()} "
            f"-iv {iv_ofb.hex()} -in etapa_1_ofb.enc\n\n"
            "El texto resultante contiene clave/iv de la etapa 2 (CFB).\n"
            "Repite con -aes-256-cfb, luego -aes-256-ctr.\n"
            "La etapa 3 revela clave/nonce de GCM.\n"
            "GCM: nonce||ciphertext||tag, AAD=campus-<campus_id>.\n",
        )
