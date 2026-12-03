"""Retos de RSA con flags personalizadas por campus_id."""

from __future__ import annotations

from ..base_module import (
    ArtifactSpec,
    BaseModule,
    build_bmp,
    generate_rsa_keypair,
    openssl_encrypt,
    rsa_oaep_encrypt,
    rsa_sign,
)

TEXT = "text/plain; charset=utf-8"
PEM = "application/x-pem-file"
BIN = "application/octet-stream"


class RsaConfidencialidadModule(BaseModule):
    slug = "rsa_confidencialidad"
    module = "modulo_02_rsa"
    name = "RSA-OAEP: confidencialidad"
    category = "Cripto - RSA"
    value = 100
    SPECS = (
        ArtifactSpec("public_key.pem", "Clave publica RSA-2048", PEM),
        ArtifactSpec("private_key.pem", "Clave privada RSA-2048 del escenario", PEM),
        ArtifactSpec("mensaje_cifrado.bin", "Flag cifrada con RSA-OAEP SHA-256", BIN),
        ArtifactSpec("LEEME.txt", "Parametros y comando de descifrado", TEXT),
    )
    description = """
`mensaje_cifrado.bin` se cifro con la clave publica RSA-2048 usando **OAEP
con SHA-256**. En este escenario dispones tambien de la clave privada.

Descifra y obten tu flag personalizada:

```bash
openssl pkeyutl -decrypt -inkey private_key.pem \\
  -in mensaje_cifrado.bin -out mensaje.txt \\
  -pkeyopt rsa_padding_mode:oaep \\
  -pkeyopt rsa_oaep_md:sha256 \\
  -pkeyopt rsa_mgf1_md:sha256
cat mensaje.txt
```

> Los parametros OAEP del descifrado deben coincidir con los del cifrado.
"""
    hints = (
        (
            "Sin los -pkeyopt de OAEP el descifrado falla aunque la clave sea correcta.",
            15,
        ),
    )

    def build(self) -> None:
        private_path = self.path("private_key.pem")
        public_path = self.path("public_key.pem")
        generate_rsa_keypair(private_path, public_path, bits=2048)

        plaintext = (
            f"Documento confidencial del participante {self.campus_id}.\n\n"
            f"Flag: {self.flag}\n"
        ).encode()
        self.write("mensaje_cifrado.bin", rsa_oaep_encrypt(public_path, plaintext))
        self.write_text(
            "LEEME.txt",
            "RSA-2048 con padding OAEP (SHA-256).\n"
            "Descifrado:\n"
            "  openssl pkeyutl -decrypt -inkey private_key.pem \\\n"
            "    -in mensaje_cifrado.bin -out mensaje.txt \\\n"
            "    -pkeyopt rsa_padding_mode:oaep \\\n"
            "    -pkeyopt rsa_oaep_md:sha256 \\\n"
            "    -pkeyopt rsa_mgf1_md:sha256\n",
        )


class RsaFirmaAutenticidadModule(BaseModule):
    slug = "rsa_firma_autenticidad"
    module = "modulo_02_rsa"
    name = "RSA: firma y autenticidad"
    category = "Cripto - RSA"
    value = 125
    CANDIDATES = 4
    REAL_INDEX = 3
    SPECS = (
        ArtifactSpec("public_key.pem", "Clave publica RSA-2048 autentica", PEM),
        ArtifactSpec("mensaje_1.txt", "Candidato 1", TEXT),
        ArtifactSpec("mensaje_2.txt", "Candidato 2", TEXT),
        ArtifactSpec("mensaje_3.txt", "Candidato 3", TEXT),
        ArtifactSpec("mensaje_4.txt", "Candidato 4", TEXT),
        ArtifactSpec("firma_1.bin", "Firma del candidato 1", BIN),
        ArtifactSpec("firma_2.bin", "Firma del candidato 2", BIN),
        ArtifactSpec("firma_3.bin", "Firma del candidato 3", BIN),
        ArtifactSpec("firma_4.bin", "Firma del candidato 4", BIN),
        ArtifactSpec("LEEME.txt", "Como verificar las firmas", TEXT),
    )
    description = """
Hay cuatro mensajes candidatos y cuatro firmas RSA-SHA256. Solo **uno** de los
mensajes fue firmado con la clave privada que corresponde a `public_key.pem`.
Los demas se firmaron con otra clave.

Verifica cada firma:

```bash
for i in 1 2 3 4; do
  echo "== mensaje_$i.txt =="
  openssl dgst -sha256 -verify public_key.pem \\
    -signature firma_$i.bin mensaje_$i.txt
done
```

El unico que devuelve `Verified OK` contiene tu flag personalizada.
"""
    hints = (
        (
            "Una firma valida solo para el documento exacto con el que se genero.",
            15,
        ),
    )

    def build(self) -> None:
        private_path = self.path("private_key_tmp.pem")
        public_path = self.path("public_key.pem")
        generate_rsa_keypair(private_path, public_path, bits=2048)

        with self.tempdir() as tmp:
            decoy_private = self.path("decoy_tmp.pem")
            decoy_public = self.path("decoy_public_tmp.pem")
            generate_rsa_keypair(decoy_private, decoy_public, bits=2048)

            for index in range(1, self.CANDIDATES + 1):
                if index == self.REAL_INDEX:
                    flag = self.flag
                    signer = private_path
                else:
                    fake = self.derive(f"fake-flag-{index}", 8).hex()
                    flag = f"SSI-CTF{{{fake}}}"
                    signer = decoy_private

                message = (
                    f"Entrega oficial {index}.\n"
                    f"Participante: {self.campus_id}\n"
                    f"Flag: {flag}\n"
                    "Estado: firmado por la direccion del laboratorio.\n"
                ).encode()
                self.write(f"mensaje_{index}.txt", message)
                self.write(f"firma_{index}.bin", rsa_sign(signer, message))

            decoy_private.unlink(missing_ok=True)
            decoy_public.unlink(missing_ok=True)
            private_path.unlink(missing_ok=True)

        self.write_text(
            "LEEME.txt",
            "Solo una firma corresponde a public_key.pem.\n"
            "Verificacion:\n"
            "  for i in 1 2 3 4; do\n"
            "    openssl dgst -sha256 -verify public_key.pem \\\n"
            "      -signature firma_$i.bin mensaje_$i.txt\n"
            "  done\n",
        )


class RsaHibridoModule(BaseModule):
    slug = "rsa_cifrado_hibrido"
    module = "modulo_02_rsa"
    name = "Cifrado hibrido RSA + AES"
    category = "Cripto - RSA"
    value = 175
    SPECS = (
        ArtifactSpec("key.bin.enc", "Clave AES-256 cifrada con RSA-OAEP", BIN),
        ArtifactSpec("archivo_secreto.enc", "Imagen BMP cifrada con AES-256-CBC", BIN),
        ArtifactSpec("iv.hex", "IV de AES en hexadecimal", TEXT),
        ArtifactSpec("public_key.pem", "Clave publica RSA-2048", PEM),
        ArtifactSpec("private_key.pem", "Clave privada RSA-2048 del escenario", PEM),
        ArtifactSpec("LEEME.txt", "Pasos de descifrado", TEXT),
    )
    description = """
Escenario realista: una imagen se cifro con **AES-256-CBC** y la clave AES se
protegio con **RSA-OAEP (SHA-256)**.

- `key.bin.enc` — clave AES-256 cifrada con RSA
- `archivo_secreto.enc` — imagen BMP cifrada con AES-256-CBC
- `iv.hex` — IV de AES
- `private_key.pem` — clave privada RSA

Pasos:

```bash
openssl pkeyutl -decrypt -inkey private_key.pem \\
  -in key.bin.enc -out key.bin \\
  -pkeyopt rsa_padding_mode:oaep \\
  -pkeyopt rsa_oaep_md:sha256 \\
  -pkeyopt rsa_mgf1_md:sha256

KEYHEX=$(xxd -p -c 256 key.bin)
openssl enc -d -aes-256-cbc -K "$KEYHEX" -iv $(cat iv.hex) \\
  -in archivo_secreto.enc -out imagen.bmp

strings imagen.bmp | grep SSI-CTF
```
"""
    hints = (
        (
            "xxd -p -c 256 key.bin genera el hexadecimal que espera -K.",
            20,
        ),
    )

    def build(self) -> None:
        private_path = self.path("private_key.pem")
        public_path = self.path("public_key.pem")
        generate_rsa_keypair(private_path, public_path, bits=2048)

        aes_key = self.derive("aes-key", 32)
        iv = self.derive("aes-iv", 16)
        bmp = build_bmp(self.flag)
        self.write(
            "archivo_secreto.enc",
            openssl_encrypt("aes-256-cbc", bmp, key=aes_key, iv=iv),
        )
        self.write_text("iv.hex", iv.hex() + "\n")
        self.write("key.bin.enc", rsa_oaep_encrypt(public_path, aes_key))
        self.write_text(
            "LEEME.txt",
            "Cifrado hibrido RSA-OAEP + AES-256-CBC.\n"
            "1. Descifra key.bin.enc con private_key.pem y OAEP SHA-256.\n"
            "2. Convierte key.bin a hex: xxd -p -c 256 key.bin\n"
            "3. Descifra archivo_secreto.enc con -aes-256-cbc -K <hex> "
            "-iv $(cat iv.hex)\n"
            "La flag esta dentro del BMP (al final del fichero).\n",
        )
