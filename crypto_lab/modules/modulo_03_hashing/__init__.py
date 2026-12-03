"""Reto de integridad con hashes y flags personalizadas."""

from __future__ import annotations

import hashlib
import zipfile

from ..base_module import ArtifactSpec, BaseModule

TEXT = "text/plain; charset=utf-8"
ZIP = "application/zip"


class HashIntegridadModule(BaseModule):
    slug = "hash_integridad"
    module = "modulo_03_hashing"
    name = "Integridad: encuentra el documento autentico"
    category = "Cripto - Hashing"
    value = 100
    DOCS = 25
    SPECS = (
        ArtifactSpec("documentos.zip", "25 documentos candidatos", ZIP),
        ArtifactSpec("hashes.txt", "SHA-256 y MD5 del documento autentico", TEXT),
        ArtifactSpec("verificar.sh", "Script de comprobacion con sha256sum", TEXT),
        ArtifactSpec("LEEME.txt", "Instrucciones", TEXT),
    )
    description = """
Se entregan 25 documentos en `documentos.zip`. Solo uno coincide con el
SHA-256 y el MD5 de `hashes.txt`; ese documento contiene tu flag personalizada.

```bash
unzip documentos.zip
sha256sum documento_*.txt
# o
bash verificar.sh
grep SSI-CTF documento_XX.txt
```

Los demas documentos contienen variantes con cambios minimos: su hash cambia
por completo (efecto avalancha).
"""
    hints = (
        (
            "sha256sum documento_*.txt | grep $(awk '/SHA-256/{print $2}' hashes.txt)",
            10,
        ),
    )

    def build(self) -> None:
        real_index = 1 + (
            int.from_bytes(self.derive("real-index", 4), "big") % self.DOCS
        )
        real_bytes: bytes | None = None

        for index in range(1, self.DOCS + 1):
            if index == real_index:
                flag = self.flag
                estado = "autentico"
            else:
                fake = self.derive(f"fake-{index}", 8).hex()
                flag = f"SSI-CTF{{{fake}}}"
                estado = "copia de trabajo"

            text = (
                f"Documento oficial numero {index:02d}.\n"
                "Universidad de Cadiz - Practica 8 de Criptografia.\n"
                f"Participante: {self.campus_id}\n"
                f"Flag: {flag}\n"
                f"Estado: {estado}.\n"
            ).encode("utf-8")
            if index == real_index:
                real_bytes = text
            self.write(f"documentos/documento_{index:02d}.txt", text)

        assert real_bytes is not None
        sha256 = hashlib.sha256(real_bytes).hexdigest()
        md5 = hashlib.md5(real_bytes).hexdigest()

        with zipfile.ZipFile(
            self.path("documentos.zip"), "w", zipfile.ZIP_DEFLATED
        ) as zf:
            for index in range(1, self.DOCS + 1):
                name = f"documento_{index:02d}.txt"
                zf.write(self.path(f"documentos/{name}"), arcname=name)

        self.write_text(
            "hashes.txt",
            f"Documento autentico: uno de los 25\nSHA-256: {sha256}\nMD5:     {md5}\n",
        )
        self.write_text(
            "verificar.sh",
            "#!/usr/bin/env bash\n"
            "esperado=$(grep '^SHA-256:' hashes.txt | awk '{print $2}')\n"
            "for f in documento_*.txt; do\n"
            "  suma=$(sha256sum \"$f\" | awk '{print $1}')\n"
            '  if [ "$suma" = "$esperado" ]; then\n'
            '    echo "[MATCH] $f -> $suma"\n'
            "  fi\n"
            "done\n",
        )
        self.write_text(
            "LEEME.txt",
            "documentos.zip contiene 25 documentos.\n"
            "hashes.txt contiene SHA-256 y MD5 del unico documento autentico.\n"
            "Compara con sha256sum o ejecuta bash verificar.sh.\n",
        )
