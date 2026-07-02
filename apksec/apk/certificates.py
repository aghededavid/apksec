from __future__ import annotations

import zipfile
from pathlib import Path

from apksec.models.scan import CertificateInfo
from apksec.utils.hash import sha256_text


CERT_SUFFIXES = (".RSA", ".DSA", ".EC")


def extract_certificate_info(apk_path: Path) -> list[CertificateInfo]:
    infos: list[CertificateInfo] = []
    with zipfile.ZipFile(apk_path) as archive:
        cert_names = [
            name for name in archive.namelist() if name.upper().startswith("META-INF/")
            and name.upper().endswith(CERT_SUFFIXES)
        ]
        for name in cert_names:
            data = archive.read(name)
            info = CertificateInfo(file_name=name, sha256=sha256_text(data.hex()))
            info.warnings.append("Certificate container found; install cryptography for parsing")
            parsed = _parse_pkcs7(name, data)
            infos.extend(parsed or [info])
    return infos


def _parse_pkcs7(name: str, data: bytes) -> list[CertificateInfo]:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.serialization import pkcs7

        certificates = pkcs7.load_der_pkcs7_certificates(data)
        results: list[CertificateInfo] = []
        for cert in certificates:
            signature_hash = cert.signature_hash_algorithm
            if signature_hash is None:
                signature_algorithm = ""
            elif isinstance(signature_hash, hashes.HashAlgorithm):
                signature_algorithm = signature_hash.name
            else:
                signature_algorithm = str(signature_hash)
            der = cert.public_bytes(serialization.Encoding.DER)
            digest = hashes.Hash(hashes.SHA256())
            digest.update(der)
            results.append(
                CertificateInfo(
                    file_name=name,
                    subject=cert.subject.rfc4514_string(),
                    issuer=cert.issuer.rfc4514_string(),
                    serial_number=str(cert.serial_number),
                    not_before=cert.not_valid_before_utc.isoformat(),
                    not_after=cert.not_valid_after_utc.isoformat(),
                    signature_algorithm=signature_algorithm,
                    sha256=digest.finalize().hex(),
                )
            )
        return results
    except Exception:
        return []

