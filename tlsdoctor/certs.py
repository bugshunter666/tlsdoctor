"""Minimal certificate reader for chain display.

Only what a TLS diagnosis needs: names, validity dates, self-signed check and
the SHA-256 fingerprint. DER is parsed directly so there are no dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Tuple

PEM_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)

OID_CN = "2.5.4.3"
OID_O = "2.5.4.10"

TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_OID = 0x06
TAG_UTCTIME = 0x17
TAG_GENTIME = 0x18
TAG_VERSION = 0xA0


class CertError(ValueError):
    pass


def _tlv(data: bytes, i: int) -> Tuple[int, bytes, int]:
    if i + 2 > len(data):
        raise CertError("truncated")
    tag = data[i]
    length = data[i + 1]
    i += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or i + n > len(data):
            raise CertError("bad length")
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    end = i + length
    if end > len(data):
        raise CertError("truncated value")
    return tag, data[i:end], end


def _children(data: bytes) -> List[Tuple[int, bytes]]:
    out, i = [], 0
    while i < len(data):
        tag, value, i = _tlv(data, i)
        out.append((tag, value))
    return out


def _oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [str(raw[0] // 40), str(raw[0] % 40)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _text(tag: int, raw: bytes) -> str:
    if tag == 0x1E:
        return raw.decode("utf-16-be", "replace")
    return raw.decode("utf-8", "replace")


def _name(raw: bytes) -> dict:
    out = {}
    for tag, rdn in _children(raw):
        if tag not in (TAG_SET, TAG_SEQUENCE):
            continue
        for atag, attr in _children(rdn):
            if atag != TAG_SEQUENCE:
                continue
            items = _children(attr)
            if len(items) < 2 or items[0][0] != TAG_OID:
                continue
            key = {OID_CN: "CN", OID_O: "O"}.get(_oid(items[0][1]))
            if key and key not in out:
                out[key] = _text(items[1][0], items[1][1])
    return out


def _when(tag: int, raw: bytes) -> Optional[datetime]:
    text = raw.decode("ascii", "replace").strip()
    try:
        if tag == TAG_UTCTIME:
            dt = datetime.strptime(text, "%y%m%d%H%M%SZ")
        elif tag == TAG_GENTIME:
            dt = datetime.strptime(text, "%Y%m%d%H%M%SZ")
        else:
            return None
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc)


@dataclass
class CertInfo:
    sha256: str
    cn: str
    org: str
    issuer_cn: str
    issuer_org: str
    not_before: Optional[datetime]
    not_after: Optional[datetime]
    der: bytes

    @property
    def label(self) -> str:
        return self.cn or self.org or "(no name)"

    @property
    def issuer_label(self) -> str:
        return self.issuer_cn or self.issuer_org or "(no issuer)"

    @property
    def self_signed(self) -> bool:
        return self.cn == self.issuer_cn and self.org == self.issuer_org

    def expired(self, now: Optional[datetime] = None) -> bool:
        return self.not_after is not None and self.not_after < (now or datetime.now(timezone.utc))

    def not_yet_valid(self, now: Optional[datetime] = None) -> bool:
        return self.not_before is not None and self.not_before > (now or datetime.now(timezone.utc))


def parse_der(der: bytes) -> CertInfo:
    tag, body, _ = _tlv(der, 0)
    if tag != TAG_SEQUENCE:
        raise CertError("not a certificate")
    parts = _children(body)
    if not parts or parts[0][0] != TAG_SEQUENCE:
        raise CertError("bad tbsCertificate")
    fields = _children(parts[0][1])
    if fields and fields[0][0] == TAG_VERSION:
        fields = fields[1:]
    if len(fields) < 5:
        raise CertError("short tbsCertificate")
    issuer = _name(fields[2][1])
    validity = _children(fields[3][1])
    subject = _name(fields[4][1])
    not_before = _when(validity[0][0], validity[0][1]) if len(validity) >= 2 else None
    not_after = _when(validity[1][0], validity[1][1]) if len(validity) >= 2 else None
    return CertInfo(
        sha256=hashlib.sha256(der).hexdigest(),
        cn=subject.get("CN", ""),
        org=subject.get("O", ""),
        issuer_cn=issuer.get("CN", ""),
        issuer_org=issuer.get("O", ""),
        not_before=not_before,
        not_after=not_after,
        der=der,
    )


def parse_pem(data: bytes) -> List[CertInfo]:
    certs = []
    for match in PEM_BLOCK.finditer(data):
        try:
            der = base64.b64decode(re.sub(rb"\s+", b"", match.group(1)))
            certs.append(parse_der(der))
        except (CertError, ValueError):
            continue
    return certs
