"""Probe a TLS endpoint, then explain the result in terms of this machine's stores."""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .certs import CertInfo, parse_pem

ENV_KEYS = [
    "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
]

SYSTEM_BUNDLES = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
]


@dataclass
class Attempt:
    name: str
    path: str
    ok: bool = False
    error: str = ""
    kind: str = ""
    version: str = ""
    cipher: str = ""


@dataclass
class Link:
    cert: CertInfo
    position: int
    problem: str = ""
    in_store: Optional[bool] = None


@dataclass
class Diagnosis:
    host: str
    port: int
    sni: str
    attempts: List[Attempt] = field(default_factory=list)
    chain: List[Link] = field(default_factory=list)
    chain_source: str = "none"
    verdict: str = ""
    cause: str = ""
    fix: List[str] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)


def classify(error: str) -> str:
    text = error.lower()
    if "unable to get local issuer" in text or "unable to verify the first" in text:
        return "missing-issuer"
    if "self-signed certificate" in text or "self signed certificate" in text:
        return "self-signed"
    if "expired" in text:
        return "expired"
    if "not yet valid" in text:
        return "not-yet-valid"
    if "hostname mismatch" in text or "doesn't match" in text or "does not match" in text:
        return "hostname"
    if "wrong version number" in text or "unknown protocol" in text or "no protocols available" in text:
        return "protocol"
    if "certificate verify failed" in text:
        return "untrusted"
    return "other"


def attempt(host: str, port: int, name: str, path: str, sni: Optional[str],
            timeout: float, extra_cafile: Optional[str] = None) -> Attempt:
    result = Attempt(name=name, path=path)
    try:
        ctx = ssl.create_default_context()
        if extra_cafile:
            ctx.load_verify_locations(cafile=extra_cafile)
    except (OSError, ssl.SSLError) as exc:
        result.error = f"cannot load store: {exc}"
        result.kind = "store-error"
        return result
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni or host) as tls:
                result.ok = True
                result.kind = "ok"
                result.version = tls.version() or ""
                cipher = tls.cipher()
                result.cipher = cipher[0] if cipher else ""
    except ssl.SSLCertVerificationError as exc:
        result.error = getattr(exc, "verify_message", "") or str(exc)
        result.kind = classify(result.error)
    except ssl.SSLError as exc:
        result.error = str(exc)
        result.kind = classify(result.error)
    except socket.timeout:
        result.error = f"timed out after {timeout:g}s"
        result.kind = "network"
    except ConnectionRefusedError:
        result.error = "connection refused"
        result.kind = "network"
    except OSError as exc:
        result.error = str(exc)
        result.kind = "network"
    return result


def openssl_chain(host: str, port: int, sni: str, timeout: float) -> Optional[List[CertInfo]]:
    cmd = [
        "openssl", "s_client", "-connect", f"{host}:{port}", "-servername", sni,
        "-showcerts", "-verify_quiet",
    ]
    try:
        proc = subprocess.run(cmd, input="", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=False, timeout=timeout)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    certs = parse_pem(proc.stdout or b"")
    return certs or None


def leaf_only(host: str, port: int, timeout: float) -> Optional[List[CertInfo]]:
    try:
        pem = ssl.get_server_certificate((host, port))
    except (OSError, ssl.SSLError):
        return None
    certs = parse_pem(pem.encode())
    return certs or None


def store_paths() -> List[Tuple[str, str]]:
    found: List[Tuple[str, str]] = []
    for path in SYSTEM_BUNDLES:
        if os.path.isfile(path):
            found.append(("system", path))
            break
    try:
        import certifi  # type: ignore
        found.append(("certifi", certifi.where()))
    except Exception:
        pass
    extra = os.environ.get("NODE_EXTRA_CA_CERTS")
    if extra and os.path.isfile(extra):
        found.append(("node-extra", extra))
    return found


def store_fingerprints() -> Dict[str, str]:
    """sha256 -> store name, for every certificate in every readable store."""
    index: Dict[str, str] = {}
    for name, path in store_paths():
        try:
            with open(path, "rb") as fh:
                for cert in parse_pem(fh.read()):
                    index.setdefault(cert.sha256, name)
        except OSError:
            continue
    return index


def analyse_chain(chain: List[CertInfo], index: Dict[str, str]) -> List[Link]:
    links: List[Link] = []
    for position, cert in enumerate(chain):
        link = Link(cert=cert, position=position)
        link.in_store = cert.sha256 in index
        if cert.expired():
            link.problem = f"expired on {cert.not_after.date().isoformat()}"
        elif cert.not_yet_valid():
            link.problem = f"not valid until {cert.not_before.date().isoformat()}"
        elif position + 1 < len(chain):
            child, parent = cert, chain[position + 1]
            if child.issuer_cn and parent.cn and child.issuer_cn != parent.cn:
                link.problem = (f"issued by {child.issuer_label}, but the next certificate "
                                f"is {parent.label}, so the chain is out of order")
        links.append(link)
    return links


def diagnose(host: str, port: int = 443, sni: Optional[str] = None,
             timeout: float = 10.0, extra_ca: Optional[str] = None) -> Diagnosis:
    sni = sni or host
    result = Diagnosis(host=host, port=port, sni=sni)

    for name, path in store_paths():
        result.attempts.append(attempt(host, port, name, path, sni, timeout))
    if extra_ca:
        result.attempts.append(attempt(host, port, "extra-ca", extra_ca, sni, timeout,
                                       extra_cafile=extra_ca))

    chain = openssl_chain(host, port, sni, timeout)
    if chain:
        result.chain_source = "openssl"
    else:
        chain = leaf_only(host, port, timeout)
        result.chain_source = "leaf-only" if chain else "none"

    index = store_fingerprints()
    if chain:
        result.chain = analyse_chain(chain, index)

    result.env = {k: v for k, v in os.environ.items() if k in ENV_KEYS and v}

    result.verdict, result.cause, result.fix = _verdict(result, chain or [], index)
    return result


def _verdict(result: Diagnosis, chain: List[CertInfo],
             index: Dict[str, str]) -> Tuple[str, str, List[str]]:
    attempts = result.attempts
    if not attempts:
        return ("no-store", "No trust store could be found on this machine.",
                ["Install ca-certificates, or pass a CA file with --ca."])

    system = next((a for a in attempts if a.name == "system"), None)
    certifi = next((a for a in attempts if a.name == "certifi"), None)
    extra = next((a for a in attempts if a.name == "extra-ca"), None)

    if all(a.kind == "network" for a in attempts):
        first = attempts[0].error
        return (
            "unreachable",
            f"The connection never reached TLS: {first}.",
            [
                f"Check the host and port, then try: nc -vz {result.host} {result.port}",
                "If a proxy is required, HTTPS_PROXY must be set for the client that fails.",
            ],
        )

    if system and system.ok:
        leaf = chain[0] if chain else None
        issuer = leaf.issuer_label if leaf else "its issuer"
        return (
            "ok",
            f"The system store accepts this certificate (issued by {issuer}).",
            [],
        )

    if system and not system.ok and certifi and certifi.ok:
        return (
            "store-behind",
            "The system store rejects this certificate but certifi accepts it, so the two "
            "stores disagree about the same server.",
            [
                f"Point the failing runtime at certifi: export SSL_CERT_FILE={certifi.path}",
                "Or refresh the system bundle: update-ca-certificates (Debian/Ubuntu) or "
                "update-ca-trust (RHEL/Fedora).",
            ],
        )

    others_ok = any(a.ok for a in attempts if a.name != "extra-ca")
    if extra and extra.ok and not others_ok:
        return (
            "extra-ca-only",
            "Only the CA file passed on the command line accepts this certificate.",
            ["Add that CA to the store the real client uses, not just to this check."],
        )

    kinds = {a.kind for a in attempts if not a.ok}
    last = chain[-1] if chain else None
    last_trusted = bool(index.get(last.sha256)) if last else False

    if "expired" in kinds:
        return (
            "expired",
            "The certificate has expired, so no store will accept it.",
            ["The server needs a renewed certificate. If the date looks wrong, check the clock."],
        )
    if "hostname" in kinds:
        return (
            "hostname",
            f"The certificate is not valid for {result.sni}, even though a store may trust its issuer.",
            [
                "Connect with the name the certificate is issued for, or use --sni to send a "
                "different server name.",
                "If a proxy is intercepting, the certificate will be for the proxy, not the site.",
            ],
        )
    if "protocol" in kinds:
        return (
            "protocol",
            "The server did not complete a TLS handshake: this may not be a TLS port, or the "
            "protocol versions do not overlap.",
            [f"Check the port. Try: openssl s_client -connect {result.host}:{result.port}"],
        )
    if chain and last is not None and not last.self_signed and not last_trusted:
        return (
            "missing-intermediate",
            f"The chain stops at {last.label}, which is not a root: the server did not send the "
            "intermediate that would connect it to a trusted root.",
            [
                "Ask the server owner to serve the full chain (the intermediate, not only the leaf).",
                "Or install the missing intermediate in the store that matters.",
            ],
        )
    if chain and last is not None and last.self_signed and not last_trusted:
        return (
            "untrusted-root",
            f"The chain ends at a self-signed certificate ({last.label}) that is not in any "
            "store on this machine. This is a private CA.",
            [
                "If this CA is expected (a company proxy or an internal service), add its root "
                "to the store the client uses:\n"
                "  system:  copy the root to /usr/local/share/ca-certificates/ and run update-ca-certificates\n"
                "  Python:  export REQUESTS_CA_BUNDLE=/path/to/root.pem\n"
                "  Node:    export NODE_EXTRA_CA_CERTS=/path/to/root.pem\n"
                "  Java:    keytool -importcert -alias corp -file root.pem -keystore $JAVA_HOME/lib/security/cacerts"
            ],
        )
    first = next((a for a in attempts if not a.ok), None)
    return (
        "untrusted",
        f"No store on this machine accepts this certificate: {first.error if first else 'unknown error'}.",
        ["Run trustaudit to see which roots this machine trusts, and compare with the chain above."],
    )
