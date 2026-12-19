"""Command line entry point for tlsdoctor."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional, Tuple

from . import __version__
from .probe import Diagnosis, Link, diagnose

EXIT_OK = 0
EXIT_PROBLEM = 1
EXIT_USAGE = 3


class Parser(argparse.ArgumentParser):
    """Usage errors exit 3, not argparse's default 2, so each code means one thing."""

    def error(self, message):
        self.print_usage(sys.stderr)
        print(f"{self.prog}: {message}", file=sys.stderr)
        raise SystemExit(EXIT_USAGE)


def split_target(target: str) -> Tuple[str, int]:
    if target.startswith("["):
        host, _, rest = target.partition("]")
        host = host[1:]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, 443
    if target.count(":") == 1:
        host, _, port = target.partition(":")
        return host, int(port)
    return target, 443


def _link_block(link: Link, last: bool, verdict: str) -> List[str]:
    cert = link.cert
    name = cert.label + (" (self-signed)" if cert.self_signed else "")
    out = [f"  [{link.position + 1}] {name}"]
    out.append(f"      issued by {cert.issuer_label}")
    valid_from = cert.not_before.date().isoformat() if cert.not_before else "?"
    valid_to = cert.not_after.date().isoformat() if cert.not_after else "?"
    out.append(f"      valid {valid_from} to {valid_to}")
    if link.problem:
        out.append(f"      problem: {link.problem}")
    if last:
        if link.in_store:
            out.append("      anchor: present in a store on this machine")
        elif verdict != "ok":
            out.append("      anchor: not in any store on this machine")
            out.append("      <-- the chain ends here, and this is not a trusted root")
    return out


def render(d: Diagnosis) -> str:
    out = [f"tlsdoctor {__version__}"]
    out.append(f"  {d.host}:{d.port}  sni {d.sni}")
    out.append("")
    out.append("VERDICT")
    out.append(f"  {d.cause}")

    if d.chain:
        out.append("")
        out.append(f"CHAIN ({len(d.chain)} certificate{'s' if len(d.chain) != 1 else ''}, "
                   f"from {d.chain_source})")
        for i, link in enumerate(d.chain):
            out.extend(_link_block(link, i == len(d.chain) - 1, d.verdict))
    else:
        out.append("")
        out.append("CHAIN")
        out.append("  the server sent no certificate, or the chain could not be read")

    out.append("")
    out.append("STORES TRIED")
    for a in d.attempts:
        state = "OK  " if a.ok else "FAIL"
        detail = f"{a.version} {a.cipher}".strip() if a.ok else a.error
        out.append(f"  {a.name:<10} {a.path}")
        out.append(f"             {state}  {detail}")

    if d.fix:
        out.append("")
        out.append("FIX")
        for i, step in enumerate(d.fix, start=1):
            parts = step.split("\n")
            out.append(f"  {i}. {parts[0]}")
            for extra in parts[1:]:
                out.append(f"     {extra}")

    if d.env:
        out.append("")
        out.append("ENVIRONMENT")
        for key, value in sorted(d.env.items()):
            out.append(f"  {key}={value}")
    return "\n".join(out)


def as_json(d: Diagnosis) -> dict:
    return {
        "tool": "tlsdoctor",
        "version": __version__,
        "host": d.host,
        "port": d.port,
        "sni": d.sni,
        "verdict": d.verdict,
        "cause": d.cause,
        "fix": d.fix,
        "chain_source": d.chain_source,
        "chain": [
            {
                "position": link.position,
                "cn": link.cert.cn,
                "org": link.cert.org,
                "issuer_cn": link.cert.issuer_cn,
                "self_signed": link.cert.self_signed,
                "not_before": link.cert.not_before.isoformat() if link.cert.not_before else None,
                "not_after": link.cert.not_after.isoformat() if link.cert.not_after else None,
                "in_store": link.in_store,
                "problem": link.problem,
                "sha256": link.cert.sha256,
            }
            for link in d.chain
        ],
        "attempts": [
            {"name": a.name, "path": a.path, "ok": a.ok, "kind": a.kind,
             "error": a.error, "version": a.version, "cipher": a.cipher}
            for a in d.attempts
        ],
        "environment": d.env,
    }


def main(argv: Optional[List[str]] = None) -> int:
    p = Parser(
        prog="tlsdoctor",
        description="Explain why a TLS connection fails, with the chain the server actually sent.",
        epilog="Examples:\n"
               "  tlsdoctor api.example.com\n"
               "  tlsdoctor internal.example.com:8443 --sni internal.example.com\n"
               "  tlsdoctor example.com --ca corp-root.pem --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", help="host or host:port")
    p.add_argument("--port", type=int, default=None, help="port (default 443)")
    p.add_argument("--sni", default=None, help="server name to send (default: the host)")
    p.add_argument("--ca", default=None, metavar="FILE", help="extra CA file to test with")
    p.add_argument("--timeout", type=float, default=10.0, help="seconds per connection attempt")
    p.add_argument("--json", action="store_true", help="machine readable output")
    p.add_argument("--version", action="version", version=f"tlsdoctor {__version__}")
    args = p.parse_args(argv)

    try:
        host, port = split_target(args.target)
    except ValueError:
        print(f"tlsdoctor: cannot read a port from {args.target}", file=sys.stderr)
        return EXIT_USAGE
    if args.port:
        port = args.port

    d = diagnose(host, port, sni=args.sni, timeout=args.timeout, extra_ca=args.ca)
    if args.json:
        print(json.dumps(as_json(d), indent=2, ensure_ascii=False))
    else:
        print(render(d))

    return EXIT_OK if d.verdict == "ok" else EXIT_PROBLEM


if __name__ == "__main__":
    raise SystemExit(main())
