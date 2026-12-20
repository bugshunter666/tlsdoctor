# tlsdoctor

[![test](https://github.com/bugshunter666/tlsdoctor/actions/workflows/test.yml/badge.svg)](https://github.com/bugshunter666/tlsdoctor/actions/workflows/test.yml)

Explain why a TLS connection fails, with the chain the server actually sent.

```
pipx install git+https://github.com/bugshunter666/tlsdoctor
```

There is no PyPI package. The repository and its release are the only source; the name is
unclaimed on PyPI, not ours.

```
tlsdoctor 0.1.0
  127.0.0.1:46015  sni 127.0.0.1

VERDICT
  The chain ends at a self-signed certificate (localhost) that is not in any store on this machine. This is a private CA.

CHAIN (1 certificate, from openssl)
  [1] localhost (self-signed)
      issued by localhost
      valid 2026-12-19 to 2036-12-16
      anchor: not in any store on this machine
      <-- the chain ends here, and this is not a trusted root

STORES TRIED
  system     /etc/ssl/certs/ca-certificates.crt
             FAIL  self-signed certificate
  certifi    /usr/local/lib/python3.10/dist-packages/certifi/cacert.pem
             FAIL  self-signed certificate

FIX
  1. If this CA is expected (a company proxy or an internal service), add its root to the store the client uses:
       system:  copy the root to /usr/local/share/ca-certificates/ and run update-ca-certificates
       Python:  export REQUESTS_CA_BUNDLE=/path/to/root.pem
       Node:    export NODE_EXTRA_CA_CERTS=/path/to/root.pem
       Java:    keytool -importcert -alias corp -file root.pem -keystore $JAVA_HOME/lib/security/cacerts

ENVIRONMENT
  SSL_CERT_DIR=/etc/ssl/certs
```

_Captured from `tlsdoctor 127.0.0.1:<port>` against the self-signed certificate in `tests/fixtures/server.pem`, served by the test helper on a local port._


## Why this exists

"Certificate verify failed" is the same failure in three runtimes with three messages:
Python says `CERTIFICATE_VERIFY_FAILED`, Node says `UNABLE_TO_GET_ISSUER_CERT_LOCALLY`, Java
says `PKIX path building failed`. None of them shows you the chain, and none says which
store was consulted.

`tlsdoctor` connects to the endpoint, tries every store on the machine against it, prints the
chain in order, and marks where it stops being trusted. Most people have never seen their own
chain; the missing intermediate is usually obvious the moment it is printed.

## What it tells apart

- **The server sends an incomplete chain.** The last certificate is not a root and no store
  has the intermediate that would connect it. The fix belongs on the server.
- **The chain ends at a private CA** (a company proxy, an antivirus product, an internal
  service). The fix is to add that root to the store the failing client uses.
- **The stores disagree.** The system store rejects what certifi accepts, or the other way
  round, which is why `curl` works and Python does not.
- **The certificate expired or is not yet valid.** Clock skew shows up here too.
- **The name does not match** the certificate, which is what an intercepting proxy looks like
  from the client side.
- **It is not TLS at all**: wrong port, plain HTTP, protocol mismatch.
- **The connection never opened**: DNS, routing, firewall, or a proxy that is not running.

## Install

```
pipx install git+https://github.com/bugshunter666/tlsdoctor
```

or:

```
python3 -m pip install --user git+https://github.com/bugshunter666/tlsdoctor
```

No dependencies outside the standard library. Written for Python 3.8 or newer; run here on
3.10. `openssl` is used, when
present, to read the full chain the server sends.

## Use it

```
tlsdoctor example.com
tlsdoctor internal.example.com:8443
tlsdoctor example.com --sni other.example.com
tlsdoctor example.com --ca corp-root.pem     # test whether adding this root fixes it
tlsdoctor example.com --json
```

Exit codes: `0` the system store accepts the certificate, `1` a failure was diagnosed,
`3` usage error.

Code 2 is not used by this tool. A usage error exits 3, because the parser's default of 2 would otherwise be indistinguishable from a real result.

## How the chain check works

The chain is read from `openssl s_client -showcerts` when openssl is installed, otherwise the
leaf certificate is read directly from the TLS handshake and the tool says the chain is
leaf-only.

For each link it checks, structurally: the issuer name of one certificate against the subject
name of the next, the validity dates, and whether the final certificate is present in a store
on this machine. It does not recompute signatures, so it can tell you the chain is incomplete
or out of order, but it cannot tell you a certificate was forged. That is what the store
attempts are for: a store that accepts the chain has verified the signatures for you.

## Limits, honestly

- It reads the Linux system bundle and certifi. macOS keychains and the Windows certificate
  store are not read in this version, and the tool does not pretend the result is clean when
  it cannot see a store.
- Java's `cacerts` is not read, so a chain trusted only by Java will show as untrusted here.
- Without openssl installed, only the leaf certificate is shown.
- A proxy in `HTTPS_PROXY` is reported, not used: the probe connects directly, because the
  question is what the server sends, not what the proxy sends. If a proxy is in the path, the
  chain you see may differ from the one your client sees.
- No signature verification per link, as described above.
- It changes nothing on the machine.

## Development

```
git clone https://github.com/bugshunter666/tlsdoctor
cd tlsdoctor
python3 -m unittest discover -s tests
```

The live tests start a local TLS server with a self-signed fixture certificate, so they need
no network.

`tests/fixtures/server.key` is that certificate's private key. It was generated for the
tests, it protects nothing, and it is committed on purpose so the suite runs offline.

## License

MIT
