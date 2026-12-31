# tlsdoctor

Explains why a TLS connection fails, using the certificate chain the server actually sent.

```
pipx install tlsdoctor
```

- Shows each certificate in the chain and where it stops being trusted.
- Separates a self-signed certificate, a private CA and a missing intermediate, which need different fixes.
- Reads the chain from the connection; it does not guess from the error message.

## Example

```
tlsdoctor 0.2.0
  127.0.0.1:46015  sni localhost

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
  certifi    /tmp/venv/lib/python3.10/site-packages/certifi/cacert.pem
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

MIT. Source and issues: https://github.com/bugshunter666/tlsdoctor
