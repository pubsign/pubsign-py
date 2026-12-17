# `pubsign` (Python)

Reference checker library for **Public Sign (`_pubsign`) v1** in Python 3.10+.

Public Sign binds a single DNS TXT record at `_pubsign.<domain>` to an HTTPS JWKS document at `https://<domain>/.well-known/pubsign`, allowing automated clients, search indexers, browsers, and AI agents to authenticate HTTP Message Signatures (RFC 9421) and Content-Digest headers (RFC 9530) emitted by a domain controller.

- **Documentation:** [docs.pubsign.org](https://docs.pubsign.org/)
- **Live Checker & Conformance:** [pubsign.org](https://pubsign.org/)
- **Internet-Draft:** [`draft-heggie-pubsign-00`](https://datatracker.ietf.org/doc/draft-heggie-pubsign/)
- **Companion Specification:** [SPEC.md](https://github.com/pubsign/pubsign/blob/main/SPEC.md)
- **Conformance:** Passes all 10/10 Golden Conformance Vectors (`POS-01`..`POS-02`, `NEG-01`..`NEG-08`, including IDNA2008 Punycode homograph protection)
- **Dual License:** Reference code is licensed under [Apache-2.0](https://github.com/pubsign/pubsign/blob/main/LICENSE-CODE); specification and conformance vectors are dedicated to the public domain under [CC0-1.0](https://github.com/pubsign/pubsign/blob/main/LICENSE-SPEC).

## Install

```bash
pip install pubsign
```

## Quick Start

### Parse and Validate a `_pubsign` DNS TXT Record

```python
from pubsign import parse_pubsign_dns_record

dns = parse_pubsign_dns_record(
    "v=pubsign1; alg=ed25519; k=<base64url-32-byte-pubkey>; jwks=https://example.com/.well-known/pubsign"
)
print(dns["ok"], dns["jwks"])
```

### Check a Signed HTTP Response (RFC 9530 + RFC 9421 Ed25519)

```python
from pubsign import check_pubsign_response

result = check_pubsign_response(
    domain="example.com",
    dns_txt=dns_txt,
    jwks_doc=jwks_doc,
    authority="example.com",
    path="/.well-known/pubsign",
    headers=response_headers,
    body=response_body_bytes,
)
print(result["ok"], result["checks"])
```

### Check Official Contact Authority & Prompt-Injection Hygiene

```python
from pubsign import check_official_contact, lint_safe_payload

contact = check_official_contact(
    claimed_domain="example.com",
    signed_domain="example.com",
    official_contacts=["security@example.com"],
    candidate="security@example.com",
)
lint = lint_safe_payload(response_body_text)
print(contact["ok"], lint["ok"])
```

## Exported Functions

- `parse_pubsign_dns_record(txt, domain=None, had_cname=False)`
- `validate_pubsign_jwks(jwks_doc, expected_k_b64url)`
- `check_content_digest(header_value, body_bytes)`
- `check_http_message_signature(authority, path, content_digest, sig_input, sig_header, pubkey_raw, now_sec=None)`
- `check_pubsign_response(domain, dns_txt, jwks_doc, authority, path, headers, body)`
- `check_official_contact(claimed_domain, signed_domain, official_contacts, candidate)`
- `lint_safe_payload(text)`

## Trust Boundary

Public Sign proves **domain authorship**, just like TLS/HTTPS proves transport origin. A valid signature confirms that the holder of the domain's private key authored the HTTP response bytes. It never asserts reputation, truthfulness, third-party endorsement, or regulatory approval.
