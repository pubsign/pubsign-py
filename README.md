# pubsign-py

[![Python Conformance CI](https://github.com/pubsign/pubsign-py/actions/workflows/ci.yml/badge.svg)](https://github.com/pubsign/pubsign-py/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The official Python SDK for [Public Sign (`_pubsign`)](https://pubsign.org) v1 (RFC 9421 Ed25519 HTTP Message Signatures + RFC 9530 Content-Digest + DNS TXT key anchoring).

## Requirements

- Python **3.10+**

## Installation

```sh
pip install pubsign
```

## Usage

```python
from pubsign import verify_response

result = verify_response(
    method="GET",
    url="https://example.com/.well-known/answers",
    headers=headers,
    body=body,
    dns_txt=dns_txt,
    jwks=jwks,
)
print(result.valid)
```

## Testing

```sh
pytest
```

## Documentation & Support

- Specification & guides: https://pubsign.org
- Conformance suite: [`conformance/`](conformance/)
- Security disclosures: [Security Policy](https://github.com/pubsign/.github/blob/main/SECURITY.md)

## License

Apache License 2.0. See [LICENSE](LICENSE).
