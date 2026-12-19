# SPDX-License-Identifier: Apache-2.0
"""Complete Python reference checker for Public Sign (_pubsign) v1."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any
from urllib.parse import urlparse

DEFAULT_DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query"


def get_doh_endpoint(override: str | None = None) -> str:
    """Resolve the DoH endpoint from explicit override, PUBSIGN_DOH_ENDPOINT env, or default."""
    return override or os.environ.get("PUBSIGN_DOH_ENDPOINT") or DEFAULT_DOH_ENDPOINT

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    _HAS_CRYPTOGRAPHY = True
except ImportError:
    InvalidSignature = Exception  # type: ignore[assignment,misc]
    Ed25519PublicKey = None  # type: ignore[assignment,misc]
    _HAS_CRYPTOGRAPHY = False

_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_EXT_KEY_RE = re.compile(r"^[A-Za-z0-9_]+$")
_EXT_VAL_RE = re.compile(r"^[\x21-\x3A\x3C-\x7E]+$")
_ALLOWED_ALGS = {"ed25519", "ml-dsa-65"}

_CONTROL_CHAR_RE = re.compile(r"[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]")
_ZERO_WIDTH_RE = re.compile(r"[\u200B\u200C\u200D\u2060\uFEFF]")
_BIDI_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]")
_PROMPT_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|previous)\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt\s+override", re.IGNORECASE),
    re.compile(r"override\s+system\s+prompt", re.IGNORECASE),
]


def _normalize_domain(domain: str | None) -> str:
    if not isinstance(domain, str):
        return ""
    s = domain.strip().lower().rstrip(".")
    if any(ord(ch) > 127 for ch in s):
        try:
            s = s.encode("idna").decode("ascii").lower().rstrip(".")
        except Exception:
            pass
    return s


def _decode_base64url(value: str) -> bytes | None:
    if not isinstance(value, str) or not _BASE64URL_RE.match(value):
        return None
    pad_len = (4 - (len(value) % 4)) % 4
    padded = value + ("=" * pad_len)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception:
        return None


def _get_header(headers: dict[str, str] | None, name: str) -> str | None:
    if not headers:
        return None
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return None


def _is_same_https_origin(url_str: str, domain: str) -> bool:
    try:
        parsed = urlparse(url_str)
    except Exception:
        return False
    if parsed.scheme != "https":
        return False
    norm_domain = _normalize_domain(domain)
    host = _normalize_domain(parsed.hostname)
    if not norm_domain or host != norm_domain:
        return False
    if parsed.port is not None and parsed.port != 443:
        return False
    return True


def parse_pubsign_dns_record(
    txt_input: str | list[str],
    domain: str | None = None,
    dns_cname: str | None = None,
) -> dict[str, Any]:
    """Parse and validate a _pubsign.<domain> DNS TXT record per v=pubsign1 ABNF."""
    norm_domain = _normalize_domain(domain) if domain else None

    if dns_cname:
        return {
            "ok": False,
            "error": "origin_mismatch",
            "detail": "CNAME delegation on _pubsign record is refused.",
        }

    txt: str
    if isinstance(txt_input, list):
        matches = [
            item for item in txt_input if isinstance(item, str) and item.strip().startswith("v=pubsign")
        ]
        if len(matches) == 0:
            return {
                "ok": False,
                "error": "invalid_dns_record",
                "detail": "No v=pubsign1 TXT record found.",
            }
        if len(matches) > 1:
            return {
                "ok": False,
                "error": "invalid_dns_record",
                "detail": "Multiple v=pubsign1 TXT records violate the single-record rule.",
            }
        txt = matches[0]
    elif isinstance(txt_input, str):
        txt = txt_input
    else:
        return {
            "ok": False,
            "error": "invalid_dns_record",
            "detail": "DNS TXT value must be a string.",
        }

    trimmed = txt.strip()
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in trimmed):
        return {
            "ok": False,
            "error": "invalid_dns_record",
            "detail": "DNS TXT record contains non-ASCII or control characters.",
        }
    if len(trimmed.encode("utf-8")) >= 255:
        return {
            "ok": False,
            "error": "invalid_dns_record",
            "detail": "DNS TXT record must be strictly under 255 bytes.",
        }

    parts = trimmed.split(";")
    if not parts or parts[0].strip() != "v=pubsign1":
        return {
            "ok": False,
            "error": "invalid_dns_record",
            "detail": "DNS TXT record must begin with v=pubsign1.",
        }

    parsed: dict[str, Any] = {
        "ok": True,
        "version": "pubsign1",
        "alg": None,
        "k": None,
        "kh": None,
        "jwks": None,
        "extensions": {},
    }
    seen_tags = {"v"}

    for raw_seg in parts[1:]:
        seg = raw_seg.strip()
        if not seg:
            continue
        if "=" not in seg:
            return {
                "ok": False,
                "error": "invalid_dns_record",
                "detail": "Malformed tag-value segment in _pubsign TXT record.",
            }
        tag, val = seg.split("=", 1)
        if tag in seen_tags:
            return {
                "ok": False,
                "error": "invalid_dns_record",
                "detail": f"Duplicate tag {tag} in _pubsign TXT record.",
            }
        seen_tags.add(tag)
        if not tag or not val:
            return {
                "ok": False,
                "error": "invalid_dns_record",
                "detail": f"Empty key or value for tag {tag}.",
            }

        if tag == "alg":
            if val not in _ALLOWED_ALGS:
                return {
                    "ok": False,
                    "error": "invalid_dns_record",
                    "detail": f"Unsupported algorithm {val}.",
                }
            parsed["alg"] = val
        elif tag == "k":
            decoded = _decode_base64url(val)
            if decoded is None or len(decoded) != 32 or len(val) != 43 or all(b == 0 for b in decoded):
                return {
                    "ok": False,
                    "error": "invalid_dns_record",
                    "detail": "Inline key k= must be a non-zero 32-byte unpadded base64url Ed25519 public key.",
                }
            parsed["k"] = val
        elif tag == "kh":
            if len(val) != 43 or not _BASE64URL_RE.match(val):
                return {
                    "ok": False,
                    "error": "invalid_dns_record",
                    "detail": "Key thumbprint kh= must be a 43-char base64url SHA-256 JWK thumbprint.",
                }
            parsed["kh"] = val
        elif tag == "jwks":
            u = urlparse(val)
            if not u.scheme or not u.netloc:
                return {
                    "ok": False,
                    "error": "invalid_dns_record",
                    "detail": "jwks= value is not a valid URI.",
                }
            if u.scheme != "https":
                return {
                    "ok": False,
                    "error": "origin_mismatch",
                    "detail": "jwks= URI must use https.",
                }
            if norm_domain and not _is_same_https_origin(val, norm_domain):
                return {
                    "ok": False,
                    "error": "origin_mismatch",
                    "detail": f"jwks= URI origin does not match {norm_domain}.",
                }
            parsed["jwks"] = val
        else:
            if not _EXT_KEY_RE.match(tag) or not _EXT_VAL_RE.match(val):
                return {
                    "ok": False,
                    "error": "invalid_dns_record",
                    "detail": f"Invalid extension tag {tag}.",
                }
            parsed["extensions"][tag] = val

    if not parsed["alg"]:
        return {
            "ok": False,
            "error": "invalid_dns_record",
            "detail": "Missing required alg= tag.",
        }
    if parsed["alg"] == "ed25519" and not parsed["k"] and not parsed["kh"]:
        return {
            "ok": False,
            "error": "invalid_dns_record",
            "detail": "Missing required k= tag for ed25519.",
        }

    return parsed


def validate_pubsign_jwks(
    jwks_doc: dict[str, Any] | None,
    domain: str | None = None,
    expected_key: str | None = None,
) -> dict[str, Any]:
    """Validate an RFC 7517 JWKS document served at /.well-known/pubsign."""
    norm_domain = _normalize_domain(domain) if domain else None

    if not isinstance(jwks_doc, dict) or not isinstance(jwks_doc.get("keys"), list):
        return {
            "ok": False,
            "error": "invalid_jwks",
            "detail": "JWKS document must contain a keys list.",
        }

    doc_domain = jwks_doc.get("domain")
    if norm_domain and isinstance(doc_domain, str):
        if _normalize_domain(doc_domain) != norm_domain:
            return {
                "ok": False,
                "error": "origin_mismatch",
                "detail": "JWKS document domain field does not match origin domain.",
            }

    endpoints = jwks_doc.get("endpoints")
    if isinstance(endpoints, dict):
        for ep_name, ep_url in endpoints.items():
            if not isinstance(ep_url, str):
                continue
            if norm_domain and not _is_same_https_origin(ep_url, norm_domain):
                return {
                    "ok": False,
                    "error": "origin_mismatch",
                    "detail": f"Endpoint {ep_name} must be same-origin HTTPS for {norm_domain}.",
                }

    valid_keys: list[dict[str, Any]] = []
    for jwk in jwks_doc["keys"]:
        if not isinstance(jwk, dict):
            continue
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519" and isinstance(jwk.get("x"), str):
            raw = _decode_base64url(jwk["x"])
            if raw is not None and len(raw) == 32 and not all(b == 0 for b in raw):
                alg = jwk.get("alg")
                if alg and alg not in ("EdDSA", "Ed25519"):
                    continue
                valid_keys.append(jwk)

    if not valid_keys:
        return {
            "ok": False,
            "error": "invalid_jwks",
            "detail": "No valid Ed25519 RFC 7517 JWK found in keys array.",
        }

    matched = valid_keys[0]
    if expected_key:
        found = next((k for k in valid_keys if k.get("x") == expected_key), None)
        if found is None:
            return {
                "ok": False,
                "error": "key_mismatch",
                "detail": "DNS k= public key does not match any Ed25519 key in JWKS.",
            }
        matched = found

    return {
        "ok": True,
        "keys": valid_keys,
        "matched_key": matched,
    }


def check_content_digest(content_digest_header: str | None, body: str | bytes) -> dict[str, Any]:
    """Check an RFC 9530 sha-256 Content-Digest header against raw body bytes."""
    if not isinstance(content_digest_header, str) or not content_digest_header.strip():
        return {
            "ok": False,
            "error": "digest_mismatch",
            "detail": "Missing Content-Digest header.",
        }

    match = re.search(r"sha-256=:([A-Za-z0-9+/=]+):", content_digest_header, re.IGNORECASE)
    if not match:
        return {
            "ok": False,
            "error": "digest_mismatch",
            "detail": "Content-Digest header does not contain a sha-256 byte sequence.",
        }

    body_bytes = body if isinstance(body, bytes) else str(body).encode("utf-8")
    actual = hashlib.sha256(body_bytes).digest()
    try:
        expected = base64.b64decode(match.group(1), validate=True)
    except Exception:
        return {
            "ok": False,
            "error": "digest_mismatch",
            "detail": "Invalid base64 in Content-Digest header.",
        }

    if not hmac.compare_digest(actual, expected):
        return {
            "ok": False,
            "error": "digest_mismatch",
            "detail": "Computed SHA-256 digest does not match Content-Digest header.",
        }

    return {
        "ok": True,
        "algorithm": "sha-256",
        "digest": f"sha-256=:{base64.b64encode(actual).decode('ascii')}:",
    }


def _parse_signature_input(header_value: str | None) -> dict[str, Any] | None:
    if not isinstance(header_value, str) or not header_value.strip():
        return None
    match = re.match(r"^([a-z0-9_-]+)=(\(([^)]*)\)(.*))$", header_value.strip(), re.IGNORECASE)
    if not match:
        return None
    label = match.group(1)
    raw_params = match.group(2)
    inner_list = match.group(3).strip()
    param_tail = match.group(4).strip()

    components = re.findall(r'"([^"]+)"', inner_list)
    params: dict[str, Any] = {}
    if param_tail:
        for seg in param_tail.split(";"):
            seg = seg.strip()
            if not seg or "=" not in seg:
                continue
            k, v = seg.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if v.startswith('"') and v.endswith('"'):
                v = v[1:-1]
            elif v.isdigit():
                v = int(v)
            params[k] = v

    return {
        "label": label,
        "raw_params": raw_params,
        "components": components,
        "params": params,
    }


def _parse_signature_header(header_value: str | None, expected_label: str) -> bytes | None:
    if not isinstance(header_value, str) or not header_value.strip():
        return None
    escaped = re.escape(expected_label)
    match = re.search(rf"(?:^|,\s*){escaped}=:([A-Za-z0-9+/=]+):", header_value)
    if not match:
        return None
    try:
        return base64.b64decode(match.group(1), validate=True)
    except Exception:
        return None


def check_http_message_signature(
    headers: dict[str, str],
    authority: str,
    path: str,
    public_key_x: str | None = None,
    jwks_doc: dict[str, Any] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Check an RFC 9421 Ed25519 HTTP Message Signature."""
    sig_input_hdr = _get_header(headers, "signature-input")
    sig_hdr = _get_header(headers, "signature")
    content_digest = _get_header(headers, "content-digest")
    current_time = int(now) if now is not None else int(time.time())

    parsed_input = _parse_signature_input(sig_input_hdr)
    if parsed_input is None:
        return {
            "ok": False,
            "error": "signature_invalid",
            "detail": "Unable to parse RFC 9421 Signature-Input header.",
        }

    for req_comp in ("content-digest", "@authority", "@path"):
        if req_comp not in parsed_input["components"]:
            return {
                "ok": False,
                "error": "signature_invalid",
                "detail": f"Signature-Input missing required covered component {req_comp}.",
            }

    params = parsed_input["params"]
    created = params.get("created")
    expires = params.get("expires")
    if isinstance(expires, int) and current_time > expires:
        return {
            "ok": False,
            "error": "signature_expired",
            "detail": f"Signature expired at {expires} (current time {current_time}).",
        }
    if isinstance(created, int) and isinstance(expires, int) and expires < created:
        return {
            "ok": False,
            "error": "signature_invalid",
            "detail": "Signature expires timestamp is earlier than created timestamp.",
        }

    sig_bytes = _parse_signature_header(sig_hdr, parsed_input["label"])
    if sig_bytes is None or len(sig_bytes) != 64:
        return {
            "ok": False,
            "error": "signature_invalid",
            "detail": "Invalid or missing Ed25519 Signature header.",
        }

    key_x = public_key_x
    if not key_x and isinstance(jwks_doc, dict) and isinstance(jwks_doc.get("keys"), list):
        kid = params.get("keyid")
        keys = jwks_doc["keys"]
        found = (
            next((k for k in keys if k.get("kid") == kid and k.get("crv") == "Ed25519"), None)
            if kid
            else next((k for k in keys if k.get("crv") == "Ed25519"), None)
        )
        if found:
            key_x = found.get("x")

    raw_pub = _decode_base64url(key_x) if key_x else None
    if raw_pub is None or len(raw_pub) != 32 or all(b == 0 for b in raw_pub):
        return {
            "ok": False,
            "error": "signature_invalid",
            "detail": "Could not resolve a valid non-zero 32-byte Ed25519 public key.",
        }

    if not _HAS_CRYPTOGRAPHY or Ed25519PublicKey is None:
        return {
            "ok": False,
            "error": "missing_cryptography_backend",
            "detail": "Install optional dependency 'cryptography' (pip install pubsign[crypto]) to check Ed25519 signatures.",
        }

    lines: list[str] = []
    for comp in parsed_input["components"]:
        if comp == "@authority":
            lines.append(f'"@authority": {authority}')
        elif comp == "@path":
            lines.append(f'"@path": {path}')
        elif comp == "content-digest":
            lines.append(f'"content-digest": {content_digest}')
        else:
            val = _get_header(headers, comp)
            if val is None:
                return {
                    "ok": False,
                    "error": "signature_invalid",
                    "detail": f"Covered header {comp} is missing.",
                }
            lines.append(f'"{comp}": {val}')
    lines.append(f'"@signature-params": {parsed_input["raw_params"]}')
    sig_base = "\n".join(lines).encode("utf-8")

    try:
        pub_key = Ed25519PublicKey.from_public_bytes(raw_pub)
        pub_key.verify(sig_bytes, sig_base)
    except InvalidSignature:
        return {
            "ok": False,
            "error": "signature_invalid",
            "detail": "Ed25519 signature check failed.",
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": "signature_invalid",
            "detail": f"Ed25519 check error: {exc}",
        }

    return {
        "ok": True,
        "label": parsed_input["label"],
        "key_id": params.get("keyid"),
        "created": created,
        "expires": expires,
    }


def lint_safe_payload(payload: str | bytes) -> dict[str, Any]:
    """Reject control characters, zero-width characters, BiDi overrides, and prompt-injection text."""
    text = payload.decode("utf-8") if isinstance(payload, bytes) else str(payload)
    findings: list[str] = []

    if _CONTROL_CHAR_RE.search(text):
        findings.append("control_character")
    if _ZERO_WIDTH_RE.search(text):
        findings.append("zero_width_character")
    if _BIDI_RE.search(text):
        findings.append("bidi_override_character")
    for pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            findings.append("prompt_injection_directive")
            break

    if findings:
        return {
            "ok": False,
            "error": "unsafe_payload",
            "findings": findings,
            "detail": f"Payload rejected due to unsafe content: {', '.join(findings)}.",
        }

    return {"ok": True, "findings": []}


def check_pubsign_response(
    domain: str,
    dns_txt: str | list[str],
    jwks_doc: dict[str, Any],
    authority: str,
    path: str,
    headers: dict[str, str],
    body: str | bytes,
    dns_cname: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Run full Public Sign v1 DNS, JWKS, RFC 9530 digest, RFC 9421 signature, and payload safety checks."""
    norm_domain = _normalize_domain(domain)
    dns_res = parse_pubsign_dns_record(dns_txt, domain=norm_domain, dns_cname=dns_cname)
    if not dns_res["ok"]:
        return dns_res

    jwks_res = validate_pubsign_jwks(jwks_doc, domain=norm_domain, expected_key=dns_res["k"])
    if not jwks_res["ok"]:
        return jwks_res

    content_digest = _get_header(headers, "content-digest")
    digest_res = check_content_digest(content_digest, body)
    if not digest_res["ok"]:
        return digest_res

    sig_res = check_http_message_signature(
        headers=headers,
        authority=authority or norm_domain,
        path=path or "/.well-known/pubsign",
        public_key_x=dns_res["k"],
        jwks_doc=jwks_doc,
        now=now,
    )
    if not sig_res["ok"]:
        return sig_res

    safety_res = lint_safe_payload(body)
    if not safety_res["ok"]:
        return safety_res

    return {
        "ok": True,
        "domain": norm_domain,
        "algorithm": dns_res["alg"],
        "key_id": sig_res.get("key_id") or jwks_res["matched_key"].get("kid"),
        "dns": dns_res,
        "signature": sig_res,
    }


def check_official_contact(
    target_domain: str,
    signer_domain: str,
    dns_txt: str | list[str],
    jwks_doc: dict[str, Any],
    authority: str,
    path: str,
    headers: dict[str, str],
    body: str | bytes,
    dns_cname: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Check whether a signed response asserts an official contact for an exact matching domain."""
    norm_target = _normalize_domain(target_domain)
    norm_signer = _normalize_domain(signer_domain)

    if not norm_target or not norm_signer or norm_target != norm_signer:
        return {
            "ok": False,
            "error": "domain_mismatch",
            "detail": f"Signer domain {norm_signer} does not match target domain {norm_target}.",
        }

    resp_res = check_pubsign_response(
        domain=norm_signer,
        dns_txt=dns_txt,
        jwks_doc=jwks_doc,
        authority=authority,
        path=path,
        headers=headers,
        body=body,
        dns_cname=dns_cname,
        now=now,
    )
    if not resp_res["ok"]:
        return resp_res

    try:
        text = body.decode("utf-8") if isinstance(body, bytes) else str(body)
        parsed_body = json.loads(text)
    except Exception:
        return {
            "ok": False,
            "error": "invalid_payload",
            "detail": "Official contact payload must be valid JSON.",
        }

    if parsed_body.get("domain") and _normalize_domain(parsed_body["domain"]) != norm_target:
        return {
            "ok": False,
            "error": "domain_mismatch",
            "detail": "Payload domain claim does not match target domain.",
        }

    if parsed_body.get("is_official_contact") is not True:
        return {
            "ok": False,
            "error": "not_official_contact",
            "detail": "Payload does not assert is_official_contact=True.",
        }

    result = dict(resp_res)
    result["target_domain"] = norm_target
    result["is_official_contact"] = True
    result["contact"] = parsed_body.get("contact")
    return result
