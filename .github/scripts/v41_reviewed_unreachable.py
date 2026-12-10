"""Typed, scope-bound reviewed IP-layer evidence, never domain/SNI blocks.

The TSV header is unchanged; evidence is a JSON object reviewed by humans.
Digests and issuers identify cited artifacts, not cryptographic authentication.
URL-only legacy records fail closed.
"""
import csv
from datetime import date, datetime, time, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from v41_direct_admission import effective_as_of, evidence_url

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "v41-reviewed-unreachable.tsv"
HEADER = ["cidr", "kind", "evidence", "verified_on", "review_after"]
KINDS = {"IP_LAYER_BLOCK", "INBOUND_GEO_IP_BLOCK"}
EVIDENCE_SCHEMA = "v42-ip-layer-review-v1"
MAX_AGE = timedelta(days=14)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def text_field(value):
    return isinstance(value, str) and bool(value) and value == value.strip() and not any(
        ord(ch) < 32 or ord(ch) == 127 for ch in value
    )


def digest_field(value, length=64):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{" + str(length) + "}", value) is not None


def url_field(value):
    if not text_field(value):
        return False
    try:
        url = urlsplit(value)
        host = url.hostname or ""
        if ":" in host:
            ipaddress.IPv6Address(host)
        elif not ("." in host and len(host) <= 253 and all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in host.split(".")
        )):
            return False
        return bool(evidence_url(value) and (url.port is None or 1 <= url.port <= 65535)
                    and chr(92) not in url.netloc and "%" not in url.netloc)
    except ValueError:
        return False


def fresh_timestamp(value, now):
    if not isinstance(value, str):
        return False
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return stamp.tzinfo is not None and timedelta(0) <= now - stamp <= MAX_AGE
    except (ValueError, TypeError, OverflowError):
        return False


def canonical_ip(value):
    require(text_field(value) and "%" not in value, "invalid IP")
    addr = ipaddress.ip_address(value)
    require(str(addr) == value and getattr(addr, "ipv4_mapped", None) is None, "noncanonical IP")
    return addr


def canonical_network(value):
    require(text_field(value) and "%" not in value, "invalid CIDR")
    net = ipaddress.ip_network(value, strict=True)
    require(str(net) == value and net.prefixlen != 0, "noncanonical or default CIDR")
    return net


def public_ip(addr):
    return addr.is_global and not addr.is_multicast and not addr.is_reserved


def validate_provenance(item, now):
    require(isinstance(item, dict), "missing structured evidence")
    require(text_field(item.get("issuer")) and url_field(item.get("evidence_url"))
            and digest_field(item.get("sha256")) and fresh_timestamp(item.get("checked_at"), now),
            "invalid issuer, evidence URL, digest or timestamp")


def validate_rf_observation(item, target, now):
    """Validate identity, AF, provenance and controls independently of outcome."""
    validate_provenance(item, now)
    require(canonical_ip(item.get("ip")) == target and type(item.get("af")) is int
            and item["af"] == target.version, "wrong target IP or AF")
    asn = item.get("ru_asn")
    require(type(asn) is int and 1 <= asn <= 4294967295 and text_field(item.get("collector")),
            "invalid collector or RF operator ASN")
    egress = canonical_ip(item.get("egress_ip"))
    require(public_ip(egress) and egress.version == target.version and item.get("egress_country") == "RU"
            and item.get("egress_verified") is True and item.get("control_ok") is True,
            "RF egress or control not verified")
    port = item.get("port")
    require(type(port) is int and 1 <= port <= 65535 and type(item.get("reachable")) is bool,
            "invalid port or reachable flag")


def validate_scope_evidence(cidr, kind, proof, *, now):
    """Only exact HOST quorum or independently reviewed PREFIX policy may carve."""
    net = canonical_network(cidr)
    require(isinstance(kind, str) and kind in KINDS and isinstance(proof, dict), "invalid IP-layer evidence")
    require(proof.get("schema") == EVIDENCE_SCHEMA and proof.get("cidr") == cidr
            and proof.get("kind") == kind, "evidence is not bound to this CIDR and kind")
    if net.prefixlen == net.max_prefixlen:
        require(proof.get("scope") == "HOST" and "policy" not in proof, "HOST scope required")
        observations = proof.get("observations")
        require(isinstance(observations, list) and len(observations) >= 2, "HOST quorum required")
        for item in observations:
            validate_rf_observation(item, net.network_address, now)
            require(item["reachable"] is False and item.get("outcome") == "IP_LAYER_DENIED"
                    and item.get("tcp") == "IP_LAYER_DENIED" and "http_status" in item
                    and item["http_status"] is None, "not explicit IP-layer denial")
        # Every accepted pair must represent two independent RF operators and artifacts.
        fields = ("ru_asn", "collector", "issuer", "sha256", "evidence_url")
        require(any(all(str(left[k]).casefold() != str(right[k]).casefold() for k in fields)
                    for i, left in enumerate(observations) for right in observations[i + 1:]),
                "independent RF observations required")
    else:
        require(proof.get("scope") == "PREFIX" and "observations" not in proof,
                "PREFIX requires independent network-wide evidence, not HOST measurements")
        policy = proof.get("policy")
        validate_provenance(policy, now)
        require(policy.get("cidr") == cidr and policy.get("kind") == kind
                and policy.get("dedicated_network") is True
                and policy.get("network_wide_ip_policy") is True,
                "policy must explicitly cover the dedicated network")
        reviews = proof.get("reviews")
        require(isinstance(reviews, list) and len(reviews) >= 2, "PREFIX review quorum required")
        for item in reviews:
            validate_provenance(item, now)
            require(item.get("cidr") == cidr and item.get("policy_sha256") == policy["sha256"]
                    and item.get("approved") is True and item.get("impact_reviewed") is True,
                    "review must approve this exact policy and coverage impact")
        fields = ("issuer", "sha256", "evidence_url")
        require(any(all(len({str(left[k]).casefold(), str(right[k]).casefold(),
                             str(policy[k]).casefold()}) == 3 for k in fields)
                    for i, left in enumerate(reviews) for right in reviews[i + 1:]),
                "independent policy reviewers required")
    return net


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate evidence field")
        result[key] = value
    return result


def record_network(prefix, row):
    """Defence in depth: a raw key is never authorization for a carve."""
    require(isinstance(row, dict) and row.get("cidr") == prefix, "missing CIDR-bound record")
    require(text_field(row.get("evidence")) and text_field(row.get("verified_on")), "missing typed evidence")
    verified = date.fromisoformat(row["verified_on"])
    require(verified.isoformat() == row["verified_on"], "noncanonical verification date")
    proof = json.loads(row["evidence"], object_pairs_hook=_unique_object)
    require(isinstance(proof, dict), "expected typed evidence object")
    day_end = datetime.combine(verified, time.max, tzinfo=timezone.utc)
    reviewed_at = proof.get("reviewed_at")
    require(fresh_timestamp(reviewed_at, day_end), "missing or invalid reviewed_at")
    reference = datetime.fromisoformat(reviewed_at.replace("Z", "+00:00"))
    require(reference.astimezone(timezone.utc).date() == verified, "review timestamp and verification date disagree")
    return validate_scope_evidence(prefix, row.get("kind"), proof, now=reference)


def read_reviewed(path=DEFAULT_PATH, *, as_of=None):
    """Return validated canonical rows; the existing empty TSV has no routing effect."""
    today = effective_as_of(as_of)
    rows = {}
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != HEADER:
            raise ValueError(f"{path}: invalid reviewed-unreachable header")
        for row in reader:
            try:
                require(None not in row and all(row.get(k) for k in HEADER), "missing or extra field")
                prefix = row["cidr"]
                require(prefix not in rows, "duplicate prefix")
                verified = date.fromisoformat(row["verified_on"])
                review = date.fromisoformat(row["review_after"])
                require(verified.isoformat() == row["verified_on"] and review.isoformat() == row["review_after"]
                        and verified <= today <= review, "evidence is future-dated or due for review")
                record_network(prefix, row)
            except (ValueError, TypeError, OverflowError) as exc:
                raise ValueError(f"{path}:{reader.line_num}: invalid reviewed-unreachable evidence: {exc}") from exc
            rows[prefix] = row
    return rows
