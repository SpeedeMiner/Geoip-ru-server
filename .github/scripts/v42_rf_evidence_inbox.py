"""Bounded authenticated RF inbox; produces advisory recommendations only.

Trust is provisioned out of band per consented access network, never inferred
from VPN exit metadata. HMAC keys must be distinct, private and rotated.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
from itertools import combinations
import json
import re

from v41_reviewed_unreachable import (
    digest_field, require, validate_provenance, validate_rf_observation,
    validate_scope_evidence,
)
from v41_vpn_exact_probe import parse_exact_targets, public_ipv4
from verify_v41_snapshot_replay import unique_object

MAX_BYTES = 48 * 1024
MAX_ROWS = 24
TTL = timedelta(hours=48)
WINDOW_GAP = timedelta(hours=6)
MATCH_WINDOW = timedelta(minutes=30)
IDENT = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}\Z")
IDENTITY_FIELDS = ("issuer", "collector", "access_asn", "provider_id", "egress_id",
                   "egress_ip", "egress_country", "access_class")


def bounded_json(raw, limit=MAX_BYTES):
    require(isinstance(raw, str) and 0 < len(raw.encode("utf-8")) <= limit,
            "missing or oversized inbox/config")
    return json.loads(raw, object_pairs_hook=unique_object)


def canonical_bytes(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def load_keys(raw):
    keys = bounded_json(raw)
    require(isinstance(keys, dict) and 1 <= len(keys) <= 12, "invalid trusted signer inventory")
    secrets = set()
    for signer, key in keys.items():
        require(IDENT.fullmatch(signer) and isinstance(key, dict)
                and set(key) == {"key", *IDENTITY_FIELDS}, "invalid signer configuration")
        require(digest_field(key["key"]) and key["key"] not in secrets
                and key["key"] != "0" * 64, "invalid or reused signing key")
        secrets.add(key["key"])
        require(all(isinstance(key[field], str) and IDENT.fullmatch(key[field])
                    for field in ("issuer", "collector", "provider_id", "egress_id")),
                "invalid trusted network identity")
        require(type(key["access_asn"]) is int and 1 <= key["access_asn"] <= 4294967295
                and key["access_class"] == "DIRECT_ACCESS"
                and isinstance(key["egress_country"], str)
                and re.fullmatch("[A-Z]{2}", key["egress_country"]), "invalid access attestation")
        public_ipv4(key["egress_ip"])
    return keys


def verify_row(envelope, keys, approved, snapshot, now, validate_cdn):
    require(isinstance(envelope, dict) and set(envelope) == {"signer", "payload", "hmac_sha256"},
            "invalid evidence envelope")
    signer, payload, signature = envelope["signer"], envelope["payload"], envelope["hmac_sha256"]
    require(isinstance(signer, str) and signer in keys and isinstance(payload, dict)
            and digest_field(signature), "unknown signer or invalid signature")
    key = keys[signer]
    # Domain-separate the signature and bind the signer ID, not just the payload.
    signed = canonical_bytes({"schema": "v42-rf-inbox-v1", "signer": signer, "payload": payload})
    expected = hmac.new(bytes.fromhex(key["key"]), signed, sha256).hexdigest()
    require(hmac.compare_digest(expected, signature), "signature mismatch")
    require(all(payload.get(field) == key[field] for field in IDENTITY_FIELDS)
            and type(payload.get("access_asn")) is int
            and payload.get("route_verified") is True
            and payload.get("egress_verified") is True
            and payload.get("control_ok") is True, "untrusted access network or route")
    require(payload.get("release_sha") == snapshot["release_sha"]
            and payload.get("manifest_sha256") == snapshot["manifest_sha256"],
            "stale release binding")
    require(type(payload.get("af")) is int and payload["af"] == 4
            and type(payload.get("port")) is int and payload["port"] == 443,
            "unsupported AF or port")
    public_ipv4(payload.get("ip"))
    target = next((t for t in approved if
                   (t["id"], t["ip"], t["domain"], t["port"]) ==
                   (payload.get("target_id"), payload.get("ip"), payload.get("domain"), payload.get("port"))), None)
    require(target is not None, "unapproved evidence target")
    validate_provenance(payload, now)
    stamp = datetime.fromisoformat(payload["checked_at"].replace("Z", "+00:00"))
    require(timedelta(0) <= now - stamp <= TTL, "stale or future measurement")
    country = key["egress_country"]
    if country == "RU":
        require(payload.get("ru_asn") == key["access_asn"], "wrong access ASN")
        validate_rf_observation(payload, public_ipv4(target["ip"]), now)
        if payload.get("outcome") == "SERVICE_REACHABLE":
            validate_cdn(target["ip"], payload.get("provider"), payload, snapshot, now)
        else:
            require(payload.get("schema") == "v42-ip-layer-observation-v1"
                    and payload.get("outcome") == "IP_LAYER_DENIED"
                    and target["domain"] == "" and payload.get("reachable") is False
                    and payload.get("tcp") == "IP_LAYER_DENIED"
                    and "http_status" in payload and payload["http_status"] is None,
                    "not typed exact IP-layer denial")
    else:
        require(payload.get("schema") == "v42-rf-control-v1"
                and payload.get("outcome") == "FOREIGN_CONTROL"
                and payload.get("reachable") is True and payload.get("tcp") == "TCP_OK",
                "foreign control did not reach the same endpoint")
        if target["domain"]:
            require(payload.get("tls") == "TLS_OK" and payload.get("http") == "HTTP_OK"
                    and type(payload.get("http_status")) is int and 200 <= payload["http_status"] < 300
                    and payload.get("dns_matches_target") is True
                    and isinstance(payload.get("dns_answers"), list)
                    and target["ip"] in payload["dns_answers"], "foreign service control insufficient")
    return {"signer": signer, "target": target, "payload": payload, "stamp": stamp,
            "digest": sha256(signed).hexdigest()}


def independent(left, right):
    a, b = left["payload"], right["payload"]
    return all(a[field] != b[field] for field in
               ("access_asn", "provider_id", "egress_id", "egress_ip", "issuer", "collector",
                "sha256", "evidence_url"))


def matched_windows(ru, foreign):
    """Require the same independent pair in two separated, matched windows."""
    candidates = []
    for a, b in combinations(ru, 2):
        if not independent(a, b) or abs(a["stamp"] - b["stamp"]) > MATCH_WINDOW:
            continue
        for control in foreign:
            if (independent(a, control) and independent(b, control)
                    and max(abs(a["stamp"] - control["stamp"]),
                            abs(b["stamp"] - control["stamp"])) <= MATCH_WINDOW):
                candidates.append((a, b, control))
    for first, second in combinations(candidates, 2):
        if {r["signer"] for r in first[:2]} != {r["signer"] for r in second[:2]}:
            continue
        early, late = sorted((first, second), key=lambda group: min(r["stamp"] for r in group))
        if min(r["stamp"] for r in late) - max(r["stamp"] for r in early) >= WINDOW_GAP:
            return (*early, *late)
    return ()


def recommend(rows, now):
    target = rows[0]["target"]
    base = {"target_id": target["id"], "ip": target["ip"], "af": 4,
            "domain": target["domain"], "port": target["port"], "status": "UNKNOWN"}
    ru = [r for r in rows if r["payload"]["egress_country"] == "RU"]
    foreign = [r for r in rows if r["payload"]["egress_country"] != "RU"]
    outcomes = {r["payload"]["outcome"] for r in ru}
    if len(outcomes) != 1:
        return base
    selected = matched_windows(ru, foreign)
    if not selected:
        return base
    outcome = next(iter(outcomes))
    observations = [r["payload"] for r in selected if r["payload"]["egress_country"] == "RU"]
    if outcome == "IP_LAYER_DENIED":
        proof = {"schema": "v42-ip-layer-review-v1", "cidr": target["ip"] + "/32",
                 "kind": "IP_LAYER_BLOCK", "scope": "HOST", "observations": observations}
        validate_scope_evidence(proof["cidr"], proof["kind"], proof, now=now)
        contract = proof["schema"]
    else:
        require(len({p["provider"].casefold() for p in observations}) == 1,
                "contradictory service provider")
        contract = "v42-cdn-review-v1"
    return {**base, "status": "REVIEW_RECOMMENDED", "outcome": outcome,
            "review_contract": contract, "review_only": True,
            "measurements": [{"signer": r["signer"], "checked_at": r["payload"]["checked_at"],
                              "access_asn": r["payload"]["access_asn"],
                              "country": r["payload"]["egress_country"], "digest": r["digest"]}
                             for r in selected]}


def review_inbox(raw, key_config, inventory, snapshot, *, now=None, validate_cdn):
    """Never return registry edits, even when a typed evidence quorum succeeds."""
    result = {"schema": "v42-rf-inbox-review-v1", "status": "SKIPPED", "recommendations": []}
    if not raw or not key_config or not inventory:
        return result
    now = now if now is not None else datetime.now(timezone.utc)
    try:
        require(isinstance(snapshot, dict) and digest_field(snapshot.get("release_sha"), 40)
                and digest_field(snapshot.get("manifest_sha256")), "missing trusted release binding")
        keys = load_keys(key_config)
        approved = parse_exact_targets(inventory.encode("utf-8"))
        envelopes = bounded_json(raw)
        require(isinstance(envelopes, list) and 1 <= len(envelopes) <= MAX_ROWS, "invalid inbox size")
        groups, digests, artifact_digests = {}, set(), set()
        for envelope in envelopes:
            row = verify_row(envelope, keys, approved, snapshot, now, validate_cdn)
            require(row["digest"] not in digests and row["payload"]["sha256"] not in artifact_digests,
                    "replayed observation or artifact")
            digests.add(row["digest"])
            artifact_digests.add(row["payload"]["sha256"])
            groups.setdefault(row["target"]["id"], []).append(row)
        recommendations = [recommend(rows, now) for _, rows in sorted(groups.items())]
        return {**result, "status": "REVIEW_RECOMMENDED" if any(
            r["status"] == "REVIEW_RECOMMENDED" for r in recommendations) else "UNKNOWN",
                "recommendations": recommendations}
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError, UnicodeError):
        # Never echo raw untrusted JSON or signing material to logs/reports.
        return {**result, "status": "UNKNOWN", "reason": "EVIDENCE_REJECTED"}
