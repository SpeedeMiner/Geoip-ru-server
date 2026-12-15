"""Reviewed, exact-scope v42 HOLD. Never an independent DIRECT basis.

The tracked policy is an explicit maintainer approval; the runner supplies
immutable published DAT/manifest and authoritative review-state inputs. Legacy
date-only rows have no authorization. No network access in the evaluator.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
from datetime import timedelta
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

POLICY = Path(__file__).resolve().parents[1] / "data/v42-temporary-hold-policy.json"
STATE_FILE = "v42-review-state.json"
STATE_REF = "v42-maintenance-state"
RELEASE_MANIFEST = "geoip_RU_v41_release_manifest.json"
DAT = "geoip_RU.dat"
SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
TAG = re.compile(r"geoip-v41-snapshot-[0-9]+\.[0-9]+")
MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 25
# Conservative bounds for the existing prefix-overview and RIR mandatory
# checks, plus an explicit reviewed DIRECT purpose (not an origin-only claim).
EVIDENCE_TTL = {
    "prefix-overview": timedelta(hours=48),
    "rir-stats-country": timedelta(days=14),
    "direct-purpose": timedelta(days=30),
}


def utc(raw):
    from datetime import datetime

    if not isinstance(raw, str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)", raw
    ):
        raise ValueError("missing or invalid UTC instant")
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.utcoffset() != timedelta(0):
        raise ValueError("expected an explicit UTC instant")
    return dt


# The recovery input is the existing trusted fixed-input comparison, not
# a public probe, BGP/RIR metadata, or a previous DAT coverage observation.
RECOVERY_TTL = timedelta(hours=48)


def recovery_claim(scope, evidence, now):
    """Create an exact PREFIX recovery marker from fresh independent coverage."""
    if not isinstance(evidence, dict) or evidence.get("scope_kind") != "PREFIX" or evidence.get("scope") != scope:
        return None
    if evidence.get("fixed_input_without_retention_covered") is not True:
        return None
    try:
        observed = utc(evidence.get("verified_at"))
        if now.utcoffset() != timedelta(0) or not timedelta(0) <= now - observed <= RECOVERY_TTL:
            return None
    except (ValueError, TypeError, AttributeError):
        return None
    return {"scope_kind": "PREFIX", "scope": scope, "verified_at": observed.isoformat(),
            "confirmed_at": now.isoformat(), "basis": "FIXED_INPUT_WITHOUT_RETENTION"}


def recovery_watermark(entry):
    """Validate a durable recovery marker against its own observation clock.

    Return the evidence instant, not a refreshed timestamp on later reads.
    The marker lives inside the trusted authoritative review-state boundary.
    """
    marker = entry.get("hold_recovery")
    if not isinstance(marker, dict) or set(marker) != {
        "scope_kind", "scope", "verified_at", "confirmed_at", "basis",
    }:
        raise ValueError("invalid HOLD recovery marker")
    if (marker["scope_kind"] != "PREFIX" or not isinstance(entry.get("prefix"), str)
            or marker["scope"] != entry["prefix"] or marker["basis"] != "FIXED_INPUT_WITHOUT_RETENTION"):
        raise ValueError("invalid HOLD recovery scope or basis")
    observed = utc(marker["verified_at"])
    confirmed = utc(marker["confirmed_at"])
    checked = utc(entry.get("checked_at"))
    if not observed <= confirmed <= checked or confirmed - observed > RECOVERY_TTL:
        raise ValueError("invalid HOLD recovery chronology")
    return observed


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def read_bytes(path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("oversized HOLD input")
    return raw


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def load_fixed_input_evidence(path, expected_sha256, dat_path):
    """Validate a trusted caller's independent pin, provenance and exact DAT coverage.

    The caller must obtain the pin independently from a verified producer.
    Freshness and failure chronology are checked by recovery_claim at dispatch.
    """
    import build_v41_overlay as b

    if not isinstance(expected_sha256, str) or not DIGEST.fullmatch(expected_sha256):
        raise ValueError("missing independent evidence pin")
    raw = read_bytes(path)
    if sha256(raw) != expected_sha256:
        raise ValueError("fixed-input evidence digest mismatch")
    envelope = decode(raw)
    if not isinstance(envelope, dict) or set(envelope) != {"schema", "provenance", "entries"}:
        raise ValueError("invalid fixed-input evidence envelope")
    if envelope["schema"] != "v42-fixed-input-recovery-v1":
        raise ValueError("invalid fixed-input evidence schema")
    provenance = envelope["provenance"]
    if not isinstance(provenance, dict) or set(provenance) != {
        "repository", "method", "source_commit", "snapshot_tag",
        "snapshot_manifest_sha256", "input_set_sha256", "without_retention_dat_sha256",
    }:
        raise ValueError("invalid fixed-input provenance fields")
    if (provenance["repository"] != "SpeedeMiner/Geoip-ru-server"
            or provenance["method"] != "INDEPENDENT_OFFLINE_REPLAY_WITHOUT_RETENTION"
            or not SHA.fullmatch(provenance["source_commit"])
            or not TAG.fullmatch(provenance["snapshot_tag"])
            or any(not DIGEST.fullmatch(provenance[key]) for key in (
                "snapshot_manifest_sha256", "input_set_sha256", "without_retention_dat_sha256",
            ))):
        raise ValueError("invalid fixed-input provenance")
    payload = read_bytes(dat_path)
    if sha256(payload) != provenance["without_retention_dat_sha256"]:
        raise ValueError("fixed-input DAT digest mismatch")
    with TemporaryDirectory() as directory:
        verified_dat = Path(directory) / DAT
        verified_dat.write_bytes(payload)
        sets = b.parse_geoip_dat(verified_dat)
    if set(sets) != {"RU", "PRIVATE"} or any(
        b.intersect(b.intervals(sets["RU"], v), b.intervals(sets["PRIVATE"], v)) for v in (4, 6)
    ):
        raise ValueError("invalid fixed-input RU/PRIVATE coverage")
    entries = envelope["entries"]
    if not isinstance(entries, dict) or len(entries) > MAX_ROWS:
        raise ValueError("invalid or oversized fixed-input evidence entries")
    ru = b.intervals(sets["RU"], 4)
    for scope, claim in entries.items():
        net = ipaddress.ip_network(scope, strict=True)
        if (str(net) != scope or net.version != 4 or net.prefixlen != 24
                or not net.is_global or net.is_multicast
                or not isinstance(claim, dict) or set(claim) != {
                    "scope_kind", "scope", "verified_at", "fixed_input_without_retention_covered",
                } or claim["scope_kind"] != "PREFIX" or claim["scope"] != scope
                or claim["fixed_input_without_retention_covered"] is not True):
            raise ValueError("invalid exact PREFIX fixed-input claim")
        utc(claim["verified_at"])
        if b.subtract(b.intervals((net,), 4), ru):
            raise ValueError("fixed-input DAT does not cover the entire PREFIX")
    return entries


def policy_entries(path):
    if not path.is_file():
        return {}
    raw = decode(read_bytes(path))
    if not isinstance(raw, dict) or set(raw) != {"schema", "entries"} or raw["schema"] != 1:
        raise ValueError("invalid HOLD policy schema")
    entries = raw["entries"]
    if not isinstance(entries, dict) or len(entries) > MAX_ROWS:
        raise ValueError("invalid or oversized HOLD policy")
    return entries


def evidence_fresh(scope, approval, first, now):
    evidence = approval["mandatory_evidence"]
    if not isinstance(evidence, dict) or set(evidence) != set(EVIDENCE_TTL):
        return False
    for kind, ttl in EVIDENCE_TTL.items():
        claim = evidence[kind]
        if not isinstance(claim, dict) or set(claim) != {"scope", "verified_at", "valid_until", "reference"}:
            return False
        verified, expiry = utc(claim["verified_at"]), utc(claim["valid_until"])
        reference = urlsplit(claim["reference"])
        if (claim["scope"] != scope or reference.scheme != "https" or not reference.hostname
                or reference.username or reference.password or not reference.path.strip("/")
                or not verified <= first <= now <= expiry <= verified + ttl):
            return False
    return True


def manifest_asset(raw):
    manifest = decode(raw)
    spec = manifest["assets"][DAT]
    if (not isinstance(spec, dict) or set(spec) != {"bytes", "sha256"}
            or type(spec["bytes"]) is not int or not 0 < spec["bytes"] <= MAX_BYTES
            or not DIGEST.fullmatch(spec["sha256"])):
        raise ValueError("invalid previous DAT manifest binding")
    return manifest, spec


def verified_ru(root, ref, pin):
    import build_v41_overlay as b
    if not SHA.fullmatch(ref) or not DIGEST.fullmatch(pin):
        raise ValueError("invalid previous release pin")
    directory = root / ref
    raw = read_bytes(directory / RELEASE_MANIFEST)
    if sha256(raw) != pin:
        raise ValueError("previous release manifest digest mismatch")
    _, spec = manifest_asset(raw)
    dat = directory / DAT
    payload = read_bytes(dat)
    if len(payload) != spec["bytes"] or sha256(payload) != spec["sha256"]:
        raise ValueError("previous DAT digest mismatch")
    sets = b.parse_geoip_dat(dat)
    if set(sets) != {"RU", "PRIVATE"} or any(
        b.intersect(b.intervals(sets["RU"], v), b.intervals(sets["PRIVATE"], v)) for v in (4, 6)
    ):
        raise ValueError("invalid previous RU/PRIVATE coverage")
    return b.intervals(sets["RU"], 4)


def evaluate(retentions, *, policy_path=POLICY, context_dir=None, review_date):
    """Return (eligible exact /24s, deterministic diagnostic record or None).

    The runner context is a trusted input boundary, prepared from published
    release refs and the authoritative state branch, never from a TSV claim.
    """
    import build_v41_overlay as b

    approvals = policy_entries(policy_path)
    if not approvals:
        return set(), None
    report = {
        "schema": 1,
        "policy_sha256": sha256(read_bytes(policy_path)),
        "context": None,
        "authorized": [],
        "denied": {},
    }
    eligible = set()
    if context_dir is None or not (context_dir / "context.json").is_file():
        report["denied"] = {scope: "verified inputs unavailable" for scope in sorted(approvals)}
        return eligible, report
    try:
        context = decode(read_bytes(context_dir / "context.json"))
        now = utc(context["effective_as_of"])
        if now.date() != review_date:
            raise ValueError("HOLD instant and policy review date differ")
        prior = context["previous_release"]
        state_ref = context["state_commit"]
        pins = context["release_manifests"]
        published_at = context["published_at"]
        if (not SHA.fullmatch(prior) or not SHA.fullmatch(state_ref)
                or not isinstance(pins, dict) or len(pins) > MAX_ROWS + 1
                or not isinstance(published_at, dict) or set(published_at) != set(pins)
                or utc(published_at[prior]) > now):
            raise ValueError("invalid HOLD context")
        state_raw = read_bytes(context_dir / STATE_FILE)
        if sha256(state_raw) != context["state_sha256"]:
            raise ValueError("review-state digest mismatch")
        state = decode(state_raw)
        if state.get("schema") != "v42-review-state-v1" or not isinstance(state.get("entries"), dict):
            raise ValueError("invalid review state schema")
        current_ru = verified_ru(context_dir, prior, pins[prior])
        report["context"] = context
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        report["denied"] = {scope: "invalid verified context" for scope in sorted(approvals)}
        return eligible, report

    cache = {prior: current_ru}
    by_scope = {str(net): (net, row) for net, row in retentions.items()}
    for scope, approval in sorted(approvals.items()):
        reason = "malformed or unverified approval"
        try:
            net, row = by_scope[scope]
            if not isinstance(approval, dict) or set(approval) != {
                "previous_release", "snapshot_tag", "previous_manifest_sha256",
                "first_failed_at", "mandatory_evidence",
            }:
                raise ValueError("invalid approval schema")
            initial = approval["previous_release"]
            if (initial != row["previous_release"] or not SHA.fullmatch(initial)
                    or not TAG.fullmatch(approval["snapshot_tag"])
                    or pins[initial] != approval["previous_manifest_sha256"]):
                raise ValueError("unbound initial release")
            first = utc(approval["first_failed_at"])
            if utc(published_at[initial]) > first:
                raise ValueError("initial snapshot was not published before the first failure")
            entry = state["entries"]["v41-temporary-release-retention.tsv:" + scope]
            checked = utc(entry["checked_at"])
            reason = "first failure missing, changed, or not a transient failure"
            if (entry.get("prefix") != scope or utc(entry.get("first_failed_at")) != first
                    or entry.get("decision") not in {
                        "EVIDENCE_INSUFFICIENT", "SOURCE_UNAVAILABLE", "UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE",
                    }
                    or entry.get("status") not in {
                        "SOURCE_UNAVAILABLE", "INDEPENDENT_DIRECT_REQUIRED", "UNKNOWN", "NEEDS_RECHECK", "STALE_EVIDENCE",
                    }
                    or entry.get("hold_failure_state") not in (None, "FAILURE_WINDOW_OPEN")
                    or not first <= checked <= now):
                raise ValueError(reason)
            if "hold_recovery" in entry:
                reason = "invalid recovery marker or approval belongs to a recovered failure epoch"
                if recovery_watermark(entry) >= first:
                    raise ValueError(reason)
            reason = "HOLD window expired or future"
            if not timedelta(0) <= now - first <= timedelta(hours=48):
                raise ValueError(reason)
            reason = "mandatory evidence missing, stale, or out of scope"
            if not evidence_fresh(scope, approval, first, now):
                raise ValueError(reason)
            reason = "previous confirmed DIRECT does not contain the entire scope"
            if initial not in cache:
                cache[initial] = verified_ru(context_dir, initial, pins[initial])
            target = b.intervals((net,), 4)
            if b.subtract(target, cache[initial]) or b.subtract(target, current_ru):
                raise ValueError(reason)
            eligible.add(net)
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            report["denied"][scope] = reason
    report["authorized"] = sorted(map(str, eligible))
    return eligible, report


def build_hold(retentions, *, reduced, review_date):
    if not reduced:
        return set(), None
    raw = os.environ.get("V42_HOLD_INPUTS")
    return evaluate(retentions, policy_path=POLICY, context_dir=Path(raw) if raw else None, review_date=review_date)


def verify_hold(registry, manifest, *, reduced):
    import build_v41_overlay as b
    from v41_direct_admission import effective_as_of
    rows = b.read_temporary_retention(registry) if registry is not None else {}
    eligible, expected = build_hold(rows, reduced=reduced, review_date=effective_as_of())
    if manifest.get("temporary_hold") != expected:
        raise ValueError("HOLD approval/context provenance mismatch")
    return eligible
