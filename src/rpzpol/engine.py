"""Response policy zones: query, client matching, precedence and actions."""

from __future__ import annotations

import hashlib
import json

ERROR = "zone refused"
STAGES = ("qname", "client", "zone", "action", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
TRIGGERS = ("qname", "client-ip", "ip", "nsdname", "nsip")
ACTIONS = ("nxdomain", "nodata", "passthru", "drop", "tcp-only", "local-data")
QTYPES = ("A", "AAAA", "CNAME", "TXT", "MX")
RESPONSE_ONLY = ("ip", "nsip", "nsdname")
MAX_ENTRIES = 12


def _text(value, limit, allow_empty=False):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not value and not allow_empty:
        raise ValueError(ERROR)
    if len(value) > limit:
        raise ValueError(ERROR)
    return value


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _domain(value):
    text = _text(value, 96)
    if text != text.lower() or text.count(".") < 1:
        raise ValueError(ERROR)
    for label in text.split("."):
        if not label or len(label) > 63:
            raise ValueError(ERROR)
        if any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-" for char in label):
            raise ValueError(ERROR)
    return text


def _ip4(value):
    parts = value.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    total = 0
    for part in parts:
        if not part.isdigit() or (len(part) > 1 and part[0] == "0"):
            raise ValueError(ERROR)
        number = int(part)
        if not 0 <= number <= 255:
            raise ValueError(ERROR)
        total = total * 256 + number
    return total


def _cidr(value):
    if "/" not in value:
        raise ValueError(ERROR)
    body, _, length = value.partition("/")
    if not length.isdigit():
        raise ValueError(ERROR)
    prefix = int(length)
    if not 0 <= prefix <= 32:
        raise ValueError(ERROR)
    return _ip4(body), prefix


def _within(address, network, prefix):
    mask = 0 if prefix == 0 else ((1 << prefix) - 1) << (32 - prefix)
    return (address & mask) == (network & mask)


def canonical_zone(raw):
    """Serialize a zone input into the bytes the secondary compares."""
    return json.dumps(
        raw, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(raw):
    """Derive the lowercase hexadecimal digest of a zone input."""
    return hashlib.sha256(canonical_zone(raw)).hexdigest()


def profile(policy=DEFAULT_POLICY):
    """Report the RPZ vocabulary and the zone budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "triggers": list(TRIGGERS),
        "actions": list(ACTIONS),
        "qtypes": list(QTYPES),
        "max_entries": MAX_ENTRIES,
        "stages": list(STAGES),
    }


def parse_query(raw):
    """Validate the envelope, the query name, the type and the client."""
    if not isinstance(raw, dict) or set(raw) != {"qname", "qtype", "client_ip", "zone"}:
        raise ValueError(ERROR)
    qname = _text(raw["qname"], 96)
    if "*" in qname:
        raise ValueError(ERROR)
    qname = _domain(qname)
    qtype = _text(raw["qtype"], 8)
    if qtype not in QTYPES:
        raise ValueError(ERROR)
    client_text = _text(raw["client_ip"], 15)
    client = _ip4(client_text)
    if not isinstance(raw["zone"], list):
        raise ValueError(ERROR)
    return {
        "state": "qname",
        "stage": "qname",
        "stages": list(STAGES[:1]),
        "qname": qname,
        "qtype": qtype,
        "client_text": client_text,
        "client": client,
        "source": raw,
        "entries": [],
        "matched": "",
        "action": "",
        "result": "",
        "weak": False,
        "policy": DEFAULT_POLICY,
    }


def check_zone(state):
    """Check the zone entry fields and the local data rules."""
    if state.get("state") != "qname":
        return state
    raw = state["source"]["zone"]
    if not 1 <= len(raw) <= MAX_ENTRIES:
        raise ValueError(ERROR)
    entries = []
    for item in raw:
        if not isinstance(item, dict) or set(item) != {"trigger", "key", "action", "data"}:
            raise ValueError(ERROR)
        trigger = _text(item["trigger"], 12)
        if trigger not in TRIGGERS:
            raise ValueError(ERROR)
        action = _text(item["action"], 12)
        if action not in ACTIONS:
            raise ValueError(ERROR)
        key = _text(item["key"], 96)
        data = _text(item["data"], 96, allow_empty=True)
        if action == "local-data":
            if not data:
                raise ValueError(ERROR)
        elif data:
            raise ValueError(ERROR)
        entries.append({"trigger": trigger, "key": key, "action": action, "data": data})
    out = dict(state)
    out["entries"] = entries
    out["state"] = "client"
    out["stage"] = "client"
    out["stages"] = list(STAGES[:2])
    return out


def match_zone(state):
    """Validate trigger keys and precompute the match material."""
    if state.get("state") != "client":
        return state
    prepared = []
    for index, item in enumerate(state["entries"]):
        trigger = item["trigger"]
        entry = dict(item)
        entry["index"] = index
        if trigger == "qname":
            if item["key"].startswith("*."):
                suffix = item["key"][1:]
                _domain(suffix[1:])
                entry["kind"] = "wildcard"
                entry["suffix"] = suffix
            else:
                entry["kind"] = "exact"
                entry["name"] = _domain(item["key"])
        elif trigger in ("client-ip", "ip", "nsip"):
            network, prefix = _cidr(item["key"])
            entry["network"] = network
            entry["prefix"] = prefix
            entry["kind"] = "cidr"
        else:
            entry["kind"] = "name"
            entry["name"] = _domain(item["key"])
        prepared.append(entry)
    out = dict(state)
    out["entries"] = prepared
    out["state"] = "zone"
    out["stage"] = "zone"
    out["stages"] = list(STAGES[:3])
    return out


def _candidate(state, entry):
    trigger = entry["trigger"]
    if trigger == "qname":
        if entry["kind"] == "exact":
            if state["qname"] == entry["name"]:
                return (0, len(entry["name"]))
            return None
        if state["qname"].endswith(entry["suffix"]) and state["qname"] != entry["suffix"][1:]:
            return (1, -len(entry["suffix"]))
        return None
    if trigger == "client-ip":
        if _within(state["client"], entry["network"], entry["prefix"]):
            return (2, -entry["prefix"])
        return None
    return None


def resolve_action(state, policy=DEFAULT_POLICY):
    """Pick the most specific match and judge the resulting action."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "zone":
        return state
    candidates = []
    for entry in state["entries"]:
        found = _candidate(state, entry)
        if found is not None:
            candidates.append((found[0], found[1], entry["index"], entry))
    if not candidates:
        if policy == "strict":
            raise ValueError(ERROR)
        out = dict(state)
        out["matched"] = "none"
        out["action"] = "none"
        out["result"] = "allow"
        out["weak"] = True
        out["policy"] = policy
        out["state"] = "resolved"
        out["stage"] = "action"
        out["stages"] = list(STAGES[:4])
        return out
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))
    chosen = candidates[0][3]
    if chosen["action"] == "passthru":
        if policy == "strict":
            raise ValueError(ERROR)
        result = "allow"
    else:
        result = chosen["action"]
    weak = chosen["action"] in ("passthru", "tcp-only")
    out = dict(state)
    out["matched"] = "%s:%s" % (chosen["trigger"], chosen["key"])
    out["action"] = chosen["action"]
    out["result"] = result
    out["weak"] = weak
    out["policy"] = policy
    out["state"] = "resolved"
    out["stage"] = "action"
    out["stages"] = list(STAGES[:4])
    return out


def _refuse(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "qname": "",
        "matched": "",
        "result": "",
        "weak": False,
    }


def run_policy(raw, policy=DEFAULT_POLICY):
    """Walk qname, client, zone, action and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_query(raw)
    except ValueError:
        return _refuse("qname", "query_malformed")
    try:
        checked = check_zone(parsed)
    except ValueError:
        return _refuse("client", "zone_refused")
    try:
        matched = match_zone(checked)
    except ValueError:
        return _refuse("zone", "trigger_refused")
    try:
        resolved = resolve_action(matched, policy)
    except ValueError:
        return _refuse("action", "action_denied")
    return {
        "state": "resolved",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "qname": resolved["qname"],
        "matched": resolved["matched"],
        "action": resolved["action"],
        "result": resolved["result"],
        "weak": resolved["weak"],
        "policy": policy,
    }