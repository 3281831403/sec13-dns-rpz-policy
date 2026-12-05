"""Public tests for the RPZ policy engine."""

from __future__ import annotations

import hashlib

import pytest

from rpzpol import (
    STAGES,
    canonical_zone,
    check_zone,
    digest_of,
    match_zone,
    parse_query,
    profile,
    resolve_action,
    run_policy,
)


def entry(trigger="qname", key="bad.example.com", action="nxdomain", data=""):
    return {"trigger": trigger, "key": key, "action": action, "data": data}


def query(qname="bad.example.com", qtype="A", client="10.1.2.3", zone=None):
    return {
        "qname": qname,
        "qtype": qtype,
        "client_ip": client,
        "zone": [entry()] if zone is None else list(zone),
    }


def checked(raw):
    return check_zone(parse_query(raw))


def matched(raw):
    return match_zone(check_zone(parse_query(raw)))


def test_profile_canonical_bytes_and_digest():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["triggers"] == ["qname", "client-ip", "ip", "nsdname", "nsip"]
    assert front["actions"][0] == "nxdomain"
    assert front["max_entries"] == 12
    assert canonical_zone({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    parsed = parse_query(query())
    assert parsed["state"] == "qname" and parsed["stages"] == ["qname"]
    assert parsed["qtype"] == "A"
    assert digest_of(query()) == hashlib.sha256(canonical_zone(query())).hexdigest()
    with pytest.raises(ValueError):
        profile("lax")


def test_query_and_zone_fields():
    with pytest.raises(ValueError):
        parse_query(query(qname="bad_name.example.com"))
    with pytest.raises(ValueError):
        parse_query(query(qtype="ANY"))
    with pytest.raises(ValueError):
        parse_query(query(client="10.1.2"))
    with pytest.raises(ValueError):
        parse_query(query(qname="Bad.example.com"))
    with pytest.raises(ValueError):
        checked(query(zone=[entry(action="nxdomain", data="192.0.2.1")]))
    with pytest.raises(ValueError):
        checked(query(zone=[entry(action="local-data", data="")]))
    with pytest.raises(ValueError):
        checked(query(zone=[entry(trigger="cname")]))
    with pytest.raises(ValueError):
        checked(query(zone=[entry(action="refuse")]))

    kept = checked(query(zone=[entry(action="local-data", data="192.0.2.1")]))
    assert kept["state"] == "client" and kept["stages"] == list(STAGES[:2])


def test_trigger_keys_and_cidr():
    with pytest.raises(ValueError):
        match_zone(checked(query(zone=[entry("client-ip", "10.1.0.0/33", "drop")])))
    with pytest.raises(ValueError):
        match_zone(checked(query(zone=[entry("qname", "*.Example.com", "drop")])))
    with pytest.raises(ValueError):
        match_zone(checked(query(zone=[entry("client-ip", "10.1.0.0", "drop")])))

    kept = match_zone(checked(query(zone=[entry("client-ip", "10.1.0.0/16", "drop")])))
    assert kept["state"] == "zone" and kept["stages"] == list(STAGES[:3])
    assert kept["entries"][0]["prefix"] == 16


def test_match_precedence_and_wildcards():
    zone = [
        entry("qname", "*.example.com", "nxdomain"),
        entry("qname", "bad.example.com", "drop"),
    ]
    picked = resolve_action(matched(query(zone=zone)), "strict")
    assert picked["action"] == "drop"
    assert picked["matched"] == "qname:bad.example.com"

    wild = resolve_action(
        matched(query(qname="evil.example.com", zone=[entry("qname", "*.example.com", "nxdomain")])),
        "strict",
    )
    assert wild["action"] == "nxdomain"

    with pytest.raises(ValueError):
        resolve_action(
            matched(query(qname="example.com", zone=[entry("qname", "*.example.com", "nxdomain")])),
            "strict",
        )

    client = resolve_action(
        matched(query(zone=[entry("client-ip", "10.1.0.0/16", "drop")])), "strict"
    )
    assert client["action"] == "drop"

    with pytest.raises(ValueError):
        resolve_action(matched(query(zone=[entry("client-ip", "192.0.2.0/24", "drop")])), "strict")


def test_policy_actions_and_verdicts():
    with pytest.raises(ValueError):
        resolve_action(matched(query(zone=[entry(action="passthru")])), "strict")
    soft = resolve_action(matched(query(zone=[entry(action="passthru")])), "relaxed")
    assert soft["result"] == "allow" and soft["weak"] is True
    assert soft["stages"] == list(STAGES[:4])

    out = run_policy(query(qname="*.example.com"), "relaxed")
    assert out["stage"] == "qname" and out["stages"] == ["qname"]
    out = run_policy(query(zone=[entry(action="local-data", data="")]), "relaxed")
    assert out["stage"] == "client" and out["stages"] == list(STAGES[:2])
    out = run_policy(query(zone=[entry("client-ip", "10.1.0.0/33", "drop")]), "relaxed")
    assert out["stage"] == "zone" and out["stages"] == list(STAGES[:3])
    out = run_policy(query(qname="example.com", zone=[entry("qname", "*.example.com")]), "strict")
    assert out["stage"] == "action" and out["stages"] == list(STAGES[:4])
    assert out["qname"] == "" and out["matched"] == ""

    good = run_policy(query(), "strict")
    assert good["state"] == "resolved" and good["stages"] == list(STAGES)
    assert good["action"] == "nxdomain" and good["result"] == "nxdomain"
    assert good["weak"] is False