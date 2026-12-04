"""Preserve the eight reviewed CodeQL test-fixture dismissals during migration."""

import hashlib
import json
from urllib.parse import urlencode

from script_intake import decode_json


RULE = "rust/hard-coded-cryptographic-value"
SOURCE = "crates/core/src/realtime_signing.rs"
SOURCE_BLOBS = {
    SOURCE: "55542866a7b7ca856d4af11a869193091e0a0875",
    "crates/core/src/secret.rs": "0d438fb27532b2254ae6df2afd469193162aea74",
    "crates/core/src/internal_actions.rs": "a68c887278455a09e9bbd745c55a1ccda7a48182",
}
# GitHub default analysis 2318633575 dismissed alerts 264–271 as used in tests.
# These hashes capture the matching locations and flows in verified canary artifact 15876961216.
ACCEPTED = {
    (54, 44, 54, 69): "833a121a550195eb14322a3bf419d06a3182ea37b1e787a04a20d70108b183f5",
    (56, 55, 56, 65): "99b481f64de9015d2a8632a6339510d29793ef149e4e2c30fbb6e05082a59097",
    (71, 58, 71, 68): "fe62223e03bdb386f2f83ab5d13b1b37f75a527cd8120e5d8c9a4b5d555b27d0",
    (73, 54, 73, 64): "a37dd84e8fa9f29b4eb94f6e1f21d02fc4a8d9ff52b1014174c6f05ae1f4a179",
    (79, 44, 79, 69): "fc57b16338710d45d0a3b10c6b219e44fba41fcba8683db6ddbb6c49a9dc9b62",
    (81, 55, 81, 62): "25130379851de5262a730c2170bcf2de786f0369ba1ef08b89c4832d4bf6b2ca",
    (85, 50, 85, 57): "e3e3f6f80bc2394690979bcf99bb84c7c9e6b853586bc86109b2e60e0aa4b07c",
    (87, 61, 87, 68): "bf6c83ec9680143eec844a53abb2c96bd92d87cde62a34174b01b11893a4b537",
}


def canonical_locations(value):
    if isinstance(value, list):
        return [canonical_locations(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {key: canonical_locations(item) for key, item in value.items()}
    if "artifactLocation" in result:
        result["artifactLocation"].pop("index", None)
    for key in ("region", "contextRegion"):
        if key in result and "startLine" in result[key]:
            result[key].setdefault("endLine", result[key]["startLine"])
    return result


def context_digest(result):
    def encode(value):
        return json.dumps(canonical_locations(value), sort_keys=True, separators=(",", ":"))

    # Sort independent flows, preserving each flow's ordered thread locations.
    context = (
        encode(result["locations"]),
        encode(result.get("relatedLocations", [])),
        sorted(encode(flow) for flow in result.get("codeFlows", [])),
    )
    return hashlib.sha256(json.dumps(context, separators=(",", ":")).encode()).hexdigest()


def dismissed_rust_results(api, head, directory):
    run, = decode_json((directory / "rust.sarif").read_bytes())["runs"]
    occurrences = set()
    for result in run["results"]:
        if result["ruleId"] != RULE or len(result.get("locations", ())) != 1:
            continue
        # The scanner has already checked each rule reference and severity.
        # An allowance may only remove a finding that actually failed the threshold.
        reference = result.get("rule", {})
        extension = reference.get("toolComponent", {}).get("index", -1)
        tool = run["tool"]["driver"] if extension == -1 else run["tool"]["extensions"][extension]
        rule = tool["rules"][reference.get("index", result.get("ruleIndex"))]
        level = result.get("level", rule.get("defaultConfiguration", {}).get("level", "warning"))
        severity = rule.get("properties", {}).get("security-severity")
        if level != "error" and (severity is None or float(severity) < 7):
            continue
        physical = result["locations"][0]["physicalLocation"]
        artifact = physical["artifactLocation"]
        if (artifact.get("uriBaseId"), artifact.get("uri")) == ("%SRCROOT%", SOURCE):
            region = physical["region"]
            start = region.get("startLine")
            # SARIF omits endLine when the region begins and ends on the same line.
            match = (start, region.get("startColumn"), region.get("endLine", start), region.get("endColumn"))
            if match in ACCEPTED and context_digest(result) == ACCEPTED[match]:
                occurrences.add(match)
    if not occurrences:
        return 0
    for path, blob in SOURCE_BLOBS.items():
        contents = api(f"contents/{path}?{urlencode({'ref': head})}")
        if (contents["type"], contents["path"], contents["sha"]) != ("file", path, blob):
            return 0
    return len(occurrences)
