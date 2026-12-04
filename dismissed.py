"""Preserve the eight reviewed CodeQL test-fixture dismissals during migration."""

from urllib.parse import urlencode

from script_intake import decode_json


RULE = "rust/hard-coded-cryptographic-value"
SOURCE = "crates/core/src/realtime_signing.rs"
BLOB = "55542866a7b7ca856d4af11a869193091e0a0875"
# GitHub default analysis 2318633575. Alerts 264–271 were dismissed as used in tests.
ACCEPTED = {
    (54, 44, 54, 69), (79, 44, 79, 69), (56, 55, 56, 65), (71, 58, 71, 68),
    (73, 54, 73, 64), (81, 55, 81, 62), (85, 50, 85, 57), (87, 61, 87, 68),
}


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
            if match in ACCEPTED:
                occurrences.add(match)
    if not occurrences:
        return 0
    contents = api(f"contents/{SOURCE}?{urlencode({'ref': head})}")
    if (contents["type"], contents["path"], contents["sha"]) != ("file", SOURCE, BLOB):
        return 0
    return len(occurrences)
