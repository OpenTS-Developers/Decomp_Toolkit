"""Conservative coverage of reviewed declarations and required emitted copies."""
import math

def fold_coverage(group, members, emissions, comparisons):
    by_member = {m["id"]: m for m in members}
    if len(by_member) != len(members):
        raise ValueError("Duplicate logical declaration identity")
    by_emission = {e["id"]: e for e in emissions}
    if len(by_emission) != len(emissions):
        raise ValueError("Duplicate emitted identity")
    verified = bool(group.get("verification_current"))
    results = []
    for emission in sorted(emissions, key=lambda e: e["id"]):
        if not emission["enabled"] or not emission["required"]:
            continue
        member = by_member[emission["member"]]
        result = comparisons.get(emission["id"], {})
        score = float(result.get("score", 0))
        if not math.isfinite(score) or not 0 <= score <= 100:
            raise ValueError("Invalid comparison score")
        established = verified and member["declaration"] == "verified"
        available = established and result.get("present", False) and result.get("complete", False)
        results.append({"emission": emission["id"], "member": member["id"],
            "score": score if available else 0.0, "present": bool(result.get("present", False)),
            "complete": bool(result.get("complete", False)), "established": established})
    logical = []
    for member in sorted(members, key=lambda m: m["id"]):
        if not verified or member["declaration"] != "verified":
            continue
        copies = [r for r in results if r["member"] == member["id"]]
        logical.append({"member": member["id"], "required_emissions": len(copies),
            "score": min((r["score"] for r in copies), default=0.0),
            "available": bool(copies) and all(r["present"] and r["complete"] for r in copies)})
    return {"physical_bytes": int(group["size"]), "score": min((r["score"] for r in results), default=0.0),
        "required_emissions": results, "logical_declarations": logical,
        "provisional_declarations": [m["id"] for m in members if m["declaration"] != "verified" or not verified]}

def self_test():
    group = {"size": 9, "verification_current": True}
    members = [{"id": "a", "declaration": "verified"}, {"id": "b", "declaration": "verified"}]
    emissions = [{"id": id, "member": member, "enabled": True, "required": True}
        for id, member in (("a-tu1", "a"), ("a-tu2", "a"), ("b-tu1", "b"))]
    comparisons = {e["id"]: {"present": True, "complete": True, "score": 100} for e in emissions}
    comparisons["b-tu1"]["score"] = 70
    result = fold_coverage(group, members, emissions, comparisons)
    assert result["physical_bytes"] == 9 and result["score"] == 70
    assert len(result["logical_declarations"]) == 2
    comparisons["b-tu1"]["complete"] = False
    assert fold_coverage(group, members, emissions, comparisons)["score"] == 0
    del comparisons["b-tu1"]
    assert fold_coverage(group, members, emissions, comparisons)["score"] == 0
    group["verification_current"] = False
    result = fold_coverage(group, members, emissions, comparisons)
    assert result["score"] == 0 and not result["logical_declarations"]
    print("Fold coverage checks passed: minimum, missing/stub zero, physical once, declaration once")
if __name__ == "__main__":
    self_test()
