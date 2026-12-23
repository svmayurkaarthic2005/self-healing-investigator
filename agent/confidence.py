"""Code rules that decide confidence. No imports from the rest of the agent."""


def confidence(flags: dict, coverage: dict, replay: str) -> str:
    """coverage: {source: status} for the sources this claim needs.
    replay: "confirmed" | "refuted" | "not_run"
    returns "high" | "medium" | "insufficient"
    """
    if replay == "refuted":
        return "insufficient"
    named = bool(flags.get("error_names_object"))
    confirmed = replay == "confirmed"
    if named and confirmed:
        return "medium" if "missing" in coverage.values() else "high"
    if named or confirmed:
        return "medium"
    return "insufficient"  # time and lineage only
