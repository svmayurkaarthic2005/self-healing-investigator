"""Code rules that decide confidence. No imports from the rest of the agent."""


def confidence(flags: dict, coverage: dict, replay: str) -> str:
    """coverage: {source: status} for the sources this claim needs.
    replay: "confirmed" | "refuted" | "not_run"
    returns "high" | "medium" | "insufficient"
    """
    if replay == "refuted":
        return "insufficient"
    # the run's error names what changed, or shares a word with a change made just before the failures began
    named = bool(flags.get("error_names_object"))
    explains = bool(flags.get("explains_error"))
    confirmed = replay == "confirmed"
    if (named or explains) and confirmed:
        return "medium" if "missing" in coverage.values() else "high"
    # the failed run and a log both show the same external error: enough for medium, never high
    if named or explains or confirmed or flags.get("direct_error"):
        return "medium"
    return "insufficient"  # time and lineage only
