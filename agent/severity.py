"""Severity and failure domain, by rule. No model."""
from .causes import PLAYBOOKS, classify, is_error
from .gaps import safe
from .load import ts

LEVELS = ["SEV1", "SEV2", "SEV3", "SEV4", "unassessed"]  # worst first
CRITICALITY = ("critical", "high", "normal", "non_production")
QUERIES = {
    "criticality": "SELECT criticality FROM component_catalog WHERE component = '{c}';",
    "sla_deadline": "SELECT sla_deadline FROM component_catalog WHERE component = '{c}';",
    "lineage": "SELECT component FROM lineage_edges WHERE depends_on = '{c}';",
}
# The one table from a change kind or a playbook class to a failure domain.
DOMAINS = {
    "change": {"sql": "transformation_bug", "schema": "data_contract", "config": "infrastructure",
               "infra": "infrastructure", "permission": "connectivity_permission", "code": "application_code"},
    "class": {name: name for name, _, _ in PLAYBOOKS},
}


def downstream(component, lineage):
    """Every component that depends on `component`, directly or indirectly, with the path to it."""
    paths = {component: [component]}
    queue = [component]
    for up in queue:  # the list grows while we walk it; a seen component is never queued again
        for name in sorted(lineage):
            if name not in paths and up in lineage[name].get("depends_on", []):
                paths[name] = paths[up] + [name]
                queue.append(name)
    del paths[component]
    return paths


def level(criticality, breached):
    if criticality == "critical":
        return "SEV1" if breached else "SEV2"
    if criticality == "high":
        return "SEV2" if breached else "SEV3"
    return "SEV3" if criticality == "normal" else "SEV4"


def severity(bundle, cause=None):
    """lowest rests on what is known; highest takes every unknown at its worst.

    Affected: the component named as cause (the alert's if none is), everything below it, and every alerted one.
    """
    alert, components = bundle["alert"], bundle["components"]
    start = cause or alert["component"]
    paths = {start: [start], **downstream(start, components)}
    for other in bundle.get("group", []):  # a grouped alert need not sit below the investigated one
        name = other["component"]
        for below, path in {name: [name], **downstream(name, components)}.items():
            paths.setdefault(below, path)
    facts, reasons = {}, []
    latest = max(ts(a["time"]) for a in [alert, *bundle.get("group", [])])
    for name, path in paths.items():
        info = components.get(name, {})
        criticality = info.get("criticality") if info.get("criticality") in CRITICALITY else None
        deadline = info.get("sla_deadline")
        breached = latest > ts(deadline) if deadline else None
        complete = bundle["coverage"].get(name, {}).get("lineage") == "complete"  # silence is not complete
        facts[name] = (criticality, breached, complete)
        sla = {None: "SLA unknown", True: "SLA breached", False: "SLA not passed at alert time"}[breached]
        reasons.append(f"{' -> '.join(path)}: criticality {criticality or 'unknown'}, {sla}")

    closed = all(complete for _, _, complete in facts.values())
    known = [level(c, b) for c, b, _ in facts.values() if c and c != "non_production"]
    if known:
        lowest = min(known, key=LEVELS.index)
    elif closed and all(c == "non_production" for c, _, _ in facts.values()):
        lowest = "SEV4"  # "only non_production" can be said only when nothing is unknown
    else:
        lowest = "unassessed"
    worst = {name: level(c or "critical", b is not False) for name, (c, b, _) in facts.items()}
    highest = min([*worst.values(), *([] if closed else ["SEV1"])], key=LEVELS.index)

    missing = []
    if lowest != highest:
        for name, (criticality, breached, complete) in facts.items():
            unknown = []
            if LEVELS.index(worst[name]) < LEVELS.index(lowest):
                if not criticality:
                    unknown.append(("criticality", f"criticality of {name} is unknown"))
                if breached is None and criticality in (None, "critical", "high"):
                    unknown.append(("sla_deadline", f"sla_deadline of {name} is unknown"))
            if not complete and lowest != "SEV1":
                unknown.append(("lineage", f"lineage below {name} is not declared complete"))
            missing += [{"unknown": text, "query": QUERIES[kind].format(c=safe(name))} for kind, text in unknown]
    return {"lowest": lowest, "highest": highest, "reasons": reasons,
            "evidence_ids": [alert["id"]] + [f"lineage:{name}" for name in paths], "missing": missing}


def lineage_records(bundle, ids):
    """The lineage entries that severity cites, as evidence records."""
    records = []
    for name in (i.removeprefix("lineage:") for i in ids if i.startswith("lineage:")):
        info = bundle["components"].get(name, {})
        text = (f"depends_on={info.get('depends_on', [])} criticality={info.get('criticality', 'not given')} "
                f"sla_deadline={info.get('sla_deadline', 'not given')}")
        records.append({"id": f"lineage:{name}", "source": "lineage", "component": name, "time": "",
                        "event_id": None, "kind": "lineage", "object": None, "text": text})
    return records


def failure_domain(bundle, winner, records):
    """The winner's domain; ambiguous if the errors behind it point somewhere else."""
    if not winner:
        return {"domain": "unknown", "domain_ambiguous": False, "evidence_ids": []}
    errors = [r for r in records if r["id"] in winner["evidence"] and is_error(r)]
    seen = {DOMAINS["class"].get(classify(r["text"])[0]) for r in errors} - {None}
    if winner.get("failure_class"):  # external errors, with or without a change that explains them
        domain = DOMAINS["class"].get(winner["failure_class"], "unknown")
    else:
        kind = next(c["kind"] for c in bundle["changes"] if c["id"] == winner["change_id"])
        domain = DOMAINS["change"].get(kind, "unknown")
    others = sorted(seen - {domain})
    return {"domain": domain, "domain_ambiguous": bool(others), "evidence_ids": winner["evidence"],
            **({"error_domains": others} if others else {})}


def sentence(result):
    low, high = result["lowest"], result["highest"]
    if low == high:
        return f"{low}."
    why = "; ".join(m["unknown"] for m in result["missing"])
    head = "Unassessed" if low == "unassessed" else f"At least {low}"
    return f"{head}, could be {high}: {why}."
