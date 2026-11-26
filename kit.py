#!/usr/bin/env python3
"""
siem-onboarding-kit - log-source onboarding guides and an onboarding planner for
Google SecOps, Microsoft Sentinel, Splunk and IBM QRadar.

Commands
  python kit.py validate                      check every sources/*.toml profile
  python kit.py docs                          render docs/sources/*.md and docs/SOURCES.md
  python kit.py plan inventory.csv [options]  plan an onboarding: sizing, detections, ATT&CK coverage
  python kit.py export-kql OUT_DIR            write Sentinel health checks as YAML (for the KQL validator)

Planner options
  --kql-dir PATH       detections/ folder of sentinel-kql-detections (local clone)
  --yaral-json PATH    docs/rules.json of open-yaral-detections (local clone)
  --out FILE           write the Markdown report to FILE (default: stdout)

Python 3.11+ standard library only (uses tomllib).
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCES_DIR = ROOT / "sources"
SIEMS = [("secops", "Google SecOps"), ("sentinel", "Microsoft Sentinel"), ("splunk", "Splunk"), ("qradar", "IBM QRadar")]
HEALTH_LANG = {"secops": "", "sentinel": "kql", "splunk": "spl", "qradar": "sql"}
PRIORITY = {1: "P1 - onboard first", 2: "P2 - high value", 3: "P3 - when mature"}
REQUIRED = ["id", "name", "category", "priority", "why", "collect", "config", "ingest", "sizing", "fields", "health", "quality", "detections", "sample"]
# Tables / functions that enrich detections but are not a log source of their own
ENRICHMENT = {"ThreatIntelIndicators": "Threat intelligence indicators (TI connectors / TAXII)",
              "IdentityInfo": "UEBA (enable User and Entity Behavior Analytics)",
              "_GetWatchlist": "Sentinel watchlists (e.g. VIPUsers, SensitiveSites)"}
LINK_KQL = "https://github.com/rizwancyberlock-svg/sentinel-kql-detections"
LINK_YARAL = "https://github.com/rizwancyberlock-svg/open-yaral-detections"


@dataclass
class Source:
    data: dict
    path: Path

    def __getattr__(self, item):
        try:
            return self.data[item]
        except KeyError as e:
            raise AttributeError(item) from e

    @property
    def units(self) -> list[tuple[str, float, float]]:
        return [(u[0], float(u[1]), float(u[2])) for u in self.data["sizing"]["units"]]


def load_sources() -> list[Source]:
    out = []
    for p in sorted(SOURCES_DIR.glob("*.toml")):
        with p.open("rb") as fh:
            out.append(Source(tomllib.load(fh), p))
    return out


# ---------------------------------------------------------------- validate

def validate(sources: list[Source]) -> list[str]:
    errors, ids = [], set()
    for s in sources:
        d, name = s.data, s.path.name
        for k in REQUIRED:
            if k not in d:
                errors.append(f"{name}: missing '{k}'")
        if errors and errors[-1].startswith(name):
            continue
        if d["id"] != s.path.stem:
            errors.append(f"{name}: id must equal file name")
        if d["id"] in ids:
            errors.append(f"{name}: duplicate id")
        ids.add(d["id"])
        if d["priority"] not in PRIORITY:
            errors.append(f"{name}: priority must be 1-3")
        for key, _ in SIEMS:
            if not d["ingest"].get(key):
                errors.append(f"{name}: ingest.{key} missing")
            if not d["health"].get(key, "").strip():
                errors.append(f"{name}: health.{key} missing")
        for row in d["collect"]:
            if len(row) != 2:
                errors.append(f"{name}: collect rows need [what, why]")
        for row in d["fields"]["rows"]:
            if len(row) != 5:
                errors.append(f"{name}: field rows need [concept, UDM, Sentinel, Splunk, QRadar]")
        for u in d["sizing"]["units"]:
            if len(u) != 3 or not (0 <= float(u[1]) <= float(u[2])):
                errors.append(f"{name}: sizing unit must be [name, eps_low, eps_high] with low <= high")
        if not d["detections"].get("kql") and not d["detections"].get("yaral"):
            errors.append(f"{name}: detections must list kql tables and/or yaral areas")
    return errors


# ---------------------------------------------------------------- docs

def md_table(header: list[str], rows: list[list[str]]) -> list[str]:
    esc = lambda c: str(c).replace("|", "\\|")  # noqa: E731
    return ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)] + ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows]


def render_source(s: Source) -> str:
    d = s.data
    out = [f"# {d['name']}", "", f"**Category:** {d['category']} · **Priority:** {PRIORITY[d['priority']]}", "",
           f"> {d['why']}", "", "## What to collect", ""]
    out += md_table(["Event / table", "Why it matters"], d["collect"])
    out += ["", "## Configure the source", ""] + [f"{i}. {c}" for i, c in enumerate(d["config"], 1)]
    if d.get("noise"):
        out += ["", "## Noise to manage", ""] + [f"- {n}" for n in d["noise"]]
    out += ["", "## Ingest it", ""] + md_table(["SIEM", "How"], [[label, d["ingest"][k]] for k, label in SIEMS])
    out += ["", "## Sizing (rule of thumb - measure during the pilot)", ""]
    b = d["sizing"]["event_bytes"]
    rows = []
    for unit, lo, hi in s.units:
        rows.append([unit, f"{lo:g} - {hi:g}", f"{lo * b * 86400 / 1e9:.2f} - {hi * b * 86400 / 1e9:.2f}"])
    out += md_table(["Per", "EPS", "GB / day"], rows) + ["", f"Average event size assumed: ~{b} bytes."]
    out += ["", "## Field mapping", ""] + md_table(["Concept", "SecOps UDM", "Sentinel", "Splunk CIM", "QRadar"], d["fields"]["rows"])
    out += ["", "## Health checks", "", "Run these after onboarding and keep them on a dashboard: a source that goes silent is a blind spot.", ""]
    for k, label in SIEMS:
        out += [f"**{label}**", "", f"```{HEALTH_LANG[k]}", d["health"][k].strip(), "```", ""]
    out += ["## Acceptance checks", ""] + [f"- [ ] {c}" for c in d["quality"]["checks"]]
    det = d["detections"]
    out += ["", "## Detections this source unlocks", ""]
    if det.get("kql"):
        out.append(f"- **Microsoft Sentinel** ([sentinel-kql-detections]({LINK_KQL})): rules using {', '.join(f'`{t}`' for t in det['kql'])}")
    if det.get("yaral"):
        out.append(f"- **Google SecOps** ([open-yaral-detections]({LINK_YARAL})): rules under {', '.join(f'`rules/{a}`' for a in det['yaral'])}")
    out += ["", "Run `python kit.py plan` with your inventory to see exact rule counts and ATT&CK coverage.", "",
            f"## Sample event ({d['sample']['format']})", "", "Synthetic example - all names and addresses are fictitious.", "",
            "```", d["sample"]["log"].strip(), "```", "", "[← All log sources](../SOURCES.md)", ""]
    return "\n".join(out)


def render_index(sources: list[Source]) -> str:
    out = ["# Log source catalog", "", "> Generated by `python kit.py docs` from `sources/*.toml`. Do not edit by hand.", "",
           f"**{len(sources)} log sources** with collection guidance, ingestion steps for 4 SIEMs, field mappings, health checks and sizing.", ""]
    rows = []
    for s in sorted(sources, key=lambda x: (x.priority, x.category, x.name)):
        lo = min(u[1] for u in s.units)
        hi = max(u[2] for u in s.units)
        rows.append([f"[{s.name}](sources/{s.id}.md)", s.category, f"P{s.priority}", f"{lo:g} - {hi:g} EPS / unit"])
    out += md_table(["Log source", "Category", "Priority", "Sizing range"], rows)
    out += ["", "Priorities: **P1** onboard first (highest detection value per GB), **P2** high value, **P3** when the basics are solid.", ""]
    return "\n".join(out)


def cmd_docs(sources: list[Source]) -> None:
    (ROOT / "docs" / "sources").mkdir(parents=True, exist_ok=True)
    for s in sources:
        (ROOT / "docs" / "sources" / f"{s.id}.md").write_text(render_source(s), encoding="utf-8", newline="\n")
    (ROOT / "docs" / "SOURCES.md").write_text(render_index(sources), encoding="utf-8", newline="\n")
    print(f"rendered {len(sources)} source guides + docs/SOURCES.md")


# ---------------------------------------------------------------- planner

@dataclass
class Detection:
    name: str
    library: str
    techniques: list[str]
    requires: set[str] = field(default_factory=set)   # KQL tables or YARA-L area
    enrichment: set[str] = field(default_factory=set)


def load_kql(kql_dir: Path, known: set[str]) -> list[Detection]:
    tokens = known | set(ENRICHMENT)
    rx = re.compile(r"\b(" + "|".join(sorted(map(re.escape, tokens), key=len, reverse=True)) + r")\b")
    out = []
    for p in sorted(kql_dir.rglob("*.yaml")):
        text = p.read_text(encoding="utf-8")
        name = re.search(r"^name:\s*(.+)$", text, re.M).group(1).strip()
        query = text.split("\nquery: |", 1)[1].split("\nentityMappings:", 1)[0] if "\nquery: |" in text else ""
        techs = re.findall(r"^\s+-\s+(T\d{4}(?:\.\d{3})?)\s*$", text.split("relevantTechniques:", 1)[1].split("\nquery:", 1)[0], re.M) if "relevantTechniques:" in text else []
        used = set(rx.findall(query))
        out.append(Detection(name, "kql", techs, used - set(ENRICHMENT), used & set(ENRICHMENT)))
    return out


def load_yaral(path: Path) -> list[Detection]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [Detection(r["name"], "yaral", [t for t in r["techniques"] if t != "Multiple"], {r["area"]})
            for r in data["rules"] if r.get("status") != "deprecated"]


def enabled(det: Detection, kql_tables: set[str], yaral_areas: set[str]) -> bool:
    if det.library == "kql":
        return bool(det.requires) and det.requires <= kql_tables
    area = next(iter(det.requires))
    return any(area == a or area.startswith(a + "/") for a in yaral_areas)


def plan(sources: list[Source], inventory: list[dict], kql: list[Detection], yaral: list[Detection]) -> dict:
    by_id = {s.id: s for s in sources}
    chosen: dict[str, Source] = {}
    sizing = []
    for row in inventory:
        sid = row["source_id"].strip()
        if sid not in by_id:
            raise SystemExit(f"unknown source_id '{sid}' (see sources/*.toml)")
        s = by_id[sid]
        unit_name = row.get("unit", "").strip().lower()
        unit = next((u for u in s.units if unit_name and unit_name in u[0].lower()), s.units[0])
        count = float(row.get("count") or 1)
        lo, hi = unit[1] * count, unit[2] * count
        b = s.sizing["event_bytes"]
        sizing.append({"source": s.name, "unit": unit[0], "count": count, "eps_lo": lo, "eps_hi": hi,
                       "gb_lo": lo * b * 86400 / 1e9, "gb_hi": hi * b * 86400 / 1e9})
        chosen[sid] = s

    def coverage(ids: set[str]) -> tuple[list[Detection], list[Detection]]:
        tables = {t for i in ids for t in by_id[i].detections.get("kql", [])}
        areas = {a for i in ids for a in by_id[i].detections.get("yaral", [])}
        return ([d for d in kql if enabled(d, tables, areas)], [d for d in yaral if enabled(d, tables, areas)])

    k_on, y_on = coverage(set(chosen))
    techniques = {t for d in k_on + y_on for t in d.techniques}
    recs = []
    for sid, s in by_id.items():
        if sid in chosen:
            continue
        k2, y2 = coverage(set(chosen) | {sid})
        t2 = {t for d in k2 + y2 for t in d.techniques}
        recs.append({"source": s, "new_kql": len(k2) - len(k_on), "new_yaral": len(y2) - len(y_on), "new_techniques": len(t2 - techniques)})
    recs.sort(key=lambda r: (-r["new_techniques"], -(r["new_kql"] + r["new_yaral"]), r["source"].priority))
    enrichment = defaultdict(int)
    for d in k_on:
        for e in d.enrichment:
            enrichment[e] += 1
    value = {sid: sum(len(x) for x in coverage({sid})) for sid in chosen}
    ordered = sorted(chosen.values(), key=lambda s: (s.priority, -value[s.id], s.name))
    return {"chosen": ordered, "value": value, "sizing": sizing, "kql": k_on, "yaral": y_on, "techniques": techniques,
            "kql_total": len(kql), "yaral_total": len(yaral), "recommendations": recs[:5], "enrichment": dict(enrichment)}


def render_plan(p: dict, client: str) -> str:
    eps_lo = sum(x["eps_lo"] for x in p["sizing"]); eps_hi = sum(x["eps_hi"] for x in p["sizing"])
    gb_lo = sum(x["gb_lo"] for x in p["sizing"]); gb_hi = sum(x["gb_hi"] for x in p["sizing"])
    out = [f"# Onboarding plan - {client}", "",
           "| Metric | Value |", "|---|---|",
           f"| Log sources | {len(p['chosen'])} |",
           f"| Estimated volume | {eps_lo:,.0f} - {eps_hi:,.0f} EPS · {gb_lo:,.1f} - {gb_hi:,.1f} GB/day |",
           f"| Sentinel detections enabled | {len(p['kql'])} / {p['kql_total']} |",
           f"| Google SecOps detections enabled | {len(p['yaral'])} / {p['yaral_total']} |",
           f"| MITRE ATT&CK techniques covered | {len(p['techniques'])} |", "",
           "## Sizing by source", "", "| Source | Unit | Count | EPS | GB/day |", "|---|---|---:|---:|---:|"]
    for x in p["sizing"]:
        out.append(f"| {x['source']} | {x['unit']} | {x['count']:g} | {x['eps_lo']:,.1f} - {x['eps_hi']:,.1f} | {x['gb_lo']:,.2f} - {x['gb_hi']:,.2f} |")
    out += ["", "Rule-of-thumb estimates. Validate with a 7-day pilot before committing licence or storage.", "",
            "## Onboarding order", ""]
    out += ["Priority first, then by how many detections each source enables on its own.", ""]
    for i, s in enumerate(p["chosen"], 1):
        out.append(f"{i}. **{s.name}** ({PRIORITY[s.priority]}, enables {p['value'][s.id]} detections) - guide: `docs/sources/{s.id}.md`")
    if p["enrichment"]:
        out += ["", "## Enrichment prerequisites (Sentinel)", "", "| Enrichment | Rules that use it |", "|---|---:|"]
        out += [f"| {ENRICHMENT[k]} | {v} |" for k, v in sorted(p["enrichment"].items())]
    out += ["", "## Best next log sources", "", "Ranked by additional ATT&CK techniques they would unlock with the current detection libraries.", "",
            "| Source | + techniques | + Sentinel rules | + SecOps rules |", "|---|---:|---:|---:|"]
    for r in p["recommendations"]:
        out.append(f"| {r['source'].name} | {r['new_techniques']} | {r['new_kql']} | {r['new_yaral']} |")
    out += ["", "## Detections enabled", "", f"<details><summary>Sentinel ({len(p['kql'])})</summary>", ""]
    out += [f"- {d.name}" for d in sorted(p["kql"], key=lambda d: d.name)] + ["", "</details>", "",
            f"<details><summary>Google SecOps ({len(p['yaral'])})</summary>", ""]
    out += [f"- `{d.name}`" for d in sorted(p["yaral"], key=lambda d: d.name)] + ["", "</details>", ""]
    return "\n".join(out)


def cmd_plan(sources: list[Source], args) -> None:
    with open(args.inventory, newline="", encoding="utf-8") as fh:
        inventory = [r for r in csv.DictReader(fh) if r.get("source_id", "").strip() and not r["source_id"].startswith("#")]
    known = {t for s in sources for t in s.detections.get("kql", [])}
    kql = load_kql(Path(args.kql_dir), known) if args.kql_dir else []
    yaral = load_yaral(Path(args.yaral_json)) if args.yaral_json else []
    report = render_plan(plan(sources, inventory, kql, yaral), args.client or Path(args.inventory).stem)
    if args.out:
        Path(args.out).write_text(report, encoding="utf-8", newline="\n")
        print(f"wrote {args.out}")
    else:
        print(report)


def cmd_export_kql(sources: list[Source], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for s in sources:
        q = s.health["sentinel"].strip("\n")
        body = "\n".join("  " + ln if ln.strip() else "" for ln in q.splitlines())
        (out_dir / f"{s.id}.yaml").write_text(f"name: {s.id} health check\nquery: |\n{body}\n", encoding="utf-8", newline="\n")
    print(f"exported {len(sources)} Sentinel health checks to {out_dir}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate")
    sub.add_parser("docs")
    pp = sub.add_parser("plan")
    pp.add_argument("inventory")
    pp.add_argument("--kql-dir")
    pp.add_argument("--yaral-json")
    pp.add_argument("--client")
    pp.add_argument("--out")
    ep = sub.add_parser("export-kql")
    ep.add_argument("out_dir", type=Path)
    args = ap.parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

    sources = load_sources()
    errors = validate(sources)
    if errors:
        for e in errors:
            print("ERROR  " + e)
        return 1
    if args.cmd == "validate":
        print(f"{len(sources)} source profiles valid")
    elif args.cmd == "docs":
        cmd_docs(sources)
    elif args.cmd == "plan":
        cmd_plan(sources, args)
    elif args.cmd == "export-kql":
        cmd_export_kql(sources, args.out_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
