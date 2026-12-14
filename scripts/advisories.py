"""Validate the advisory inventory and render its Markdown views offline."""

import argparse
import json
import re
import sys
from collections import Counter
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "docs/advisories.json"
BEGIN = "<!-- BEGIN generated advisories -->"
END = "<!-- END generated advisories -->"
NOTICE = "<!-- Generated from docs/advisories.json by scripts/advisories.py -->"
LABELS = {"full": "Full defense", "partial": "Partial defense", "none": "Not defensible"}
CVE = r"CVE-\d{4}-\d{4,}"
GHSA = r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
COLUMNS = {
    "id": "ID",
    "product": "Product",
    "score": "CVSS or severity",
    "cwe": "CWE",
    "summary": "Summary",
    "assessment": "Assessment",
    "source": "Source",
    "tests": "Related tests",
    "vendor": "Vendor status",
}
FIELDS = set(COLUMNS) | {"kind", "url", "archived", "status"}


def identifiers(record):
    """Include the upstream GHSA alias when a CVE links to a GitHub advisory."""
    return {record["id"], *re.findall(GHSA, record.get("url", ""))}


def patched(record):
    return record["status"] == "full" and bool(re.fullmatch(r"Patched(?:: .+)?", record.get("vendor", "")))


def validate_test(ref, root):
    if not isinstance(ref, str):
        raise TypeError("expected a test reference string")
    path, _, name = ref.partition("#")
    if not re.fullmatch(r"[\w/-]+_test\.go", path) or not re.fullmatch(r"Test\w+", name):
        raise ValueError(f"invalid test reference {ref}")
    file = root / path
    if not file.resolve().is_relative_to(root.resolve()) or not file.is_file():
        raise ValueError(f"missing test file {path}")
    if not re.search(rf"^func {name}\(\w*\s*\*testing\.T\)", file.read_text(encoding="utf-8"), re.MULTILINE):
        raise ValueError(f"missing test {ref}")


def validate(data, root=ROOT):
    updated = date.fromisoformat(data["updated"])
    records = data["records"]
    if not isinstance(records, list) or not records:
        raise ValueError("expected a nonempty records list")
    seen = set()
    for r in records:
        if not isinstance(r, dict):
            raise TypeError("expected an advisory record")
        key = r["id"]
        if set(r) - FIELDS:
            raise ValueError(f"{key}: unknown fields {sorted(set(r) - FIELDS)}")
        for field, value in r.items():
            if field != "tests" and (not isinstance(value, str) or not value.strip() or "\n" in value):
                raise ValueError(f"{key}: invalid {field}")
        if "kind" in r:
            if r["kind"] != "incident" or not re.fullmatch(r"[A-Za-z][A-Za-z0-9 ]+", key) or "url" in r:
                raise ValueError(f"{key}: expected a named incident without an advisory ID")
        else:
            if not re.fullmatch(f"{CVE}|{GHSA}", key):
                raise ValueError(f"invalid identifier {key}")
            url = urlsplit(r["url"])
            linked = url.path.split("/")[-1]
            if (
                url.scheme != "https"
                or url.netloc not in {"github.com", "nvd.nist.gov"}
                or not re.fullmatch(r"https://[\w./-]+", r["url"])
                or not (linked == key or (re.fullmatch(CVE, key) and re.fullmatch(GHSA, linked)))
            ):
                raise ValueError(f"{key}: invalid advisory URL")
        ids = identifiers(r)
        if seen & ids:
            raise ValueError(f"duplicate identifier or alias {sorted(seen & ids)}")
        seen.update(ids)
        if not r.get("product") or not r.get("score"):
            raise ValueError(f"{key}: missing product or score")
        if r["status"] == "pending":
            if not r.get("summary") or not r.get("source") or "assessment" in r:
                raise ValueError(f"{key}: pending records require a summary and source only")
        elif r["status"] not in LABELS or not r.get("assessment"):
            raise ValueError(f"{key}: invalid status or missing assessment")
        if "archived" in r and (not patched(r) or date.fromisoformat(r["archived"]) > updated):
            raise ValueError(f"{key}: invalid archive status or date")
        if not isinstance(r.get("tests", []), list):
            raise TypeError(f"{key}: tests must be a list")
        for ref in r.get("tests", []):
            validate_test(ref, root)


def table(headers, rows):
    def line(cells):
        return "| " + " | ".join(x.replace("|", r"\|") for x in cells) + " |"

    return "\n".join([line(headers), line(["---"] * len(headers)), *(line(row) for row in rows)])


def link(r):
    return f"[{r['id']}]({r['url']})" if "url" in r else r["id"]


def related_tests(r):
    links = []
    for ref in r.get("tests", []):
        path, name = ref.split("#")
        links.append(f"[`{name}`](../{path})")
    return ", ".join(links) or "—"


def record_table(records, *fields):
    columns = ("id", "product", "score", *fields)

    def cell(record, field):
        if field == "id":
            return link(record)
        if field == "tests":
            return related_tests(record)
        return record.get(field, "—")

    return table([COLUMNS[k] for k in columns], ([cell(r, k) for k in columns] for r in records))


def section(original, content):
    if original.count(BEGIN) != 1 or original.count(END) != 1 or original.index(BEGIN) > original.index(END):
        raise ValueError("expected one pair of advisory markers")
    return original.split(BEGIN)[0] + BEGIN + "\n" + content + "\n" + END + original.split(END)[1]


def render(data, root=ROOT):
    validate(data, root)
    records = sorted(data["records"], key=lambda r: (r["product"], r["id"]))
    assessed = [r for r in records if r["status"] != "pending"]
    pending = [r for r in records if r["status"] == "pending"]
    archived = [r for r in assessed if "archived" in r]
    active = [r for r in assessed if "archived" not in r]
    counts = Counter(r["status"] for r in assessed)
    total = len(assessed)
    updated = data["updated"]
    rows = [
        (label, str(counts[k]), f"{counts[k] / total:.1%}" if total else "—") for k, label in LABELS.items()
    ]
    rows.append(("**Total**", f"**{total}**", ""))
    tracker = [
        f"**Last updated** {updated}",
        "## Coverage Summary",
        table(["Assessment", "Count", "Share"], rows),
        (
            f"[Archived records](cve-tracker-archive.md) account for {len(archived)} assessments. "
            f"[Triage Needed](#triage-needed) lists {len(pending)} additional records."
        ),
    ]
    for status, heading in (
        ("partial", "Partial defense"),
        ("none", "Open / Not Defensible"),
        ("full", "Full defense"),
    ):
        group = [r for r in active if r["status"] == status]
        if group:
            tracker.append(f"## {heading}")
            tracker.append(record_table(group, "assessment"))
    tracker.append("## Triage Needed")
    tracker.append(
        record_table(pending, "cwe", "summary", "source") if pending else "No records awaiting assessment."
    )

    with_tests = sum(bool(r.get("tests")) for r in assessed)
    reference = [
        "# CVE Reference Table",
        NOTICE,
        (
            f"All {total} assessed records as of {updated}, including {len(archived)} archived records. "
            "See the [tracker](cve-tracker.md#triage-needed) for pending reviews."
        ),
        (
            f"{with_tests} assessments link to related tests. The remaining {total - with_tests} "
            "provide an assessment without a linked test. Each test illustrates specific behavior "
            "and may cover only part of an assessment."
        ),
    ]
    for status, label in LABELS.items():
        group = [r for r in assessed if r["status"] == status]
        if group:
            reference.append(f"## {label} ({len(group)})")
            reference.append(record_table(group, "cwe", "summary", "assessment", "tests"))

    archive = [
        "# AI Agent Vulnerability Tracker — Archive",
        NOTICE,
        (
            "These records remain in the [coverage summary](cve-tracker.md#coverage-summary) "
            "and the [reference table](cve-reference.md)."
        ),
    ]
    for day in sorted({r["archived"] for r in archived}, reverse=True):
        group = [r for r in archived if r["archived"] == day]
        archive.append(f"## Archived on {day}")
        archive.append(record_table(group, "cwe", "summary", "assessment", "vendor"))

    readme = (
        f"The [advisory tracker](docs/cve-tracker.md) lists **{total} assessed advisories and incidents** "
        f"({counts['full']} full, {counts['partial']} partial, {counts['none']} outside Crust’s scope). "
        "See the [reference table](docs/cve-reference.md) for individual assessments and related tests."
    )
    views = {
        "docs/cve-reference.md": "\n\n".join(reference) + "\n",
        "docs/cve-tracker-archive.md": "\n\n".join(archive) + "\n",
    }
    for path, content in [("README.md", readme), ("docs/cve-tracker.md", "\n\n".join(tracker))]:
        original = (root / path).read_text(encoding="utf-8")
        views[path] = section(original, content)
    # Check the examples in the hand-written methodology as well.
    for name, path in re.findall(r"\[(Test\w+)\]\(\.\./([^)]+)\)", views["docs/cve-tracker.md"]):
        validate_test(f"{path}#{name}", root)
    return views


def generate(data, *, check=False, root=ROOT, save_inventory=False):
    views = render(data, root)
    if save_inventory:
        views["docs/advisories.json"] = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    stale = []
    for name, text in views.items():
        path = root / name
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(name)
            if not check:
                path.write_text(text, encoding="utf-8")
    if stale and check:
        raise ValueError(f"stale views: {', '.join(stale)}. Run python3 scripts/advisories.py")


def load():
    return json.loads(INVENTORY.read_text(encoding="utf-8"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail on drift without writing")
    try:
        generate(load(), check=parser.parse_args().check)
    except (OSError, KeyError, TypeError, ValueError) as err:
        sys.exit(f"Advisory inventory: {err}")
