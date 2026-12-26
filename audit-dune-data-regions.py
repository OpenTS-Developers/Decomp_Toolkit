"""Audit native module data continuity without editing mapping, source, or selectors.

Exit 1 means the requested one-contiguous-range rule fails; exit 2 means
image/geometry/reference validation fails. Missing allocations do not prove absence.
"""
import argparse
import collections
import csv
import hashlib
import json
import pathlib
import struct
import tomllib

import ws_paths

ROOT = pathlib.Path(__file__).resolve().parents[1]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rows(project, family):
    result = []
    for path in sorted((project / family).glob("*.csv")):
        for line, row in enumerate(csv.DictReader(path.open(encoding="utf-8-sig", newline="")), 2):
            result.append(dict(row, csv=path.relative_to(project).as_posix(), line=line))
    return result


def digest(project):
    h = hashlib.sha256()
    for path in sorted((p for p in project.rglob("*") if p.is_file()
                        and p.suffix in (".csv", ".toml")
                        and not any(x in (".git", ".local", "out") for x in p.relative_to(project).parts)),
                       key=lambda p: p.relative_to(project).as_posix().encode()):
        for value in (path.relative_to(project).as_posix().encode(), path.read_bytes()):
            h.update(struct.pack("<Q", len(value)))
            h.update(value)
    return h.hexdigest()


def merge(spans):
    result = []
    for start, end in sorted(spans):
        if result and start <= result[-1][1]:
            result[-1][1] = max(end, result[-1][1])
        else:
            result.append([start, end])
    return result


def gaps(start, end, spans):
    result = []
    cursor = start
    for a, b in merge(spans):
        if a > cursor:
            result.append([cursor, a])
        cursor = max(cursor, b)
    if cursor < end:
        result.append([cursor, end])
    return result


def csv_write(path, fields, records):
    with path.open("w", encoding="utf-8", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=pathlib.Path, default=ws_paths.project())
    parser.add_argument("--image", type=pathlib.Path, default=ws_paths.image())
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()
    project = args.project.resolve()
    if args.out.exists():
        raise ValueError("Use a new output directory to preserve prior audit receipts")
    initial_digest = digest(project)
    metadata = tomllib.loads((project / "project.toml").read_text())
    image = args.image.read_bytes()
    base = metadata["image"]["image_base"]
    if sha(args.image) != metadata["image"]["sha256"]:
        raise ValueError("Original image hash differs from native project")
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    if image[:2] != b"MZ" or image[pe:pe + 4] != b"PE\0\0":
        raise ValueError("Expected original PE image")
    machine, count = struct.unpack_from("<HH", image, pe + 4)
    opt = pe + 24
    if machine != 0x14C or struct.unpack_from("<H", image, opt)[0] != 0x10B:
        raise ValueError("Expected i386 PE32")
    if struct.unpack_from("<I", image, opt + 28)[0] != base:
        raise ValueError("Original image base differs from native project")
    table = opt + struct.unpack_from("<H", image, pe + 20)[0]
    physical = []
    for i in range(count):
        off = table + 40 * i
        name, virtual_size, rva, raw_size, raw = struct.unpack_from("<8sIIII", image, off)
        flags = struct.unpack_from("<I", image, off + 36)[0]
        physical.append(dict(name=name.rstrip(b"\0").decode(), start=rva,
                             end=rva + max(virtual_size, raw_size), raw_end=rva + raw_size,
                             raw_offset=raw, executable=bool(flags & 0x20000000), flags=hex(flags)))
    sections = {s["id"]: s for s in csv.DictReader((project / "sections.csv").open())}
    modules = {m["id"]: m for path in (project / "modules").glob("*.toml")
               for m in [tomllib.loads(path.read_text())]}
    contributions = rows(project, "contribs")
    symbols = rows(project, "symbols")
    references = rows(project, "relocs")
    ranges = rows(project, "ranges")
    by_cid = {c["id"]: c for c in contributions}
    by_sid = {s["id"]: s for s in symbols}
    symbols_by_cid = collections.defaultdict(list)
    for s in symbols:
        symbols_by_cid[s["contribution"]].append(s)
    errors = []
    for s in sections.values():
        s["a"], s["b"] = int(s["start"], 0), int(s["end"], 0)
        owners = [p for p in physical if p["start"] <= s["a"] < s["b"] <= p["end"]]
        if len(owners) != 1:
            errors.append(dict(kind="logical-section-outside-PE", id=s["id"]))
        s["pe"] = owners[0] if len(owners) == 1 else None
    data_sections = {sid: s for sid, s in sections.items() if s["pe"] and not s["pe"]["executable"]}
    data = []
    for c in contributions:
        c["a"], c["b"] = int(c["rva"], 0), int(c["rva"], 0) + int(c["size"], 0)
        s = sections[c["section"]]
        c["module_name"], c["section_name"] = modules[c["module"]]["name"], s["name"]
        if not s["a"] <= c["a"] < c["b"] <= s["b"]:
            errors.append(dict(kind="contribution-outside-section", id=c["id"]))
        if c["section"] in data_sections:
            data.append(c)
            p = s["pe"]
            if c["kind"] != "bss" and (c["b"] > p["raw_end"] or
                    p["raw_offset"] + c["b"] - p["start"] > len(image)):
                errors.append(dict(kind="initialized-data-not-file-backed", id=c["id"]))
    for s in symbols:
        if not s["contribution"]:
            continue
        c = by_cid[s["contribution"]]
        if s["rva"] and not c["a"] <= int(s["rva"], 0) < c["b"]:
            errors.append(dict(kind="symbol-anchor-outside-contribution", id=s["id"]))
    ordered = sorted(contributions, key=lambda c: (c["a"], c["b"], c["id"]))
    active = []
    for c in ordered:
        active = [p for p in active if p["b"] > c["a"]]
        for other in active:
            errors.append(dict(kind="overlapping-contributions", ids=[other["id"], c["id"]]))
        active.append(c)
    ref_counts = collections.Counter()
    reference_findings = []
    for r in references:
        ref_counts[r["state"]] += 1
        c = by_cid[r["contribution"]]
        a = int(r["source"], 0)
        issues = []
        if not c["a"] <= a <= c["b"] - 4:
            issues.append("source-field-crosses-owner")
        target = r["target"]
        anchor = by_cid.get(target[7:]) if target.startswith("anchor:") else by_sid.get(target)
        intended = None
        if anchor and anchor.get("rva"):
            intended = (int(anchor["rva"], 0) + int(r["addend"], 0)) & 0xFFFFFFFF
        p = sections[c["section"]]["pe"]
        observed = None
        if p and a + 4 <= p["raw_end"] and c["kind"] != "bss":
            off = p["raw_offset"] + a - p["start"]
            if r["kind"] == "dir32":
                observed = (struct.unpack_from("<I", image, off)[0] - base) & 0xFFFFFFFF
            else:
                observed = (a + 4 + struct.unpack_from("<i", image, off)[0]) & 0xFFFFFFFF
        if r["state"] == "accepted":
            if intended is None and r.get("observed_absolute_value"):  # an absolute symbol, such as __except_list, has no address in the image
                if observed is None or (observed + base) & 0xFFFFFFFF != int(r["observed_absolute_value"], 0):
                    issues.append("unexpected-absolute-value")
            elif intended is None:
                issues.append("unknown-target-anchor")
            if observed is None:
                issues.append("source-field-not-file-backed")
            elif intended is not None and intended != observed:
                issues.append("binding-differs-from-original")
            if r["observed_target"] and observed is not None and int(r["observed_target"], 0) != observed:
                issues.append("recorded-observation-differs-from-original")
        if issues:
            reference_findings.append(dict(id=r["id"], state=r["state"], issues=issues,
                                           intended=intended, decoded=observed))
    errors.extend(dict(kind="reference", **r) for r in reference_findings)
    groups = collections.defaultdict(list)
    for c in data:
        groups[(c["module"], c["section_name"])].append(c)
    details = []
    for (mid, name), items in sorted(groups.items(), key=lambda kv: (modules[kv[0][0]]["name"], kv[0][1])):
        runs = merge([(c["a"], c["b"]) for c in items])
        a, b = runs[0][0], runs[-1][1]
        others = [c for c in data if c["section_name"] == name and c["module"] != mid and c["a"] < b and a < c["b"]]
        foreign = [c for c in others if not c["module_name"].startswith("image/")]
        scaffold = [c for c in others if c["module_name"].startswith("image/")]
        covered = [(c["a"], c["b"]) for c in items + others]
        unknown = gaps(a, b, covered)
        status = "single-range" if len(runs) == 1 else (
            "foreign-module-interleaving" if foreign else "scaffold-or-unallocated-gaps")
        details.append(dict(module=modules[mid]["name"], module_id=mid, section=name,
                            synthetic=modules[mid]["name"].startswith("image/"), contributions=len(items),
                            bytes=sum(c["b"] - c["a"] for c in items), start_va=f"{base+a:08X}",
                            end_va=f"{base+b:08X}", runs=len(runs), status=status,
                            foreign_modules=sorted({c["module_name"] for c in foreign}),
                            foreign_contributions=[c["id"] for c in foreign],
                            scaffold_bytes=sum(min(b, c["b"]) - max(a, c["a"]) for c in scaffold),
                            unallocated_bytes=sum(y - x for x, y in unknown), rva_runs=runs,
                            contribution_ids=[c["id"] for c in sorted(items, key=lambda c: c["a"])]))
    section_stats = []
    for name in sorted({s["name"] for s in data_sections.values()}):
        items = [c for c in data if c["section_name"] == name]
        sec = [s for s in data_sections.values() if s["name"] == name]
        ds = [d for d in details if d["section"] == name and not d["synthetic"]]
        total = sum(s["b"] - s["a"] for s in sec)
        allocated = sum(c["b"] - c["a"] for c in items)
        section_stats.append(dict(section=name, logical_sections=len(sec), section_bytes=total,
                                  allocated_bytes=allocated, unallocated_bytes=total-allocated,
                                  synthetic_bytes=sum(c["b"]-c["a"] for c in items if c["module_name"].startswith("image/")),
                                  named_modules=len(ds), fragmented=sum(d["runs"]>1 for d in ds),
                                  interleaved=sum(bool(d["foreign_modules"]) for d in ds)))
    selection = json.loads(ws_paths.config("reference_selector").read_text())
    named = [d for d in details if not d["synthetic"]]
    summary = dict(module_count=len(modules), logical_data_section_count=len(data_sections),
                   data_contributions=len(data), data_bytes=sum(c["b"]-c["a"] for c in data),
                   modules_with_data=len({d["module_id"] for d in details}),
                   named_module_section_pairs=len(named), fragmented_pairs=sum(d["runs"]>1 for d in named),
                   interleaved_pairs=sum(bool(d["foreign_modules"]) for d in named),
                   fragmented_modules=len({d["module_id"] for d in named if d["runs"]>1}),
                   interleaved_modules=len({d["module_id"] for d in named if d["foreign_modules"]}),
                   no_data_modules=sorted(m["name"] for mid,m in modules.items() if not any(d["module_id"]==mid for d in details)),
                   explicit_mapping_ranges=len(ranges),
                   explicit_data_mapping_ranges=sum(r["section"] in data_sections for r in ranges),
                   reference_states=dict(ref_counts), geometry_reference_errors=len(errors),
                   continuity_pass=not any(d["runs"]>1 for d in details))
    if digest(project) != initial_digest:
        raise ValueError("Native mapping changed during audit; discard results and rerun")
    receipt = dict(schema_version=1, mapping_digest=initial_digest,
                   selected_mapping_digest=selection["mapping_digest"],
                   selected_digest_matches=initial_digest==selection["mapping_digest"],
                   selected_export_id=selection["export_id"], original_sha256=sha(args.image), image_base=base,
                   policy="One merged physical interval per module per named data section; adjacent contributions coalesce.",
                   limits=["A continuity failure proves the mapping violates the requested rule, not which owner is correct.",
                           "Synthetic image/* gaps are unresolved storage, not assumed padding.",
                           "Missing contributions do not prove a module has no original data.",
                           "Same-named logical sections are also grouped to expose fragmentation hidden by section carving.",
                           "COMDAT, pooling, CRT groups and EH contributions require original subsection/owner evidence before reassignment.",
                           "Accepted existing reference fields are checked; undiscovered references and semantic ownership are not proved."],
                   summary=summary, sections=section_stats, modules=sorted(modules.values(), key=lambda m:m["name"]),
                   module_sections=details, errors=errors,
                   physical_sections=physical,
                   inputs={p.relative_to(project).as_posix():sha(p) for p in sorted(project.rglob("*"))
                           if p.is_file() and p.suffix in (".toml",".csv")
                           and not any(x in (".git",".local","out") for x in p.relative_to(project).parts)})
    args.out.mkdir(parents=True)
    (args.out/"audit.json").write_text(json.dumps(receipt,indent=2)+"\n",encoding="utf-8")
    fields=["module","module_id","section","synthetic","contributions","bytes","start_va","end_va","runs","status",
            "foreign_modules","scaffold_bytes","unallocated_bytes"]
    csv_write(args.out/"module-sections.csv",fields,[dict(d, foreign_modules=";".join(d["foreign_modules"])) for d in details])
    csv_write(args.out/"sections.csv",list(section_stats[0]),section_stats)
    ledger=[]
    for c in sorted(data,key=lambda c:(c["a"],c["id"])):
        ledger.append(dict(id=c["id"],module=c["module_name"],section=c["section_name"],section_id=c["section"],
                           start_va=f"{base+c['a']:08X}",end_va=f"{base+c['b']:08X}",size=c["b"]-c["a"],
                           kind=c["kind"],comdat=c["comdat"],provenance=c["provenance"],csv=c["csv"],line=c["line"],
                           symbols=";".join(s["name"] for s in symbols_by_cid[c["id"]])))
    csv_write(args.out/"contributions.csv",list(ledger[0]),ledger)
    allmodules=[]
    for mid,m in sorted(modules.items(),key=lambda kv:kv[1]["name"]):
        ds=[d for d in details if d["module_id"]==mid]
        allmodules.append(dict(module=m["name"],module_id=mid,mapped_data_bytes=sum(d["bytes"] for d in ds),
                               mapped_sections=";".join(d["section"] for d in ds),
                               fragmented_sections=";".join(d["section"] for d in ds if d["runs"]>1),
                               interleaved_sections=";".join(d["section"] for d in ds if d["foreign_modules"]),
                               status="unmapped-data-not-proved-absent" if not ds else
                               ("continuity-fails" if any(d["runs"]>1 for d in ds) else "mapped-ranges-contiguous")))
    csv_write(args.out/"modules.csv",list(allmodules[0]),allmodules)
    print(json.dumps(dict(mapping_digest=initial_digest,selected_digest_matches=receipt["selected_digest_matches"],
                          summary=summary,sections=section_stats),indent=2))
    return 2 if errors else (1 if not summary["continuity_pass"] else 0)


if __name__ == "__main__":
    raise SystemExit(main())
