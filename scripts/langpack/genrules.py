#!/usr/bin/env python3
"""Single-source generator for language-pack SAST rules.

Reads spec modules (specs_*.py) and emits BOTH:
  - internal/infrastructure/tools/sast/patterns_langpack.go   (engine: langPackRules)
  - internal/infrastructure/rulecatalog/langpacks.go          (catalog: langPackCatalog)
so the engine rule and its catalog entry cannot drift. The Go parity test verifies each
example actually triggers / does not trigger the regex.
"""
import json, re, sys, importlib.util, os, subprocess

sys.dont_write_bytecode = True

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

LANG_EXTS = {"jsx": "jsxExts", "js": "jsExts", "java": "javaExts", "py": "pyExts", "go": "goExts", "cs": "csExts", "c": "cExts", "cpp": "cppExts", "rust": "rustExts", "kt": "ktExts", "scala": "scalaExts", "rb": "rubyExts", "vb": "vbExts", "php": "phpExts", "tf": "tfExts", "dart": "dartExts", "swift": "swiftExts"}
LANG_LABEL = {"jsx": "JavaScript/TypeScript", "js": "JavaScript/TypeScript", "java": "Java", "py": "Python", "go": "Go", "cs": "C#", "c": "C", "cpp": "C++", "rust": "Rust", "kt": "Kotlin", "scala": "Scala", "rb": "Ruby", "vb": "VB.NET", "php": "PHP", "tf": "Terraform", "dart": "Dart", "swift": "Swift"}
TYPE_CONST = {"vuln": "TypeVulnerability", "bug": "TypeBug", "smell": "TypeCodeSmell", "hotspot": "TypeSecurityHotspot"}
QUAL_CONST = {"sec": "QualitySecurity", "rel": "QualityReliability", "maint": "QualityMaintainability"}
SEV_CONST = {"critical": "SeverityCritical", "high": "SeverityHigh", "medium": "SeverityMedium", "low": "SeverityLow", "info": "SeverityInfo"}

def load_specs():
    specs = []
    for fn in sorted(os.listdir(os.path.dirname(__file__))):
        if re.match(r"specs_.*\.py$", fn):
            path = os.path.join(os.path.dirname(__file__), fn)
            spec = importlib.util.spec_from_file_location(fn[:-3], path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            specs.extend(mod.RULES)
    return specs

def gostr(s):
    return json.dumps(s)  # valid Go double-quoted string for our content

def goregex(rx):
    if "`" not in rx:
        return "`" + rx + "`"
    return json.dumps(rx)

def validate(specs):
    seen = set()
    for s in specs:
        assert s["id"] not in seen, "dup id " + s["id"]
        seen.add(s["id"])
        if s.get("detection", "pattern") == "pattern":
            rx = re.compile(s["re"])
            nc_ok = any(rx.search(l) for l in s["nc"].split("\n"))
            assert nc_ok, "NONCOMPLIANT does not match: " + s["id"] + " :: " + s["nc"]
            c_hit = [l for l in s["c"].split("\n") if rx.search(l)]
            assert not c_hit, "COMPLIANT matches: " + s["id"] + " :: " + repr(c_hit)
        assert s["sev"] in SEV_CONST and s["type"] in TYPE_CONST and s["qual"] in QUAL_CONST
    return len(specs)

def php_casefold(rx):
    # PHP keywords, built-ins, methods, and constants are case-insensitive. Keep
    # variable identifiers case-sensitive by folding only words outside escapes/classes.
    out = []
    i = 0
    in_class = False
    while i < len(rx):
        ch = rx[i]
        if ch == "\\" and i + 1 < len(rx):
            if rx[i + 1] == "$":
                end = i + 2
                while end < len(rx) and (rx[end].isalnum() or rx[end] == "_"):
                    end += 1
                if end < len(rx) and rx[end] == "(":
                    depth = 1
                    end += 1
                    while end < len(rx) and depth:
                        if rx[end] == "(":
                            depth += 1
                        elif rx[end] == ")":
                            depth -= 1
                        end += 1
                out.append(rx[i:end])
                i = end
                continue
            out.append(rx[i:i + 2])
            i += 2
            continue
        if ch == "$":
            end = i + 1
            while end < len(rx) and (rx[end].isalnum() or rx[end] == "_"):
                end += 1
            if end < len(rx) and rx[end] == "(":
                depth = 1
                end += 1
                while end < len(rx) and depth:
                    if rx[end] == "(":
                        depth += 1
                    elif rx[end] == ")":
                        depth -= 1
                    end += 1
            out.append(rx[i:end])
            i = end
            continue
        if ch == "[":
            in_class = True
            out.append(ch)
            i += 1
            continue
        if ch == "]":
            in_class = False
            out.append(ch)
            i += 1
            continue
        if not in_class and (ch.isalpha() or ch == "_"):
            end = i + 1
            while end < len(rx) and (rx[end].isalnum() or rx[end] == "_"):
                end += 1
            prev = rx[i - 1] if i else ""
            word = rx[i:end]
            out.append(word if prev == "$" else "(?i:" + word + ")")
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def normalize_specs(specs):
    for s in specs:
        if s.get("lang") == "php" and s.get("detection", "pattern") == "pattern":
            rx = s["re"]
            if rx.startswith("(?i)"):
                rx = rx[4:]
            s["re"] = php_casefold(rx)
    return specs


def emit_engine(specs):
    out = ["package sast", "", "import (", '\t"regexp"', "",
           '\t"github.com/KKloudTarus/synapse-ce/internal/domain/shared"', ")", "",
           "// langPackRules holds the generated language-pack rules (JS/TS, Java, Node). Do not edit by",
           "// hand: regenerate from scripts/genrules.py so the engine and catalog stay in lock-step.",
           "func langPackRules() []rule {", "\treturn []rule{"]
    for s in specs:
        parts = [f'id: {gostr(s["id"])}', f'cwe: {gostr(s.get("cwe",""))}',
                 f'severity: shared.{SEV_CONST[s["sev"]]}', f'title: {gostr(s["title"])}',
                 f'desc: {gostr(s["desc"])}', f're: regexp.MustCompile({goregex(s["re"])})',
                 f'exts: {LANG_EXTS[s["lang"]]}']
        if s["type"] != "vuln":
            parts.append(f'rtype: domainRuleType_{s["type"]}')
        if s["qual"] != "sec":
            parts.append(f'rquality: domainRuleQual_{s["qual"]}')
        if s.get("skip"):
            parts.append(f'skipFn: {s["skip"]}')
        out.append("\t\t{" + ", ".join(parts) + "},")
    out += ["\t}", "}"]
    # type/quality alias consts to avoid importing domainrule with long names inline
    return "\n".join(out) + "\n"

def emit_engine_v2(specs):
    # Use domainrule import + full consts.
    lines = ["package sast", "", "import (", '\t"regexp"', "",
             '\tdomainrule "github.com/KKloudTarus/synapse-ce/internal/domain/rule"',
             '\t"github.com/KKloudTarus/synapse-ce/internal/domain/shared"', ")", "",
             "// langPackRules holds the generated language-pack rules. Generated by scripts/genrules.py;",
             "// do not edit by hand so the engine and catalog stay in lock-step.",
             "func langPackRules() []rule {", "\treturn []rule{"]
    for s in specs:
        if s.get("detection", "pattern") != "pattern":
            continue
        parts = [f'id: {gostr(s["id"])}', f'cwe: {gostr(s.get("cwe",""))}',
                 f'severity: shared.{SEV_CONST[s["sev"]]}', f'title: {gostr(s["title"])}',
                 f'desc: {gostr(s["desc"])}', f're: regexp.MustCompile({goregex(s["re"])})',
                 f'exts: {LANG_EXTS[s["lang"]]}']
        if s["type"] != "vuln":
            parts.append(f'rtype: domainrule.{TYPE_CONST[s["type"]]}')
        if s["qual"] != "sec":
            parts.append(f'rquality: domainrule.{QUAL_CONST[s["qual"]]}')
        if s.get("skip"):
            parts.append(f'skipFn: {s["skip"]}')
        lines.append("\t\t{" + ", ".join(parts) + "},")
    lines += ["\t}", "}"]
    return "\n".join(lines) + "\n"

def emit_catalog(specs):
    lines = ["package rulecatalog", "", "import (",
             '\t"github.com/KKloudTarus/synapse-ce/internal/domain/rule"',
             '\t"github.com/KKloudTarus/synapse-ce/internal/domain/shared"', ")", "",
             "// langPackCatalog holds the generated language-pack catalog entries. Generated by",
             "// scripts/genrules.py; do not edit by hand.",
             "func langPackCatalog() []rule.Rule {", "\treturn []rule.Rule{"]
    for s in specs:
        cwe = f'[]string{{{gostr(s["cwe"])}}}' if s.get("cwe") else "[]string{}"
        owasp = f'[]string{{{gostr(s["owasp"])}}}' if s.get("owasp") else "[]string{}"
        tags = ", ".join(gostr(t) for t in s.get("tags", []))
        lines.append("\t\t{")
        detection = "DetectionAST" if s.get("detection", "pattern") == "ast" else "DetectionPattern"
        lines.append(f'\t\t\tKey: rule.Key({gostr(s["id"])}), Name: {gostr(s["title"])}, Language: {gostr(LANG_LABEL[s["lang"]])}, Type: rule.{TYPE_CONST[s["type"]]}, Qualities: []rule.Quality{{rule.{QUAL_CONST[s["qual"]]}}}, DefaultSeverity: shared.{SEV_CONST[s["sev"]]}, Tags: []string{{{tags}}}, CWE: {cwe}, OWASP: {owasp}, Detection: rule.{detection},')
        rationale = s["rationale"] + "\n\nSource: " + s["source"]
        lines.append(f'\t\t\tDescription: {gostr(s["cat_desc"])},')
        lines.append(f'\t\t\tRationale: {gostr(rationale)},')
        lines.append(f'\t\t\tRemediation: {gostr(s["remediation"])},')
        lines.append(f'\t\t\tCompliantExample: {gostr(s["c"])},')
        lines.append(f'\t\t\tNoncompliantExample: {gostr(s["nc"])},')
        lines.append(f'\t\t\tRemediationEffort: {s.get("effort",15)},')
        lines.append("\t\t},")
    lines += ["\t}", "}"]
    return "\n".join(lines) + "\n"

def write_to_dir(specs, out_dir):
    """Write both generated files, unformatted, into out_dir and touch nothing else.

    The drift guard (rulecatalog/langpack_generator_drift_test.go) formats them with go/format
    and compares the result to the committed Go, so a hand edit of generated code fails CI.
    """
    os.makedirs(out_dir, exist_ok=True)
    for name, text in (("patterns_langpack.go", emit_engine_v2(specs)), ("langpacks.go", emit_catalog(specs))):
        with open(os.path.join(out_dir, name), "w", newline="\n") as f:
            f.write(text)

if __name__ == "__main__":
    specs = normalize_specs(load_specs())
    n = validate(specs)
    if len(sys.argv) == 3 and sys.argv[1] == "--out-dir":
        write_to_dir(specs, sys.argv[2])
        sys.exit(0)
    if len(sys.argv) != 1:
        sys.exit("usage: genrules.py [--out-dir DIR]")
    engine_path = os.path.join(ROOT, "internal/infrastructure/tools/sast/patterns_langpack.go")
    catalog_path = os.path.join(ROOT, "internal/infrastructure/rulecatalog/langpacks.go")
    open(engine_path, "w").write(emit_engine_v2(specs))
    open(catalog_path, "w").write(emit_catalog(specs))
    subprocess.run(["gofmt", "-w", engine_path, catalog_path], check=True)
    # golden keys. Track exactly which keys we generated last time in a sidecar so the refresh
    # removes stale/renamed spec keys without depending on prefix heuristics, and never touches
    # hand-written keys (e.g. the tree-sitter AST rules java-ast-*, js-ast-*, python-*).
    gp = os.path.join(ROOT, "internal/infrastructure/rulecatalog/testdata/rule_keys.txt")
    sidecar = os.path.join(os.path.dirname(__file__), ".generated_keys.json")
    current = set(s["id"] for s in specs)
    golden = set(l.strip() for l in open(gp) if l.strip())
    if os.path.exists(sidecar):
        previous = set(json.load(open(sidecar)))
    else:
        # First run under the sidecar scheme: seed from the old prefix rule (line-regex langpack
        # keys only), preserving the AST keys that were never spec-generated.
        PREFIXES = ("js-", "ts-", "java-", "node-")
        previous = set(k for k in golden if k.startswith(PREFIXES) and "-ast-" not in k)
    keys = (golden - previous) | current
    open(gp, "w").write("\n".join(sorted(keys)) + "\n")
    json.dump(sorted(current), open(sidecar, "w"), indent=0)
    by_lang = {}
    for s in specs:
        by_lang[s["lang"]] = by_lang.get(s["lang"], 0) + 1
    print(f"generated {n} rules: {by_lang}; golden now {len(keys)}")
