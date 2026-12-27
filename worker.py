"""Multi-scanner worker (Semgrep, Gitleaks, OSV-Scanner, Bandit, Slither).
Static analysis only. Prints counts only: public Action logs must not show leads."""
import json, os, re, subprocess, sys, tempfile, time, urllib.request, urllib.error

URL = "https://iqvswrfwitzmxevykcis.supabase.co/functions/v1/ingest"
TOKEN = os.environ.pop("WORKER_TOKEN", "")
SAFE_ENV = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}  # no token for tools
SKIP = re.compile(r"(^|/)(test|tests|mock|mocks|examples?|fixtures|archive|node_modules)/")
RANK = {"gitleaks": 3, "semgrep": 2, "bandit": 1, "osv": 0, "slither": 2}


def api(body):
    req = urllib.request.Request(URL, data=json.dumps(body).encode(), method="POST", headers={
        "Content-Type": "application/json", "x-worker-id": "github-actions", "x-worker-token": TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {}


def run(args, cwd=None, timeout=600):
    return subprocess.run(args, cwd=cwd, env=SAFE_ENV, capture_output=True, text=True, timeout=timeout)


def relative(path, root):
    if os.path.isabs(path):
        path = os.path.relpath(os.path.realpath(path), os.path.realpath(root))
    return os.path.normpath(path)


def line_of(root, path, line):
    full = os.path.join(root, path)
    if os.path.islink(full) or not os.path.realpath(full).startswith(os.path.realpath(root) + os.sep):
        return ""
    with open(full, errors="ignore") as f:
        return next((t.strip() for i, t in enumerate(f, 1) if i == line), "")[:160]


def lead(tool, rule, path, line, why, cwe="none"):
    return {"tool": tool, "rule": f"{tool}.{rule}", "file_path": path, "line": line,
            "why": why[:200], "cwe": str(cwe)[:40], "snippet": "(redacted)"}


def semgrep(d):
    p = run(["semgrep", "scan", "--config", "p/default", "--config", "p/smart-contracts",
             "--config", "p/security-audit", "--json", "--metrics", "off", "--timeout", "20", "."], d, 900)
    out = json.loads(p.stdout)
    leads = []
    for r in out.get("results", []):
        cwe = r["extra"].get("metadata", {}).get("cwe", "none")
        leads.append(lead("semgrep", r["check_id"], r["path"], r["start"]["line"], r["extra"].get("message", ""),
                          cwe[0] if isinstance(cwe, list) and cwe else cwe))
    return leads, len(out.get("paths", {}).get("scanned", [])), len(out.get("errors", []))


def gitleaks(d):
    with tempfile.NamedTemporaryFile() as report:
        p = run(["gitleaks", "dir", ".", "--report-format", "json", "--report-path", report.name,
                 "--redact", "--no-banner", "--exit-code", "0"], d)
        if p.returncode:
            raise RuntimeError("gitleaks failed")
        rows = json.load(open(report.name)) or []
    return [lead("gitleaks", r["RuleID"], relative(r["File"], d), r["StartLine"],
                 "Possible secret in code: " + r.get("Description", ""), "CWE-798") for r in rows]


def osv(d):
    p = run(["osv-scanner", "scan", "source", "-r", "--format", "json", "."], d)
    if p.returncode == 128:  # no dependency files
        return []
    if p.returncode not in (0, 1):
        raise RuntimeError("osv-scanner failed")
    leads = []
    for res in json.loads(p.stdout).get("results") or []:
        path = relative(res["source"]["path"], d)
        for pkg in res.get("packages", []):
            name = f"{pkg['package']['name']}@{pkg['package'].get('version', '?')}"
            for v in pkg.get("vulnerabilities", []):
                leads.append(lead("osv", v["id"], path, 0, f"Known public issue in {name}", "CWE-1395"))
                leads[-1]["snippet"] = name[:160]
    return leads


def bandit(d):
    p = run(["bandit", "-r", ".", "-f", "json", "-q", "-ll"], d)
    return [lead("bandit", r["test_id"], relative(r["filename"], d), r["line_number"], r["issue_text"],
                 f"CWE-{r.get('issue_cwe', {}).get('id', 'none')}") for r in json.loads(p.stdout).get("results", [])]


def slither(d):
    """Compiles each contract with plain solc, so the repository's own build scripts never run."""
    files = []
    for folder, _, names in os.walk(d):
        for n in names:
            full = os.path.join(folder, n)
            if n.endswith(".sol") and not os.path.islink(full) and not SKIP.search(os.path.relpath(full, d)):
                files.append(full)
    leads, failed, checked, start = [], 0, 0, time.time()
    for full in sorted(files):
        if checked >= 40 or time.time() - start > 600:
            break
        checked += 1
        with open(full, errors="ignore") as f:
            m = re.search(r"pragma\s+solidity[^;\d]*(0\.\d+\.\d+)", f.read())
        if not m:
            failed += 1
            continue
        try:
            with tempfile.TemporaryDirectory() as work:  # outside the repo: its config files are ignored
                out = os.path.join(work, "out.json")
                SAFE_ENV["SOLC_VERSION"] = m[1]
                run(["solc-select", "install", m[1]], work, 120)
                run(["slither", full, "--compile-force-framework", "solc", "--solc-args",
                     f"--base-path {d} --allow-paths {d}", "--json", out, "--fail-none"], work, 90)
                with open(out) as f:
                    report = json.load(f)
            if not report.get("success"):
                raise ValueError
            for r in report.get("results", {}).get("detectors", []):
                if r["impact"] not in ("High", "Medium"):
                    continue
                for el in r["elements"][:1]:
                    src = el["source_mapping"]
                    leads.append(lead("slither", r["check"], src["filename_relative"].lstrip("/"),
                                      src["lines"][0], r["description"]))
                    leads[-1]["file_path"] = os.path.relpath(src["filename_absolute"], os.path.realpath(d))
        except Exception:
            failed += 1
        finally:
            SAFE_ENV.pop("SOLC_VERSION", None)
    skipped = len(files) - checked
    note = f"slither: {failed} contracts did not compile, {skipped} not checked" if failed or skipped else None
    return leads, note


def merge(d, leads):
    """One entry per file and line; agreement between code scanners is noted and sorted first."""
    groups = {}
    for x in leads:
        if SKIP.search(x["file_path"]):
            continue
        key = (x["file_path"], x["line"]) if x["line"] else (x["file_path"], x["rule"], x["snippet"])
        groups.setdefault(key, []).append(x)
    merged = []
    for g in groups.values():
        g.sort(key=lambda x: -RANK[x["tool"]])
        best, tools = g[0], sorted({x["tool"] for x in g})
        if len(tools) > 1:
            best["why"] = f"Flagged by {', '.join(tools)}. {best['why']}"
        secret = "gitleaks" in tools or re.search(r"secret|key|token|password|credential", best["rule"], re.I)
        if best["line"] and not secret:
            best["snippet"] = line_of(d, best["file_path"], best["line"])
        merged.append((len(tools), RANK[best["tool"]], best))
    merged.sort(key=lambda t: t[:2], reverse=True)
    return [{k: v for k, v in b.items() if k != "tool"} for _, _, b in merged]


def scan(job):
    with tempfile.TemporaryDirectory() as d:
        repo = f"https://github.com/{job['repo']}.git"
        for cmd in (["git", "init", "-q"], ["git", "fetch", "-q", "--depth", "1", repo, job["commit_sha"]],
                    ["git", "checkout", "-q", "FETCH_HEAD"]):
            if run(cmd, d).returncode:
                return {"status": "failed", "error": "could not download the commit"}
        leads, problems, scanned = [], [], 0
        try:
            found, scanned, errors = semgrep(d)
            leads += found
            if errors or not scanned:
                problems.append(f"semgrep: {errors} errors, {scanned} files")
        except Exception as e:
            problems.append(f"semgrep: {type(e).__name__}")
        for tool in (gitleaks, osv, bandit):
            try:
                leads += tool(d)
            except Exception as e:
                problems.append(f"{tool.__name__}: {type(e).__name__}")
        try:
            found, note = slither(d)
            leads += found
            if note:
                problems.append(note)
        except Exception as e:
            problems.append(f"slither: {type(e).__name__}")
        findings = merge(d, leads)
        if len(findings) > 500:
            problems.append(f"{len(findings) - 500} leads over the limit not sent")
        return {"status": "partial" if problems else "complete",
                "engine_version": run(["semgrep", "--version"]).stdout.strip() or "unknown",
                "rules_version": "multi-3", "files_analyzed": scanned, "files_total": scanned,
                "findings": findings[:500], "error": "; ".join(problems)[:300] or None}


def main():
    p = run([sys.executable, "-m", "pip", "install", "-q", "slither-analyzer==0.11.3", "solc-select==1.1.0"])
    if p.returncode:
        print("Slither install failed; contract checks will be reported as incomplete")
    start = time.time()
    while time.time() - start < 20 * 60:
        code, job = api({"action": "claim"})
        if code != 200:
            print("claim refused, HTTP", code)
            raise SystemExit(0 if code == 429 else 1)
        if job.get("none"):
            print("no work waiting")
            break
        if job["engine"] != "semgrep_sast":
            result = {"status": "unsupported", "error": "this worker does static scanning only"}
        else:
            try:
                result = scan(job)
            except Exception as e:
                result = {"status": "failed", "error": type(e).__name__}
        code, _ = api({**result, "action": "report", "engine_run_id": job["engine_run_id"],
                       "commit_sha": job["commit_sha"],
                       "report_key": f"{job['engine_run_id']}-{os.getenv('GITHUB_RUN_ID', int(start))}"})
        print("job", job["engine_run_id"], result["status"], "leads:", len(result.get("findings", [])), "HTTP", code)


if __name__ == "__main__":
    main()
