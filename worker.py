"""Multi-scanner worker (Semgrep, Gitleaks, OSV-Scanner, Bandit).
Static analysis only. Prints counts only: public Action logs must not show leads."""
import json, os, re, subprocess, tempfile, time, urllib.request, urllib.error

URL = "https://iqvswrfwitzmxevykcis.supabase.co/functions/v1/ingest"
TOKEN = os.environ.pop("WORKER_TOKEN", "")
SAFE_ENV = {k: os.environ[k] for k in ("PATH", "HOME") if k in os.environ}  # no token for tools
SKIP = re.compile(r"(^|/)(test|tests|mock|mocks|examples?|fixtures|archive|node_modules)/")
RANK = {"gitleaks": 3, "semgrep": 2, "bandit": 1, "osv": 0}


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
        findings = merge(d, leads)
        if len(findings) > 500:
            problems.append(f"{len(findings) - 500} leads over the limit not sent")
        return {"status": "partial" if problems else "complete",
                "engine_version": run(["semgrep", "--version"]).stdout.strip() or "unknown",
                "rules_version": "multi-2", "files_analyzed": scanned, "files_total": scanned,
                "findings": findings[:500], "error": "; ".join(problems)[:300] or None}


def main():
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
