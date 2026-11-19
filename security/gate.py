#!/usr/bin/env python3
"""
Security Gate - moteur de décision de la chaîne DevSecOps.

1. lit les rapports des outils (Semgrep, Gitleaks, npm audit, tests, OWASP ZAP) ;
2. normalise les vulnérabilités sur une échelle unique (CRITICAL..INFO) ;
3. applique la politique security/policy.yml (seuils, exceptions datées) ;
4. produit un rapport HTML + un résumé JSON ;
5. publie les métriques dans Prometheus (Pushgateway) pour Grafana ;
6. envoie une notification (webhook du service notifier) ;
7. retourne le code 1 si la décision est BLOCK (le job CI échoue).

Usage : python3 security/gate.py --stage build|dast [--reports reports] [--policy security/policy.yml]
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import sys
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

import yaml

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
COLORS = {"CRITICAL": "#8b0000", "HIGH": "#d32f2f", "MEDIUM": "#ef6c00", "LOW": "#f9a825", "INFO": "#607d8b"}
TOOL_LABELS = {"semgrep": "SAST (Semgrep)", "gitleaks": "Secrets (Gitleaks)", "npm_audit": "SCA (npm audit)", "zap": "DAST (OWASP ZAP)", "tests": "Tests automatisés"}


# --------------------------------------------------------------------------- lecture des rapports
def load_json(path: Path):
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def parse_semgrep(path: Path, policy: dict) -> list[dict]:
    mapping = policy["severity_mapping"]["semgrep"]
    findings = []
    for r in load_json(path).get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        sev = (meta.get("risk") or mapping.get(r["extra"].get("severity", "INFO"), "LOW")).upper()
        findings.append({
            "tool": "semgrep",
            "rule": r["check_id"].split(".")[-1],
            "severity": sev,
            "title": r["extra"].get("message", "").strip(),
            "location": f'{r["path"]}:{r["start"]["line"]}',
            "cwe": meta.get("cwe", ""),
            "owasp": meta.get("owasp", ""),
        })
    return findings


def parse_gitleaks(path: Path, policy: dict) -> list[dict]:
    data = load_json(path) or []
    return [{
        "tool": "gitleaks",
        "rule": leak.get("RuleID", "secret"),
        "severity": policy["severity_mapping"]["gitleaks"],
        "title": f'Secret exposé : {leak.get("Description", "")}',
        "location": f'{leak.get("File")}:{leak.get("StartLine")}',
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "owasp": "A07:2021 - Identification and Authentication Failures",
    } for leak in data]


def parse_npm_audit(path: Path, policy: dict) -> list[dict]:
    mapping = policy["severity_mapping"]["npm_audit"]
    downgrade = policy.get("sca", {}).get("downgrade_without_fix", False)
    findings = []
    for name, vuln in load_json(path).get("vulnerabilities", {}).items():
        sev = mapping.get(vuln.get("severity", "info"), "INFO")
        advisories = [v for v in vuln.get("via", []) if isinstance(v, dict)]
        if downgrade and not vuln.get("fixAvailable") and sev != "INFO":
            sev = SEVERITIES[min(SEVERITIES.index(sev) + 1, len(SEVERITIES) - 1)]
        title = advisories[0]["title"] if advisories else f"Dépendance vulnérable via {', '.join(map(str, vuln.get('via', [])))}"
        findings.append({
            "tool": "npm_audit",
            "rule": (advisories[0].get("url", "").rsplit("/", 1)[-1] if advisories else name),
            "severity": sev,
            "title": f"{name} {vuln.get('range', '')} : {title}",
            "location": "package-lock.json",
            "cwe": ", ".join(advisories[0].get("cwe", [])) if advisories else "",
            "owasp": "A06:2021 - Vulnerable and Outdated Components",
        })
    return findings


def parse_zap(path: Path, policy: dict) -> list[dict]:
    mapping = policy["severity_mapping"]["zap"]
    findings = []
    for site in load_json(path).get("site", []):
        for alert in site.get("alerts", []):
            inst = alert.get("instances") or [{}]
            findings.append({
                "tool": "zap",
                "rule": str(alert.get("pluginid")),
                "severity": mapping.get(str(alert.get("riskcode")), "INFO"),
                "title": f'{alert.get("name")} ({alert.get("count", len(inst))} occurrence(s))',
                "location": inst[0].get("uri", site.get("@name", "")),
                "cwe": f'CWE-{alert["cweid"]}' if alert.get("cweid") not in (None, "", "-1", "0") else "",
                "owasp": "",
            })
    return findings


PARSERS = {
    "semgrep": ("semgrep.json", parse_semgrep),
    "gitleaks": ("gitleaks.json", parse_gitleaks),
    "npm_audit": ("npm-audit.json", parse_npm_audit),
    "zap": ("zap-report.json", parse_zap),
}


# --------------------------------------------------------------------------- décision
def apply_exceptions(findings: list[dict], policy: dict, today: dt.date) -> None:
    for f in findings:
        f["status"] = "open"
        for exc in policy.get("exceptions") or []:
            if exc.get("tool") == f["tool"] and str(exc.get("rule")) == f["rule"]:
                expires = dt.date.fromisoformat(str(exc["expires"]))
                if expires >= today:
                    f["status"] = "accepted" if exc.get("action", "accept") == "accept" else "open"
                    f["exception"] = f'{exc["id"]} - {exc["reason"]} (expire le {expires.isoformat()})'
                else:
                    f["exception"] = f'{exc["id"]} EXPIRÉE le {expires.isoformat()} : non appliquée'


def decide(stage_cfg: dict, counts: Counter, errors: list[str], tests_ok: bool | None) -> tuple[str, list[str]]:
    reasons = list(errors)
    for sev, max_allowed in (stage_cfg.get("block_if") or {}).items():
        if counts[sev] > max_allowed:
            reasons.append(f"{counts[sev]} vulnérabilité(s) {sev} (maximum autorisé : {max_allowed})")
    if stage_cfg.get("fail_on_test_failure") and tests_ok is False:
        reasons.append("Échec des tests automatisés")
    if reasons:
        return "BLOCK", reasons
    warnings = [f"{counts[sev]} vulnérabilité(s) {sev}" for sev, mx in (stage_cfg.get("warn_if") or {}).items() if counts[sev] > mx]
    return ("WARN", warnings) if warnings else ("PASS", ["Aucune vulnérabilité au-dessus des seuils"])


# --------------------------------------------------------------------------- sorties
def ci_context() -> dict:
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    return {
        "commit": os.environ.get("GITHUB_SHA", "local")[:10],
        "branch": os.environ.get("GITHUB_REF_NAME", "local"),
        "actor": os.environ.get("GITHUB_ACTOR", os.environ.get("USER", "local")),
        "run_url": f"{server}/{repo}/actions/runs/{run_id}" if server and run_id else "",
        "date": dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
    }


def render_html(stage: str, decision: str, reasons: list[str], findings: list[dict], counts: Counter, score: int, ctx: dict, tools: dict) -> str:
    badge = {"PASS": "#2e7d32", "WARN": "#ef6c00", "BLOCK": "#c62828"}[decision]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    rows = []
    for f in sorted(findings, key=lambda x: (x["status"] != "open", order[x["severity"]])):
        exc = f'<div class="exc">Exception : {html.escape(f["exception"])}</div>' if f.get("exception") else ""
        rows.append(
            f'<tr class="{f["status"]}"><td><span class="sev" style="background:{COLORS[f["severity"]]}">{f["severity"]}</span></td>'
            f'<td>{html.escape(TOOL_LABELS[f["tool"]])}</td><td><code>{html.escape(f["rule"])}</code></td>'
            f'<td>{html.escape(f["title"])}{exc}</td><td><code>{html.escape(f["location"])}</code></td>'
            f'<td>{html.escape(f["cwe"])}<br><small>{html.escape(f["owasp"])}</small></td>'
            f'<td>{"Risque accepté" if f["status"] == "accepted" else "Ouvert"}</td></tr>')
    tool_rows = "".join(f"<li><b>{html.escape(TOOL_LABELS[t])}</b> : {html.escape(s)}</li>" for t, s in tools.items())
    cards = "".join(f'<div class="card" style="border-top-color:{COLORS[s]}"><div class="n">{counts[s]}</div><div>{s}</div></div>' for s in SEVERITIES)
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Rapport de sécurité - {stage}</title>
<style>body{{font-family:Segoe UI,DejaVu Sans,sans-serif;margin:32px;color:#1b2333;background:#f6f7fb}}h1{{margin:0 0 4px}}
.meta{{color:#5b6474}}.decision{{display:inline-block;padding:8px 18px;border-radius:8px;color:#fff;font-weight:700;font-size:20px;background:{badge}}}
.cards{{display:flex;gap:12px;margin:20px 0}}.card{{background:#fff;border-top:5px solid;border-radius:8px;padding:12px 18px;min-width:110px;box-shadow:0 1px 3px #0001}}
.card .n{{font-size:28px;font-weight:700}}table{{border-collapse:collapse;width:100%;background:#fff}}th,td{{border-bottom:1px solid #e3e6ee;padding:8px;text-align:left;vertical-align:top;font-size:14px}}
th{{background:#eef1f8}}.sev{{color:#fff;border-radius:4px;padding:2px 8px;font-size:12px;font-weight:700}}tr.accepted{{opacity:.6}}.exc{{color:#5b6474;font-size:12px;margin-top:4px}}
section{{background:#fff;padding:14px 20px;border-radius:8px;margin:16px 0}}</style></head><body>
<h1>Rapport de sécurité - étape « {stage} »</h1>
<p class="meta">Commit <code>{ctx['commit']}</code> · branche <code>{html.escape(ctx['branch'])}</code> · auteur {html.escape(ctx['actor'])} · {ctx['date']}</p>
<p><span class="decision">Décision : {decision}</span> &nbsp; Score de risque : <b>{score}</b></p>
<section><b>Motifs :</b><ul>{''.join(f'<li>{html.escape(r)}</li>' for r in reasons)}</ul><b>Outils exécutés :</b><ul>{tool_rows}</ul></section>
<div class="cards">{cards}</div>
<table><thead><tr><th>Criticité</th><th>Outil</th><th>Règle</th><th>Description</th><th>Emplacement</th><th>CWE / OWASP</th><th>Statut</th></tr></thead>
<tbody>{''.join(rows) or '<tr><td colspan="7">Aucune vulnérabilité détectée.</td></tr>'}</tbody></table></body></html>"""


def push_metrics(url: str, stage: str, decision: str, counts: Counter, per_tool: dict, score: int, ctx: dict) -> None:
    lines = [
        "# TYPE devsecops_findings gauge",
        *[f'devsecops_findings{{tool="{t}",severity="{s}"}} {c[s]}' for t, c in per_tool.items() for s in SEVERITIES],
        "# TYPE devsecops_gate_status gauge",
        f'devsecops_gate_status{{decision="{decision}"}} {0 if decision == "BLOCK" else 1}',
        "# TYPE devsecops_risk_score gauge",
        f"devsecops_risk_score {score}",
        "# TYPE devsecops_last_run_timestamp_seconds gauge",
        f"devsecops_last_run_timestamp_seconds {int(dt.datetime.now().timestamp())}",
        "# TYPE devsecops_pipeline_info gauge",
        f'devsecops_pipeline_info{{commit="{ctx["commit"]}",branch="{ctx["branch"]}",decision="{decision}"}} 1',
    ]
    body = ("\n".join(lines) + "\n").encode()
    req = urllib.request.Request(f"{url.rstrip('/')}/metrics/job/devsecops/stage/{stage}", data=body, method="PUT")
    try:
        urllib.request.urlopen(req, timeout=5).close()
        print(f"[gate] métriques publiées sur {url}")
    except (urllib.error.URLError, OSError) as exc:
        print(f"[gate] AVERTISSEMENT : publication Pushgateway impossible ({exc})")


def notify(url: str, payload: dict) -> None:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=5).close()
        print(f"[gate] notification envoyée ({url})")
    except (urllib.error.URLError, OSError) as exc:
        print(f"[gate] AVERTISSEMENT : notification impossible ({exc})")


# --------------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--stage", required=True, choices=["build", "dast"])
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--policy", default=str(Path(__file__).with_name("policy.yml")))
    args = ap.parse_args()

    policy = yaml.safe_load(Path(args.policy).read_text(encoding="utf-8"))
    stage_cfg = policy["stages"][args.stage]
    reports = Path(args.reports)
    findings, errors, tools = [], [], {}
    tests_ok = None

    for tool in stage_cfg["tools"]:
        if tool == "tests":
            status_file = reports / "tests.status"
            if status_file.exists():
                tests_ok = status_file.read_text().strip() == "0"
                tools[tool] = "réussis" if tests_ok else "ÉCHEC"
            else:
                errors.append("Résultat des tests absent (tests.status)")
                tools[tool] = "rapport manquant"
            continue
        filename, parser = PARSERS[tool]
        path = reports / filename
        if not path.exists():
            # fail-safe : un outil qui n'a pas produit de rapport bloque la chaîne
            errors.append(f"Rapport manquant : {filename} ({TOOL_LABELS[tool]})")
            tools[tool] = "rapport manquant"
            continue
        try:
            found = parser(path, policy)
        except (ValueError, KeyError, TypeError) as exc:
            errors.append(f"Rapport illisible : {filename} ({exc})")
            tools[tool] = "rapport illisible"
            continue
        findings.extend(found)
        tools[tool] = f"{len(found)} résultat(s)"

    apply_exceptions(findings, policy, dt.date.today())
    open_findings = [f for f in findings if f["status"] == "open"]
    counts = Counter(f["severity"] for f in open_findings)
    per_tool = {t: Counter(f["severity"] for f in open_findings if f["tool"] == t) for t in stage_cfg["tools"] if t != "tests"}
    score = sum(policy["risk_weights"][f["severity"]] for f in open_findings)
    decision, reasons = decide(stage_cfg, counts, errors, tests_ok)
    ctx = ci_context()

    # --- console (visible dans les logs de la pipeline)
    icon = {"PASS": "✅", "WARN": "⚠️ ", "BLOCK": "⛔"}[decision]
    print("=" * 100)
    print(f" SECURITY GATE - étape {args.stage.upper()}   commit {ctx['commit']}   branche {ctx['branch']}")
    print("=" * 100)
    for t, s in tools.items():
        print(f"  {TOOL_LABELS[t]:<24} {s}")
    print("-" * 100)
    print("  " + "   ".join(f"{s}: {counts[s]}" for s in SEVERITIES) + f"   | score de risque : {score}")
    def label(f):  # identifiant lisible : règle SAST/secret, ou nom de l'alerte ZAP
        return f"{f['rule']} {f['title'].split(' (')[0]}"[:44] if f["tool"] == "zap" else f["rule"][:44]
    for f in sorted(open_findings, key=lambda x: SEVERITIES.index(x["severity"])):
        print(f"  [{f['severity']:<8}] {f['tool']:<9} {label(f):<44} {f['location'][:60]}")
    for f in findings:
        if f["status"] == "accepted":
            print(f"  [ACCEPTÉ ] {f['tool']:<9} {label(f):<44} exception {f.get('exception', '').split(' - ')[0]}")
    print("-" * 100)
    print(f"  {icon} DÉCISION : {decision}")
    for r in reasons:
        print(f"     - {r}")
    print("=" * 100)

    # --- rapports
    reports.mkdir(parents=True, exist_ok=True)
    summary = {"stage": args.stage, "decision": decision, "reasons": reasons, "risk_score": score,
               "counts": {s: counts[s] for s in SEVERITIES}, "tools": tools, "context": ctx, "findings": findings}
    (reports / f"security-summary-{args.stage}.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    (reports / f"security-report-{args.stage}.html").write_text(render_html(args.stage, decision, reasons, findings, counts, score, ctx, tools), encoding="utf-8")
    print(f"[gate] rapport : {reports / f'security-report-{args.stage}.html'}")

    if os.environ.get("PUSHGATEWAY_URL"):
        push_metrics(os.environ["PUSHGATEWAY_URL"], args.stage, decision, counts, per_tool, score, ctx)
    if os.environ.get("NOTIFY_URL"):
        notify(os.environ["NOTIFY_URL"], {"source": "security-gate", **{k: summary[k] for k in ("stage", "decision", "reasons", "risk_score", "counts", "context")},
                                          "top_findings": [{k: f[k] for k in ("severity", "tool", "rule", "location", "title")} for f in open_findings[:10]]})

    # --- GitHub/Gitea : résumé dans l'interface du job
    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(f"## {icon} Security gate ({args.stage}) : {decision}\n\n| Criticité | Nombre |\n|---|---|\n")
            fh.writelines(f"| {s} | {counts[s]} |\n" for s in SEVERITIES)
            fh.write("\n" + "\n".join(f"- {r}" for r in reasons) + "\n")

    return 1 if decision == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())
