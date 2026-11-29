#!/usr/bin/env python3
"""Génère les tableaux de bord Grafana (JSON provisionnés) de la plateforme.

    python3 scripts/generate_dashboards.py   ->  monitoring/grafana/dashboards/*.json

Écrire les dashboards en code (plutôt qu'à la souris) permet de les versionner,
de les relire en revue de code et de les régénérer à l'identique.
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "monitoring" / "grafana" / "dashboards"
PROM = {"type": "prometheus", "uid": "prometheus"}
LOKI = {"type": "loki", "uid": "loki"}

_id = 0


def nid():
    global _id
    _id += 1
    return _id


def target(expr, legend="", ref="A", instant=False, fmt=None):
    t = {"datasource": PROM, "expr": expr, "legendFormat": legend or "__auto", "refId": ref, "range": not instant, "instant": instant}
    if fmt:
        t["format"] = fmt
    return t


def stat(title, expr, x, y, w=4, h=4, unit="none", thresholds=None, mappings=None, decimals=None, legend="", color_mode="background", desc=""):
    return {
        "id": nid(), "type": "stat", "title": title, "description": desc, "datasource": PROM,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": [target(expr, legend, instant=True)],
        "options": {"colorMode": color_mode, "graphMode": "area", "justifyMode": "center", "textMode": "value",
                    "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}},
        "fieldConfig": {"defaults": {"unit": unit, "decimals": decimals, "mappings": mappings or [],
                                     "thresholds": {"mode": "absolute", "steps": thresholds or [{"color": "green", "value": None}]}},
                        "overrides": []},
    }


def ts(title, targets, x, y, w=12, h=8, unit="none", stack=False, desc="", thresholds=None, min_=None, max_=None):
    return {
        "id": nid(), "type": "timeseries", "title": title, "description": desc, "datasource": PROM,
        "gridPos": {"x": x, "y": y, "w": w, "h": h},
        "targets": targets,
        "options": {"legend": {"displayMode": "list", "placement": "bottom", "showLegend": True},
                    "tooltip": {"mode": "multi", "sort": "desc"}},
        "fieldConfig": {"defaults": {"unit": unit, "min": min_, "max": max_,
                                     "custom": {"lineWidth": 2, "fillOpacity": 12, "showPoints": "never",
                                                "stacking": {"mode": "normal" if stack else "none"},
                                                "thresholdsStyle": {"mode": "dashed" if thresholds else "off"}},
                                     "thresholds": {"mode": "absolute", "steps": thresholds or [{"color": "green", "value": None}]}},
                        "overrides": []},
    }


def row(title, y):
    return {"id": nid(), "type": "row", "title": title, "collapsed": False, "gridPos": {"x": 0, "y": y, "w": 24, "h": 1}, "panels": []}


def dashboard(uid, title, panels, tags, refresh="10s", time_from="now-30m", links=None):
    return {
        "uid": uid, "title": title, "tags": tags, "timezone": "browser", "schemaVersion": 39, "version": 1,
        "editable": True, "graphTooltip": 1, "refresh": refresh,
        "time": {"from": time_from, "to": "now"},
        "links": links or [{"type": "dashboards", "tags": ["securemail"], "asDropdown": False, "title": "SecureMail", "includeVars": False, "keepTime": True}],
        "panels": panels, "templating": {"list": []}, "annotations": {"list": [
            {"builtIn": 1, "datasource": {"type": "grafana", "uid": "-- Grafana --"}, "enable": True, "hide": True,
             "iconColor": "rgba(0, 211, 255, 1)", "name": "Annotations & Alerts", "type": "dashboard"},
            {"datasource": PROM, "enable": True, "iconColor": "red", "name": "Alertes déclenchées",
             "expr": 'ALERTS{alertstate="firing"}', "step": "30s", "titleFormat": "{{alertname}}", "tagKeys": "severity", "useValueForTime": False},
        ]},
    }


RED_GREEN = [{"color": "red", "value": None}, {"color": "green", "value": 1}]
LAT = [{"color": "green", "value": None}, {"color": "orange", "value": 0.3}, {"color": "red", "value": 0.5}]
ERR = [{"color": "green", "value": None}, {"color": "orange", "value": 0.01}, {"color": "red", "value": 0.05}]
CPU = [{"color": "green", "value": None}, {"color": "orange", "value": 0.6}, {"color": "red", "value": 0.8}]
APP = 'job="webmail"'
NOT_TECH = 'route!~"/healthz|/static"'

# =========================================================================== Performance
perf = [
    row("Expérience utilisateur (temps réel)", 0),
    stat("Requêtes / s", f"sum(rate(http_requests_total{{{APP}}}[1m]))", 0, 1, unit="reqps", decimals=1, color_mode="value"),
    stat("Temps de réponse p95", f"histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{{{APP},{NOT_TECH}}}[1m])))", 4, 1, unit="s", thresholds=LAT, decimals=3),
    stat("Taux d'erreurs 5xx", f'sum(rate(http_requests_total{{{APP},status_code=~"5.."}}[1m])) / clamp_min(sum(rate(http_requests_total{{{APP}}}[1m])), 1e-9) or vector(0)', 8, 1, unit="percentunit", thresholds=ERR, decimals=2),
    stat("CPU Webmail (cœur)", f"rate(process_cpu_seconds_total{{{APP}}}[1m])", 12, 1, unit="percentunit", thresholds=CPU, decimals=0),
    stat("Mémoire Webmail (RSS)", f"process_resident_memory_bytes{{{APP}}}", 16, 1, unit="bytes", thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 300e6}, {"color": "red", "value": 400e6}], decimals=0),
    stat("Utilisateurs virtuels k6", "sum(k6_vus) or vector(0)", 20, 1, unit="none", color_mode="value", desc="Nombre d'utilisateurs simulés par le test de charge k6 (remote-write)."),
    ts("Temps de réponse (percentiles)", [
        target(f"histogram_quantile(0.50, sum by (le) (rate(http_request_duration_seconds_bucket{{{APP},{NOT_TECH}}}[1m])))", "p50", "A"),
        target(f"histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{{{APP},{NOT_TECH}}}[1m])))", "p95", "B"),
        target(f"histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{{{APP},{NOT_TECH}}}[1m])))", "p99", "C"),
    ], 0, 5, unit="s", thresholds=[{"color": "transparent", "value": None}, {"color": "red", "value": 0.5}], desc="Seuil d'alerte : p95 > 500 ms pendant 1 min."),
    ts("Débit par route", [target(f"sum by (route) (rate(http_requests_total{{{APP},{NOT_TECH}}}[1m]))", "{{route}}")], 12, 5, unit="reqps", stack=True),
    row("Ressources (CPU / RAM)", 13),
    ts("CPU", [
        target(f"rate(process_cpu_seconds_total{{{APP}}}[1m])", "Webmail (process Node.js)", "A"),
        target('sum by (service) (rate(container_cpu_usage_seconds_total{service=~"webmail|prometheus|grafana|loki|jaeger"}[1m]))', "conteneur {{service}}", "B"),
        target('1 - avg(rate(node_cpu_seconds_total{mode="idle"}[1m]))', "Hôte (tous cœurs)", "C"),
    ], 0, 14, unit="percentunit", thresholds=[{"color": "transparent", "value": None}, {"color": "red", "value": 0.8}], min_=0),
    ts("Mémoire", [
        target(f"process_resident_memory_bytes{{{APP}}}", "Webmail RSS", "A"),
        target(f'nodejs_heap_size_used_bytes{{{APP}}}', "Webmail heap utilisé", "B"),
        target('sum by (service) (container_memory_working_set_bytes{service=~"webmail|prometheus|grafana|loki|jaeger"})', "conteneur {{service}}", "C"),
    ], 12, 14, unit="bytes", min_=0),
    ts("Latence de la boucle d'événements Node.js", [target(f"nodejs_eventloop_lag_p99_seconds{{{APP}}}", "event loop lag p99")], 0, 22, unit="s"),
    ts("Codes de réponse HTTP", [target(f"sum by (status_code) (rate(http_requests_total{{{APP}}}[1m]))", "{{status_code}}")], 12, 22, unit="reqps", stack=True),
    row("Test de charge k6", 30),
    ts("k6 : utilisateurs virtuels et débit", [
        target("sum(k6_vus)", "VUs", "A"),
        target("sum(rate(k6_http_reqs_total[30s]))", "requêtes/s", "B"),
    ], 0, 31, unit="none"),
    ts("k6 : durée des requêtes vue du client", [
        target("max(k6_http_req_duration_p95)", "p95", "A"),
        target("max(k6_http_req_duration_p99)", "p99", "B"),
        target("max(k6_http_req_duration_avg)", "moyenne", "C"),
    ], 12, 31, unit="ms"),
]

# =========================================================================== Disponibilité
avail = [
    row("Disponibilité du service", 0),
    stat("État du Webmail", 'min(probe_success{job="blackbox-http"})', 0, 1, w=5, thresholds=RED_GREEN,
         mappings=[{"type": "value", "options": {"0": {"text": "INDISPONIBLE", "color": "red"}, "1": {"text": "DISPONIBLE", "color": "green"}}}]),
    stat("Disponibilité (24 h)", 'avg(avg_over_time(probe_success{job="blackbox-http"}[24h]))', 5, 1, w=5, unit="percentunit", decimals=2,
         thresholds=[{"color": "red", "value": None}, {"color": "orange", "value": 0.99}, {"color": "green", "value": 0.999}], desc="SLO cible : 99,9 %"),
    stat("Uptime du processus", f"time() - process_start_time_seconds{{{APP}}}", 10, 1, w=5, unit="s", color_mode="value"),
    stat("Temps de réponse de la sonde", 'avg(probe_duration_seconds{job="blackbox-http"})', 15, 1, w=4, unit="s", thresholds=LAT, decimals=3),
    stat("Alertes actives", 'count(ALERTS{alertstate="firing"}) or vector(0)', 19, 1, w=5,
         thresholds=[{"color": "green", "value": None}, {"color": "red", "value": 1}]),
    ts("Sonde HTTP (1 = OK)", [target('probe_success{job="blackbox-http"}', "{{instance}}")], 0, 5, unit="none", min_=0, max_=1.1),
    ts("Durée de la sonde par phase", [target('sum by (phase) (probe_http_duration_seconds{job="blackbox-http"})', "{{phase}}")], 12, 5, unit="s", stack=True),
    {"id": nid(), "type": "table", "title": "Alertes en cours (Prometheus / Alertmanager)", "datasource": PROM,
     "gridPos": {"x": 0, "y": 13, "w": 14, "h": 8},
     "targets": [target('ALERTS{alertstate="firing"}', "", instant=True, fmt="table")],
     "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True, "Value": True, "__name__": True, "environment": True, "instance": True, "job": True}, "indexByName": {"alertname": 0, "severity": 1, "category": 2, "alertstate": 3}}}],
     "options": {"showHeader": True}, "fieldConfig": {"defaults": {}, "overrides": []}},
    {"id": nid(), "type": "table", "title": "Cibles supervisées", "datasource": PROM,
     "gridPos": {"x": 14, "y": 13, "w": 10, "h": 8},
     "targets": [target("up", "", instant=True, fmt="table")],
     "transformations": [{"id": "organize", "options": {"excludeByName": {"Time": True, "__name__": True, "environment": True, "service": True}, "renameByName": {"Value": "UP"}}}],
     "fieldConfig": {"defaults": {"mappings": [{"type": "value", "options": {"0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}]},
                     "overrides": [{"matcher": {"id": "byName", "options": "UP"}, "properties": [{"id": "custom.cellOptions", "value": {"type": "color-background"}}]}]},
     "options": {"showHeader": True}},
    ts("Redémarrages / erreurs serveur", [
        target(f'sum(increase(http_requests_total{{{APP},status_code=~"5.."}}[5m]))', "erreurs 5xx (5 min)", "A"),
        target(f"changes(process_start_time_seconds{{{APP}}}[30m])", "redémarrages (30 min)", "B"),
    ], 0, 21, w=24, h=7),
]

# =========================================================================== Sécurité
GATE_MAP = [{"type": "value", "options": {"0": {"text": "BLOQUÉ", "color": "red"}, "1": {"text": "AUTORISÉ", "color": "green"}}}]
sev_thr = [{"color": "green", "value": None}, {"color": "red", "value": 1}]
sec = [
    row("Chaîne CI/CD : résultat du security gate (dernière exécution)", 0),
    stat("Gate build (SAST / SCA / secrets)", 'devsecops_gate_status{stage="build"}', 0, 1, w=5, thresholds=RED_GREEN, mappings=GATE_MAP),
    stat("Gate DAST (OWASP ZAP)", 'devsecops_gate_status{stage="dast"}', 5, 1, w=5, thresholds=RED_GREEN, mappings=GATE_MAP),
    stat("Score de risque (build)", 'devsecops_risk_score{stage="build"}', 10, 1, w=4, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 10}]),
    stat("Vulnérabilités CRITIQUES ouvertes", 'sum(devsecops_findings{severity="CRITICAL"})', 14, 1, w=5, thresholds=sev_thr),
    stat("Vulnérabilités HAUTES ouvertes", 'sum(devsecops_findings{severity="HIGH"})', 19, 1, w=5, thresholds=[{"color": "green", "value": None}, {"color": "orange", "value": 1}]),
    {"id": nid(), "type": "bargauge", "title": "Vulnérabilités CRITIQUES et HAUTES par outil (dernière exécution)", "datasource": PROM,
     "gridPos": {"x": 0, "y": 5, "w": 12, "h": 8},
     "targets": [target('sum by (tool) (devsecops_findings{severity=~"CRITICAL|HIGH"})', "{{tool}}", instant=True)],
     "options": {"orientation": "horizontal", "displayMode": "gradient", "showUnfilled": True, "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False}},
     "fieldConfig": {"defaults": {"min": 0, "thresholds": {"mode": "absolute", "steps": [{"color": "green", "value": None}, {"color": "orange", "value": 1}, {"color": "red", "value": 2}]}}, "overrides": []}},
    ts("Historique du score de risque par étape", [target("devsecops_risk_score", "{{stage}}")], 12, 5, unit="none", min_=0),
    row("Sécurité applicative en production de test", 13),
    ts("Authentifications", [target("sum by (result) (rate(webmail_login_attempts_total[1m])) * 60", "{{result}}")], 0, 14, w=8, unit="none",
       thresholds=[{"color": "transparent", "value": None}, {"color": "red", "value": 20}], desc="Tentatives par minute. Alerte BruteForceSuspected au-delà de 20 échecs/min."),
    ts("Événements de sécurité applicatifs", [target("sum by (type) (rate(webmail_security_events_total[1m])) * 60", "{{type}}")], 8, 14, w=8, unit="none"),
    ts("Réponses 401 / 403 / 423 / 429", [target(f'sum by (status_code) (rate(http_requests_total{{{APP},status_code=~"401|403|423|429"}}[1m])) * 60', "{{status_code}}")], 16, 14, w=8, unit="none", stack=True),
    {"id": nid(), "type": "logs", "title": "Journal des événements de sécurité (Loki)", "datasource": LOKI,
     "gridPos": {"x": 0, "y": 22, "w": 24, "h": 10},
     "targets": [{"datasource": LOKI, "refId": "A", "expr": '{job="securemail", event=~"login_failed|login_locked|csrf_rejected|rate_limited|message_not_found_or_forbidden|internal_api_unauthorized"}'}],
     "options": {"showTime": True, "wrapLogMessage": True, "sortOrder": "Descending", "enableLogDetails": True, "prettifyLogMessage": False}},
]

OUT.mkdir(parents=True, exist_ok=True)
for name, dash in {
    "securemail-performance.json": dashboard("securemail-performance", "SecureMail - Performance & expérience utilisateur", perf, ["securemail", "performance"]),
    "securemail-availability.json": dashboard("securemail-availability", "SecureMail - Disponibilité", avail, ["securemail", "disponibilite"], time_from="now-3h"),
    "securemail-security.json": dashboard("securemail-security", "SecureMail - Sécurité (DevSecOps)", sec, ["securemail", "securite"], time_from="now-3h"),
}.items():
    (OUT / name).write_text(json.dumps(dash, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("écrit", OUT / name)
