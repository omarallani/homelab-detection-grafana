#!/usr/bin/env python3
"""
Notifier - passerelle de notifications de la plateforme.

Reçoit :
  POST /alertmanager  webhook Alertmanager (alertes de supervision)
  POST /pipeline      résultat du security gate (CI/CD)
et diffuse vers :
  - la boîte e-mail de l'équipe SecOps (API interne du Webmail) ;
  - Slack et/ou Discord si SLACK_WEBHOOK_URL / DISCORD_WEBHOOK_URL sont définis.
Expose aussi GET /healthz, GET /metrics (Prometheus) et GET / (historique).

Aucune dépendance externe (bibliothèque standard Python 3.10+).
"""
from __future__ import annotations

import html
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WEBMAIL_URL = os.environ.get("WEBMAIL_URL", "http://webmail:3000")
INTERNAL_API_TOKEN = os.environ.get("INTERNAL_API_TOKEN", "")
NOTIFY_TO = os.environ.get("NOTIFY_TO", "secops@securemail.local")
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "")
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "")
PORT = int(os.environ.get("PORT", "9095"))

logging.basicConfig(level=logging.INFO, format='{"time":"%(asctime)s","level":"%(levelname)s","service":"notifier","msg":%(message)s}')
log = logging.getLogger("notifier")

RETRY_QUEUE: deque = deque(maxlen=500)   # e-mails en attente si le Webmail est indisponible
HISTORY: deque = deque(maxlen=100)
COUNTER: Counter = Counter()
LOCK = threading.Lock()


def post_json(url: str, payload: dict, headers: dict | None = None) -> bool:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, OSError) as exc:
        log.warning(json.dumps(f"envoi vers {url.split('?')[0]} impossible : {exc}"))
        return False


def send_email(subject: str, body: str) -> bool:
    return post_json(f"{WEBMAIL_URL}/internal/deliver",
                     {"from": "alerting@securemail.local", "to": NOTIFY_TO, "subject": subject, "body": body},
                     {"Authorization": f"Bearer {INTERNAL_API_TOKEN}"})


def retry_loop() -> None:
    """Renvoie les e-mails non délivrés (ex. alerte WebmailDown pendant la panne)."""
    while True:
        time.sleep(15)
        for _ in range(len(RETRY_QUEUE)):
            subject, body, first_try = RETRY_QUEUE.popleft()
            if send_email(subject, body):
                with LOCK:
                    COUNTER[("retry", "email", "ok")] += 1
                log.info(json.dumps(f"e-mail différé délivré : {subject}", ensure_ascii=False))
            elif time.time() - first_try < 3600:
                RETRY_QUEUE.append((subject, body, first_try))


def dispatch(source: str, severity: str, subject: str, body: str) -> None:
    channels = {}
    channels["email"] = send_email(subject, body)
    if not channels["email"]:
        RETRY_QUEUE.append((subject, body, time.time()))
    if SLACK_WEBHOOK_URL:
        channels["slack"] = post_json(SLACK_WEBHOOK_URL, {"text": f"*{subject}*\n{body}"})
    if DISCORD_WEBHOOK_URL:
        channels["discord"] = post_json(DISCORD_WEBHOOK_URL, {"content": f"**{subject}**\n{body[:1800]}"})
    with LOCK:
        for ch, ok in channels.items():
            COUNTER[(source, ch, "ok" if ok else "error")] += 1
        HISTORY.appendleft({"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "source": source,
                            "severity": severity, "subject": subject, "channels": channels})
    log.info(json.dumps(f"[{source}] {subject} -> {channels}", ensure_ascii=False))


def handle_alertmanager(payload: dict) -> None:
    for alert in payload.get("alerts", []):
        labels, ann = alert.get("labels", {}), alert.get("annotations", {})
        status = alert.get("status", payload.get("status", "firing")).upper()
        sev = labels.get("severity", "warning")
        icon = "🔴" if status == "FIRING" and sev == "critical" else "🟠" if status == "FIRING" else "🟢"
        subject = f"{icon} [{status}] {labels.get('alertname', 'Alerte')} ({sev})"
        body = "\n".join([
            ann.get("summary", ""),
            "",
            ann.get("description", ""),
            "",
            f"Statut      : {status}",
            f"Criticité   : {sev}",
            f"Service     : {labels.get('job', labels.get('service', '-'))}",
            f"Début       : {alert.get('startsAt', '-')}",
            f"Fin         : {alert.get('endsAt', '-') if status == 'RESOLVED' else '-'}",
            f"Runbook     : {ann.get('runbook', '-')}",
            f"Tableau de bord : {ann.get('dashboard', '-')}",
        ])
        dispatch("alertmanager", sev, subject, body)


def handle_pipeline(p: dict) -> None:
    ctx, counts = p.get("context", {}), p.get("counts", {})
    decision = p.get("decision", "?")
    icon = {"PASS": "✅", "WARN": "⚠️", "BLOCK": "⛔"}.get(decision, "ℹ️")
    verb = {"PASS": "validée", "WARN": "validée avec avertissements", "BLOCK": "BLOQUÉE"}.get(decision, decision)
    subject = f"{icon} Pipeline {verb} - étape {p.get('stage')} - commit {ctx.get('commit')}"
    lines = [
        f"Décision du security gate : {decision}",
        f"Branche : {ctx.get('branch')}   Commit : {ctx.get('commit')}   Auteur : {ctx.get('actor')}",
        f"Score de risque : {p.get('risk_score')}",
        "Vulnérabilités : " + ", ".join(f"{k}={v}" for k, v in counts.items()),
        "",
        "Motifs :",
        *[f"  - {r}" for r in p.get("reasons", [])],
    ]
    if p.get("top_findings"):
        lines += ["", "Principales vulnérabilités :"]
        lines += [f"  [{f['severity']}] {f['tool']} {f['rule']} - {f['location']}" for f in p["top_findings"]]
    if ctx.get("run_url"):
        lines += ["", f"Détails : {ctx['run_url']}"]
    dispatch("pipeline", decision.lower(), subject, "\n".join(lines))


class Handler(BaseHTTPRequestHandler):
    server_version = "notifier"

    def log_message(self, fmt, *args):  # journalisation gérée par `log`
        pass

    def _send(self, code: int, body: str, ctype: str = "application/json") -> None:
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            return self._send(200, '{"status":"ok"}')
        if self.path == "/metrics":
            with LOCK:
                lines = ["# TYPE notifier_retry_queue_size gauge", f"notifier_retry_queue_size {len(RETRY_QUEUE)}",
                         "# TYPE notifier_notifications_total counter"]
                lines += [f'notifier_notifications_total{{source="{s}",channel="{c}",status="{st}"}} {n}' for (s, c, st), n in COUNTER.items()]
            return self._send(200, "\n".join(lines) + "\n", "text/plain; version=0.0.4")
        if self.path == "/":
            with LOCK:
                rows = "".join(f"<tr><td>{html.escape(h['time'])}</td><td>{html.escape(h['source'])}</td><td>{html.escape(h['subject'])}</td>"
                               f"<td>{html.escape(', '.join(f'{k}:{v}' for k, v in h['channels'].items()))}</td></tr>" for h in HISTORY)
            return self._send(200, f"<!DOCTYPE html><meta charset=utf-8><title>Notifier</title><h1>Notifications envoyées</h1>"
                                   f"<table border=1 cellpadding=6><tr><th>Date</th><th>Source</th><th>Sujet</th><th>Canaux</th></tr>{rows}</table>", "text/html")
        self._send(404, '{"error":"not found"}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length > 1_000_000:
            return self._send(413, '{"error":"payload too large"}')
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except json.JSONDecodeError:
            return self._send(400, '{"error":"invalid json"}')
        if self.path == "/alertmanager":
            threading.Thread(target=handle_alertmanager, args=(payload,), daemon=True).start()
        elif self.path == "/pipeline":
            threading.Thread(target=handle_pipeline, args=(payload,), daemon=True).start()
        else:
            return self._send(404, '{"error":"not found"}')
        self._send(202, '{"status":"accepted"}')


if __name__ == "__main__":
    log.info(json.dumps(f"démarrage sur le port {PORT}, destinataire {NOTIFY_TO}"))
    threading.Thread(target=retry_loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
