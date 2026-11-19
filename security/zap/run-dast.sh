#!/usr/bin/env bash
# Lance le scan DAST OWASP ZAP (Automation Framework) contre l'environnement de test.
# Usage : TARGET_URL=http://localhost:8080 REPORT_DIR=reports security/zap/run-dast.sh
set -euo pipefail
TARGET_URL="${TARGET_URL:-http://localhost:8080}"
REPORT_DIR="$(realpath -m "${REPORT_DIR:-reports}")"
# compte de test dédié au scan (créé uniquement dans l'environnement de test)
ZAP_USER="${ZAP_USER:-dast@securemail.local}"
ZAP_PASSWORD="${ZAP_PASSWORD:-Dast#Scan2026}"
ZAP_BIN="${ZAP_BIN:-$(command -v zap.sh || echo /opt/zap/zap.sh)}"
PLAN="$(dirname "$0")/zap-plan.yaml"
mkdir -p "$REPORT_DIR"

echo "[dast] cible : $TARGET_URL"
# 1. Ouverture d'une session authentifiée (compte de test dédié au scan)
jar="$(mktemp)"
csrf="$(curl -fsS -c "$jar" -b "$jar" "$TARGET_URL/login" | grep -o 'name="_csrf" value="[a-f0-9]*"' | head -1 | sed 's/.*value="//;s/"//')"
code="$(curl -sS -o /dev/null -w '%{http_code}' -c "$jar" -b "$jar" --data-urlencode "email=$ZAP_USER" --data-urlencode "password=$ZAP_PASSWORD" --data-urlencode "_csrf=$csrf" "$TARGET_URL/login")"
[ "$code" = "302" ] || { echo "[dast] échec de l'authentification du compte de scan (HTTP $code)"; exit 2; }
sid="$(awk '$6=="sm.sid"{print $7}' "$jar")"
rm -f "$jar"
echo "[dast] session de scan ouverte"

# 2. Scan ZAP : la session est injectée dans chaque requête
export TARGET_URL REPORT_DIR
export ZAP_AUTH_HEADER="Cookie" ZAP_AUTH_HEADER_VALUE="sm.sid=$sid"
# le proxy interne de ZAP écoute sur un port dédié (8080 est utilisé par le Webmail)
"$ZAP_BIN" -cmd -silent -port "${ZAP_PORT:-18090}" -dir "$(mktemp -d)" -autorun "$(realpath "$PLAN")"
echo "[dast] rapports : $REPORT_DIR/zap-report.html, $REPORT_DIR/zap-report.json"
