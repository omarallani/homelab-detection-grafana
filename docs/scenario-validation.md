# Scénario de validation et résultats

Les dix étapes du cahier des charges ont été exécutées de bout en bout sur l'environnement
de test (Gitea + Gitea Actions, runner auto-hébergé, Docker Compose). La vidéo
`demo-securemail.mp4` montre le déroulement réel ; les résultats ci-dessous sont ceux des
exécutions enregistrées (8 décembre 2026).

## 1. Introduire volontairement une vulnérabilité

Commit `e4742a4` - *feat: recherche avancée avec tri dynamique* :

* `webmail/src/db.js` : la recherche construit sa requête SQL **par concaténation** de la
  saisie utilisateur (`term`) et du paramètre de tri (`sort`) ➜ injection SQL (CWE-89) ;
* `webmail/src/routes/mail.js` : la route transmet `req.query.sort` ;
* `notifier/notifier.py` : URL de webhook Slack **codée en dur** (secret exposé, CWE-798).

## 2. Commit dans le dépôt Git
`git commit` puis `git push` sur `main`.

## 3. Déclenchement automatique de la pipeline
Le push déclenche immédiatement l'exécution n° 2 du workflow *DevSecOps CI/CD* (aucune action manuelle).

## 4. Analyse SAST
Semgrep exécute les 13 règles du projet (après vérification des règles par `semgrep --test`) :
`Ran 13 rules on 18 files: 1 finding`.

## 5. Détection et classification

| Outil | Règle | Emplacement | Criticité |
|---|---|---|---|
| Semgrep | `sql-injection-string-concat` (CWE-89, OWASP A03) | `webmail/src/db.js:132` | CRITICAL |
| Gitleaks | `slack-webhook-url` (CWE-798) | `notifier/notifier.py:32` | CRITICAL |
| Tests | `recherche résistante à l'injection SQL` | `webmail/test/app.test.js` | échec (17/18) |
| npm audit | - | - | 0 vulnérabilité |

## 6. Rapport et politique de blocage

```
 SECURITY GATE - étape BUILD   commit e4742a477f   branche main
 SAST (Semgrep)           1 résultat(s)
 Secrets (Gitleaks)       1 résultat(s)
 SCA (npm audit)          0 résultat(s)
 Tests automatisés        ÉCHEC
 CRITICAL: 2   HIGH: 0   MEDIUM: 0   LOW: 0   INFO: 0   | score de risque : 20
 ⛔ DÉCISION : BLOCK
    - 2 vulnérabilité(s) CRITICAL (maximum autorisé : 0)
    - Échec des tests automatisés
```

* Rapport HTML `security-report-build.html` publié en artefact ;
* jobs *Build & déploiement*, *DAST* et *Charge* **non exécutés** (skipped) ;
* e-mail « ⛔ Pipeline BLOQUÉE - étape build - commit e4742a477f » reçu par `secops@` ;
* Grafana *Sécurité* : gate build **BLOQUÉ**, score 20, 2 vulnérabilités critiques ;
* alerte Prometheus `SecurityGateBlocked`.

**Correction** - commit `2e20e44` : requête entièrement paramétrée (le tri est choisi dans la
requête par `ORDER BY CASE ? WHEN 'date' ...`, la valeur utilisateur n'est jamais concaténée)
et webhook relu depuis la variable d'environnement `SLACK_WEBHOOK_URL`. Tests locaux : 18/18.
Exécution n° 3 : gate build **PASS** (0 vulnérabilité).

## 7. Déploiement dans l'environnement de test
`docker compose up -d --build --wait --no-deps webmail notifier` : images reconstruites,
conteneurs *Healthy*, test de fumée `{"status":"ok","version":"2e20e44"}`.

## 8. Scan DAST OWASP ZAP
Scan authentifié (compte `dast@`), spider : 29 URL, scan actif : 26 s.

| Alerte ZAP | Risque | Traitement |
|---|---|---|
| 10055 CSP: Wildcard Directive (`font-src`) | Medium | **risque accepté** (exception `zap-10055-font-src`, expire le 31/03/2027) |
| 10112 Session Management Response Identified | Info | - |
| 10104 User Agent Fuzzer | Info | - |
| 10031 User Controllable HTML Element Attribute | Info | valeurs échappées (aucune XSS exploitable) |

Décision DAST : **PASS** (0 High, 0 Medium ouverte). Le scan a lui-même été détecté par la
supervision (alerte `CsrfAttackSuspected` : requêtes forgées sans jeton CSRF valide).

## 9. Charge artificielle avec k6
150 utilisateurs virtuels (montée 30 s, plateau 2 min, descente 20 s), parcours :
connexion, boîte de réception, lecture, recherche, envoi (30 %).

| Indicateur | Résultat | Seuil |
|---|---|---|
| Requêtes | 15 411 (87 req/s) | - |
| Vérifications fonctionnelles | 100 % (12 805/12 805) | - |
| Erreurs HTTP | 0,00 % | < 2 % ✔ |
| Durée moyenne | 6,6 ms | - |
| p95 | 26,6 ms | < 800 ms ✔ |
| p99 | 94,8 ms | - |
| Maximum | 338 ms | - |

## 10. Observation CPU, RAM, temps de réponse dans Grafana
Pendant le plateau (tableau de bord *Performance & expérience utilisateur*) : ≈ 100 req/s
côté serveur, p95 ≈ 5 ms, 0 % d'erreurs 5xx, CPU du processus Node.js ≈ 19 % d'un cœur,
mémoire résidente ≈ 87 Mo, 150 VUs k6 affichés en direct. Traces visibles dans Jaeger, logs
dans Loki.

## Validation complémentaire de l'alerting

| Test | Déclenchement | Résultat |
|---|---|---|
| Force brute (`make attack`, 53 comptes visés) | > 20 échecs de connexion / min | `BruteForceSuspected` FIRING ≈ 50 s après le début, e-mail reçu, RESOLVED à la fin de l'attaque |
| Panne (`docker compose stop webmail`) | sonde Blackbox en échec 30 s | `WebmailDown` FIRING ; après `docker compose start webmail`, e-mails FIRING (mis en file d'attente pendant la panne) puis RESOLVED délivrés |

## Limites constatées

* Dans l'environnement de démonstration (Docker imbriqué, *snapshotter* containerd),
  cAdvisor ne remonte que les métriques globales : les séries par conteneur des
  graphiques CPU/Mémoire ne sont pas alimentées. Sur un hôte Docker standard, elles le sont.
* Le scan ZAP envoie de vrais messages via le formulaire d'envoi : les boîtes des
  destinataires visés reçoivent des messages de test. Utiliser des comptes dédiés.
* Le test de charge ne sature pas l'application à 150 VUs : pour mettre en évidence les
  alertes de performance, augmenter `VUS` (par ex. 400) ou réduire les ressources du conteneur.
