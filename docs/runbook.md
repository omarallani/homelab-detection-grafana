# Runbook - réponse aux alertes

## WebmailDown
1. Grafana ➜ *Disponibilité* : quelle sonde échoue (`/healthz`, `/login`) ?
2. `docker compose -f deploy/docker-compose.yml ps webmail` et `... logs --tail 100 webmail`.
3. Conteneur arrêté : `docker compose ... up -d webmail`. Healthcheck en échec : vérifier
   l'accès à la base (`/data`), l'espace disque (dashboard Performance ➜ hôte).
4. Après rétablissement, vérifier la réception de l'e-mail `[RESOLVED]` et des e-mails en file d'attente.

## Latence
1. Dashboard *Performance* : la hausse du p95 coïncide-t-elle avec un pic de débit (charge)
   ou avec une seule route (régression) ?
2. Jaeger : traces les plus lentes du service `securemail` sur la période.
3. CPU du processus proche de 100 % d'un cœur ➜ saturation : augmenter les ressources ou
   répartir la charge (plusieurs réplicas derrière un répartiteur).

## Erreurs
1. Loki : `{job="securemail", level="error"}`.
2. Ouvrir la trace associée (champ *TraceID*).
3. Si l'erreur suit un déploiement : redéployer la version précédente (`APP_VERSION`).

## CPU
Voir *Latence*. Vérifier aussi qu'un test de charge ou un scan DAST n'est pas en cours
(annotation k6 / VUs sur le dashboard Performance).

## Mémoire
Comparer RSS et heap : un heap qui croît sans redescendre après GC indique une fuite.
Redémarrer le conteneur en mesure d'urgence et ouvrir un incident.

## BruteForce
1. Dashboard *Sécurité* ➜ journal Loki : IP sources et comptes visés
   (`{job="securemail", event=~"login_failed|login_locked"} | json`).
2. Les protections automatiques sont actives (verrouillage du compte après 5 échecs,
   limitation à 10 tentatives/min par IP et compte).
3. Si l'attaque persiste : bloquer l'IP au niveau du pare-feu / reverse proxy,
   prévenir les titulaires des comptes visés, forcer la réinitialisation des mots de passe.

## SecurityGateBlocked
Ouvrir le rapport `security-report-build.html` (artefact du job *Security gate*),
corriger le code, ou - si le risque est accepté - ajouter une exception **datée et
justifiée** dans `security/policy.yml` via une Pull Request relue par le responsable sécurité.
