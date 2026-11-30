#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE="docker compose -f compose.yaml -f compose.prod.yaml"
set -a; . ./.env.local; set +a # MYSQL_PASSWORD, MYSQL_ROOT_PASSWORD pour l'interpolation de compose

echo "==> Build"
$COMPOSE build --pull app nginx

echo "==> Migrations"
$COMPOSE run --rm -T app php bin/console doctrine:migrations:migrate --no-interaction

echo "==> Recréation des conteneurs"
$COMPOSE up -d --remove-orphans
echo "==> Déploiement terminé → https://securescan.nicolascataluna.fr"
