#!/bin/sh
# Audit des assets JS (importmap) en CI.
# importmap:audit interroge l'API GitHub sans token : sur un runner partagé, la limite d'appels
# (60 par heure et par adresse IP) est souvent déjà atteinte, et l'étape échouait sans raison.
# - vraie faille ou autre erreur : échec, comme avant ;
# - limite d'API atteinte : 3 essais espacés, puis avertissement visible au lieu d'un échec.
# Usage : sh .github/importmap-audit.sh [commande]   (commande : php bin/console importmap:audit)

AUDIT="${1:-php bin/console importmap:audit}"
WAIT="${IMPORTMAP_AUDIT_WAIT:-30}"

attempt=1
while [ "$attempt" -le 3 ]; do
    if out=$($AUDIT 2>&1); then
        echo "$out"
        exit 0
    fi
    echo "$out"

    if ! echo "$out" | grep -qi "rate limit"; then
        exit 1
    fi

    if [ "$attempt" -lt 3 ]; then
        echo "Limite de l'API GitHub atteinte, nouvel essai dans ${WAIT} s (${attempt}/3)"
        sleep "$WAIT"
    fi
    attempt=$((attempt + 1))
done

echo "::warning::importmap:audit non vérifié : limite de l'API GitHub atteinte sur le runner. Relancer le job pour auditer les assets JS."
exit 0
