#!/bin/sh
# Creates .env (from .env.example) and secrets/ with random values. Never overwrites existing values.
set -eu
cd "$(dirname "$0")"
[ -f .env ] || cp .env.example .env
rnd() { openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | cut -c1-"$1"; }
for k in PG_PASS AUTHENTIK_SECRET_KEY AUTHENTIK_BOOTSTRAP_PASSWORD AUTHENTIK_BOOTSTRAP_TOKEN ALICE_PASSWORD BOB_PASSWORD CA_PASSWORD JWK_PASSWORD POLICY_API_OIDC_SECRET BROKER_TOKEN; do
  grep -q "^$k=" .env || echo "$k=" >> .env
  if grep -q "^$k=$" .env; then
    n=32; [ "$k" = AUTHENTIK_SECRET_KEY ] && n=64
    sed -i "s|^$k=$|$k=$(rnd $n)|" .env
  fi
done
umask 077
mkdir -p secrets
chmod 755 secrets
for k in CA_PASSWORD JWK_PASSWORD POLICY_API_OIDC_SECRET BROKER_TOKEN; do
  f="secrets/$(echo "$k" | tr 'A-Z' 'a-z')"
  [ -f "$f" ] || printf '%s' "$(grep "^$k=" .env | cut -d= -f2-)" > "$f"
  chmod 644 "$f"
done
