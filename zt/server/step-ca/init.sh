#!/bin/sh
# One-shot, idempotent: creates the CA, the five provisioners and the 24h duration caps.
# Reconfigure by removing the `step` volume (docker compose --profile lab down -v).
set -eu
CFG=/home/step/config/ca.json
DONE=/home/step/.zt-init-done
CLAIMS='{"minTLSCertDuration":"5m","maxTLSCertDuration":"24h","defaultTLSCertDuration":"24h"}'

# JWK provisioner `services`: server certificates (serverAuth + clientAuth) for the Policy API, hbbs and hbbr.
add_services() {
  jq -e '.authority.provisioners[] | select(.name == "services")' "$CFG" >/dev/null && return 0
  step crypto jwk create /tmp/spub.json /tmp/spriv.json --password-file /run/secrets/jwk_password --kty EC --crv P-256 --use sig
  jq --argjson c "$CLAIMS" --slurpfile pub /tmp/spub.json --slurpfile priv /tmp/spriv.json '.authority.provisioners += [{type:"JWK",name:"services",key:$pub[0],encryptedKey:($priv[0]|[.protected,.encrypted_key,.iv,.ciphertext,.tag]|join(".")),claims:$c,options:{x509:{templateFile:"/templates/services.json"}}}]' "$CFG" > "$CFG.new" && mv "$CFG.new" "$CFG"
  rm -f /tmp/spub.json /tmp/spriv.json
  echo "provisioner services added; restart step-ca"
}

# `step oauth` accepts only an https provider, so the OIDC provisioners use Authentik on its https port.
oidc_https() {
  jq --arg u "https://${ZT_HOST}:${AUTHENTIK_PORT_HTTPS}" '(.authority.provisioners[] | select(.type == "OIDC") | .configurationEndpoint) |= sub("^https?://[^/]+"; $u)' "$CFG" > "$CFG.new" && mv "$CFG.new" "$CFG"
}

if [ -f "$DONE" ]; then
  add_services
  oidc_https
  echo "CA already initialised"
  exit 0
fi
rm -rf /home/step/config /home/step/certs /home/step/secrets /home/step/db

AK="http://${ZT_HOST}:${AUTHENTIK_PORT_HTTP}/application/o"

for app in step-ca step-ca-lab; do
  until curl -sf -o /dev/null "$AK/$app/.well-known/openid-configuration"; do echo "waiting for Authentik app $app"; sleep 5; done
done

step ca init --name "RustDesk ZT Lab CA" --dns "$ZT_HOST" --dns localhost --address :9000 \
  --provisioner devices --deployment-type standalone \
  --password-file /run/secrets/ca_password --provisioner-password-file /run/secrets/jwk_password

# `step ca provisioner add` always probes the admin API, so write the provisioners as JSON.
step crypto jwk create /tmp/pub.json /tmp/priv.json --password-file /run/secrets/jwk_password --kty EC --crv P-256 --use sig
jq --slurpfile pub /tmp/pub.json --slurpfile priv /tmp/priv.json '.authority.provisioners += [{type:"JWK",name:"devices-lab",key:$pub[0],encryptedKey:($priv[0]|[.protected,.encrypted_key,.iv,.ciphertext,.tag]|join("."))}]' "$CFG" > "$CFG.new" && mv "$CFG.new" "$CFG"
rm -f /tmp/pub.json /tmp/priv.json

oidc() { jq --arg n "$1" --arg c "$2" --arg u "$AK/$2/.well-known/openid-configuration" '.authority.provisioners += [{type:"OIDC",name:$n,clientID:$c,clientSecret:"unused-public-client",configurationEndpoint:$u}]' "$CFG" > "$CFG.new" && mv "$CFG.new" "$CFG"; }
oidc authentik step-ca
oidc authentik-lab step-ca-lab

oidc_https
add_services
jq --argjson c "$CLAIMS" '
  .authority.claims = $c
  | .authority.provisioners |= map(
      .claims = $c
      | .options.x509.templateFile = "/templates/" + .name + ".json")
' "$CFG" > "$CFG.new"
mv "$CFG.new" "$CFG"
touch "$DONE"
echo "init done"
