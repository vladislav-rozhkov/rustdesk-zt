#!/bin/sh
# Lab only: the certificate the `authentik-tls` proxy serves on Authentik's https port, issued
# from the lab CA's intermediate key. `step oauth` accepts only an https OIDC provider, step-ca
# can't issue through itself before it is running, and Authentik serves only its built-in
# certificate to clients that send no SNI, which is every client that dials the lab by IP.
# Production Authentik has a publicly trusted (Let's Encrypt) certificate instead.
set -eu
D=/home/step/authentik-tls
mkdir -p "$D"
step certificate create "$ZT_HOST" "$D/tls.crt.new" "$D/tls.key.new" --profile leaf \
  --ca /home/step/certs/intermediate_ca.crt --ca-key /home/step/secrets/intermediate_ca_key \
  --ca-password-file /run/secrets/ca_password --san "$ZT_HOST" --not-after 24h \
  --kty EC --crv P-256 --bundle --no-password --insecure --force >/dev/null
mv "$D/tls.key.new" "$D/tls.key"
mv "$D/tls.crt.new" "$D/tls.crt"
