#!/bin/sh
# Obtains the server certificate from the step-ca `services` provisioner, renews it every 12 h
# (policy-api reloads the file), then runs policy-api.
set -eu

# One-off commands such as `keygen` need no certificate.
case "${1:-serve}" in
  keygen|pubkey) exec policy-api "$@" ;;
esac

: "${ZT_CA_URL:?}" "${ZT_ROOT_CERT:?}" "${ZT_HOST:?}"
export STEPPATH=/data/step
TLS=/data/tls
CERT=$ZT_SERVER_CERT
KEY=$ZT_SERVER_KEY
mkdir -p "$TLS" "$STEPPATH"

obtain() {
  step ca certificate "$ZT_HOST" "$CERT" "$KEY" --force \
    --ca-url "$ZT_CA_URL" --root "$ZT_ROOT_CERT" \
    --provisioner services --provisioner-password-file /run/secrets/services_password \
    --san "$ZT_HOST" --san policy-api --san localhost
}

until obtain; do echo "waiting for step-ca"; sleep 5; done

(
  while :; do
    sleep 43200
    step ca renew --force --ca-url "$ZT_CA_URL" --root "$ZT_ROOT_CERT" "$CERT" "$KEY" || obtain || echo "certificate renewal failed"
  done
) &

exec policy-api "$@"
