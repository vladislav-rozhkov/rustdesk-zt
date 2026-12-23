#!/bin/sh
# Obtains the server certificate from the step-ca `services` provisioner (key converted to PKCS#8,
# chain = leaf, intermediate, pinned root), renews it every 12 h (the server reloads the files),
# then runs the given hbbs/hbbr command.
set -eu
: "${ZT_CA_URL:?}" "${ZT_ROOT_CERT:?}" "${ZT_ROOT_FINGERPRINT:?}" "${ZT_CERT_FILE:?}" "${ZT_KEY_FILE:?}" "${ZT_CERT_SANS:?}"
export STEPPATH=/tmp/step
mkdir -p "$STEPPATH"

[ "$(step certificate fingerprint "$ZT_ROOT_CERT")" = "$ZT_ROOT_FINGERPRINT" ] \
  || { echo "$ZT_ROOT_CERT does not match ZT_ROOT_FINGERPRINT" >&2; exit 1; }

obtain() {
  w=$(mktemp -d)
  sans=""
  for s in $ZT_CERT_SANS; do sans="$sans --san $s"; done
  # shellcheck disable=SC2086
  step ca certificate "${ZT_CERT_SANS%% *}" "$w/leaf.crt" "$w/ec.key" --force --kty EC --crv P-256 \
    --ca-url "$ZT_CA_URL" --root "$ZT_ROOT_CERT" \
    --provisioner services --provisioner-password-file /run/secrets/services_password $sans \
    && step crypto key format "$w/ec.key" --pem --pkcs8 --no-password --insecure --force --out "$w/key.pem" \
    && cat "$w/leaf.crt" "$ZT_ROOT_CERT" > "$w/chain.pem" \
    && mv "$w/key.pem" "$ZT_KEY_FILE" && mv "$w/chain.pem" "$ZT_CERT_FILE"
  rc=$?
  rm -rf "$w"
  return $rc
}

until obtain; do echo "waiting for step-ca"; sleep 5; done

(
  while :; do
    sleep 43200
    obtain || echo "certificate renewal failed"
  done
) &

exec "$@"
