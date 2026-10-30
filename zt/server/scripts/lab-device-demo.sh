#!/bin/sh
# Lab check of the Device enrolment path, run on the Docker host from zt/server:
#   register a throw-away P-256 key -> approve as alice -> challenge/token -> step ca sign.
# Needs openssl, curl, python3, step and a readable .env (ALICE_PASSWORD).
set -eu
cd "$(dirname "$0")/.."
. ./.env
HOST=${ZT_HOST:-192.168.0.214}
API=https://$HOST:21120
CA=https://$HOST:${STEP_CA_PORT:-9100}
ID=${1:-$(( $(date +%s) % 900000000 + 100000000 ))}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
docker compose --profile lab cp step-ca:/home/step/certs/root_ca.crt "$W/root.crt" >/dev/null

openssl ecparam -name prime256v1 -genkey -noout -out "$W/key.pem"
openssl pkey -in "$W/key.pem" -pubout -outform DER -out "$W/spki.der"
b64() { openssl base64 -A; }

{ printf 'rustdesk-zt-register-v1\0%s\0' "$ID"; cat "$W/spki.der"; } > "$W/reg.msg"
SIG=$(openssl dgst -sha256 -sign "$W/key.pem" "$W/reg.msg" | b64)
REG=$(curl -sk -X POST "$API/v1/devices" -H 'Content-Type: application/json' \
  -d "{\"rustdesk_id\":\"$ID\",\"spki\":\"$(b64 < "$W/spki.der")\",\"hostname\":\"demo-host\",\"role\":\"full\",\"signature\":\"$SIG\"}")
echo "register: $REG"
FP=$(echo "$REG" | sed 's/.*"fingerprint":"\([0-9a-f]*\)".*/\1/')
CODE=$(echo "$REG" | sed 's/.*"approval_code":"\([0-9a-f-]*\)".*/\1/')
echo "state: $(curl -sk "$API/v1/devices/$FP")"

token_request() {
  NONCE=$(curl -sk -X POST "$API/v1/devices/$FP/challenge" | sed 's/.*"nonce":"\([^"]*\)".*/\1/')
  { printf 'rustdesk-zt-token-v1\0%s\0' "$FP"; printf '%s' "$NONCE" | openssl base64 -d -A; } > "$W/tok.msg"
  TSIG=$(openssl dgst -sha256 -sign "$W/key.pem" "$W/tok.msg" | b64)
  curl -sk -X POST "$API/v1/devices/$FP/token" -H 'Content-Type: application/json' \
    -d "{\"nonce\":\"$NONCE\",\"signature\":\"$TSIG\"}"
}
echo "token before approval: $(token_request)"

python3 scripts/helpdesk.py alice "$ALICE_PASSWORD" approve "$FP" "$CODE" demo
echo "state: $(curl -sk "$API/v1/devices/$FP")"

TOK=$(token_request)
echo "token response (token redacted): $(echo "$TOK" | sed 's/"token":"[^"]*"/"token":"..."/')"
JWT=$(echo "$TOK" | sed 's/.*"token":"\([^"]*\)".*/\1/')

URN=urn:rustdesk-zt:id:$ID
step certificate create --csr --key "$W/key.pem" --no-password --insecure --san "$URN" "$URN" "$W/csr.pem" --force >/dev/null
step ca sign --token "$JWT" --ca-url "$CA" --root "$W/root.crt" "$W/csr.pem" "$W/device.crt" --force
step certificate inspect "$W/device.crt" --short
openssl x509 -in "$W/device.crt" -noout -ext subjectAltName,extendedKeyUsage

# The new Device certificate authenticates to the mTLS endpoints.
cat "$W/device.crt" "$W/root.crt" > "$W/chain.crt"
echo "GET /v1/bundle without certificate: $(curl -s --cacert "$W/root.crt" "$API/v1/bundle")"
sleep 1
BUNDLE=$(curl -s --cacert "$W/root.crt" --cert "$W/chain.crt" --key "$W/key.pem" "$API/v1/bundle")
echo "GET /v1/bundle with the Device certificate: $(echo "$BUNDLE" | cut -c1-120)..."
echo "GET /v1/events (3 s): $(curl -s -m 3 --cacert "$W/root.crt" --cert "$W/chain.crt" --key "$W/key.pem" "$API/v1/events" | cut -c1-120 | head -3)" || true
