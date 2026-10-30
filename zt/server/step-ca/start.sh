#!/bin/sh
# step-ca disables an OIDC provisioner for good if Authentik is unreachable at start-up, so wait for it.
AK="http://${ZT_HOST}:${AUTHENTIK_PORT_HTTP}/application/o"
for app in step-ca step-ca-lab; do
  until curl -sf -o /dev/null "$AK/$app/.well-known/openid-configuration"; do echo "waiting for Authentik app $app"; sleep 3; done
done
exec step-ca /home/step/config/ca.json --password-file /run/secrets/ca_password
