#!/bin/sh
# step-ca disables an OIDC provisioner for good if Authentik is unreachable at start-up, so wait for it.
AK="http://${ZT_HOST}:${AUTHENTIK_PORT_HTTP}/application/o"
for app in step-ca step-ca-lab; do
  until curl -sf -o /dev/null "$AK/$app/.well-known/openid-configuration"; do echo "waiting for Authentik app $app"; sleep 3; done
done
# The OIDC provisioners use Authentik over https (`step oauth` refuses http), through the
# `authentik-tls` proxy and the lab certificate.
sh /init/authentik-tls.sh || exit 1
(while sleep 43200; do sh /init/authentik-tls.sh; done) &
AKS="https://${ZT_HOST}:${AUTHENTIK_PORT_HTTPS}/application/o"
for app in step-ca step-ca-lab; do
  until curl -sf -o /dev/null --cacert /home/step/certs/root_ca.crt "$AKS/$app/.well-known/openid-configuration"; do echo "waiting for Authentik over https"; sleep 3; done
done
# step-ca's own discovery and JWKS fetches must trust the lab root.
export SSL_CERT_FILE=/home/step/certs/root_ca.crt
exec step-ca /home/step/config/ca.json --password-file /run/secrets/ca_password
