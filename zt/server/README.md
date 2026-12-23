# Zero Trust server distributions

Use separate project directories, Compose project names and secrets for production and the lab. Compose reads `.env` even without a profile. Omitting `--profile lab` stops selecting identity containers but does **not** disable lab settings in a lab environment file.

## Production

Run the default services with an external step-ca and Authentik. Start with a clean environment and a **new** production env file outside the repository. Do not run `gen-env.sh` or copy the lab example. Set these public values.

- `ZT_HOST` is the published DNS name. Register Authentik client `policy-api` with callback `https://<ZT_HOST>:21120/auth/callback`.
- `ZT_CA_URL` and `ZT_OIDC_ISSUER` are the external HTTPS CA and Policy API issuer URLs.
- `ZT_ROOT_FINGERPRINT` and `ZT_POLICY_PUBLIC_KEY` are the same lowercase hex values built into the clients.
- `ZT_SERVER_DIR` can override the default sibling checkout of `rustdesk-server-zt`. Use the matching server revision with submodules initialized.

Keep all lab overrides unset. Mount the following files from the ignored `secrets/` directory, readable by container UID 1000 only. Use Linux line endings for the entrypoints.

| File under `secrets/` | Contents |
| --- | --- |
| `trust/certs/root_ca.crt`, `policy/certs/root_ca.crt` | Identical pinned PEM roots. The trust directory goes to hbbs and hbbr and must contain only the public root. |
| `policy/config/ca.json` | Filtered step-ca configuration containing only the encrypted `devices` JWK provisioner under `authority.provisioners`. Never mount the live CA directory. |
| `jwk_password` | Password for `devices`, used only by the Policy API. |
| `services_password` | Independent password for `services`, used by all three services to obtain TLS certificates. Configure separate passwords at the CA. |
| `broker_token` | Random shared token of at least 32 characters for hbbs and the Policy API. |
| `policy_key`, `policy_api_oidc_secret` | Policy API Ed25519 PKCS#8 key and Authentik client secret. |

Configure the external CA with the Device and Operator certificate templates, the services template and 24-hour limits. Restrict services certificates to server identities. Validate the service list before deployment.

```sh
docker compose -p zt-production --env-file /etc/zt/production.env config --services
docker compose -p zt-production --env-file /etc/zt/production.env up -d --build
```

Expect only policy-api, hbbs and hbbr. The optional health dependencies apply when lab services are selected. Keep ports 21121 and 21130 internal. Review isolation before deployment. In particular, hbbr currently mounts the entire ticket volume read-only under the same UID as hbbs, so it can also read the private ticket key.

## Isolated lab

Use `./gen-env.sh` and `docker compose --profile lab` as described in [the lab log](../../docs/zt/LAB.md). For an existing lab, add the three new settings from `.env.example` to the lab `.env` after the host and port settings. These are `ZT_OIDC_ISSUER`, `ZT_LAB_STEP_VOLUME` and `ZT_SERVICES_PASSWORD_FILE`. Keep the lab's existing keys. Set `ZT_ACCEPT_LAB=Y` only when testing lab certificates. Check `docker compose --profile lab config --services` for the three core services plus Authentik DB, server, worker and TLS proxy, step-ca-init and step-ca.

The lab shares the CA volume and provisioner password. A compromised relay or rendezvous container there can issue Device certificates. Never reuse this setup for production.
