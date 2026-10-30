---
status: accepted
---
# Zero Trust code lives in `libs/zt`, a forked `rustdesk-server` and `zt/server/`

| Code | Location |
|---|---|
| Certificate verification, transcript construction, the Policy bundle format and its evaluation | New workspace crate `libs/zt`, shared by the client, the Policy API and the hbbs/hbbr fork, so all three verify identically |
| Platform key stores | Client, under `src/platform/` |
| hbbs/hbbr | Fork `vladislav-rozhkov/rustdesk-server-zt`, depending on `libs/zt` through git |
| Policy API and Docker Compose files | This repo, under `zt/server/` |

The production compose runs hbbs, hbbr and the Policy API. `--profile lab` adds Authentik and step-ca for testing.

`hbb_common` is a submodule shared with upstream and is avoided. `src/server/connection.rs`, `src/client.rs` and `src/rendezvous_mediator.rs` get only thin hooks.
