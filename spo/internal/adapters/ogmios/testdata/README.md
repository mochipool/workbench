# Ogmios response fixtures

HAND-WRITTEN, not recorded: no Ogmios endpoint was reachable when this adapter
was written (issue #42 tracks the live run). The shapes are those of the
published TypeScript schema of Ogmios (`@cardano-ogmios/schema` 6.14.0); the
values are made up, or are public preview identifiers of the Koios recordings.
Members the adapter does not read are partly left out.

Each file is one whole JSON-RPC response. The test server puts the id of the
request in place of `"id": null`. When a live service is available, replace the
files with recordings and update `docs/development/ogmios-unconfirmed.md`.
`reward_account_before_6_13.json` is the older shape, which must be refused.
