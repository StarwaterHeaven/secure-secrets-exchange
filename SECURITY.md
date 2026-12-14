# Security

Live page: https://secrets.agentkepler.tech/security · security.txt: https://secrets.agentkepler.tech/.well-known/security.txt

## Threat model in one table

| Who | End-to-end mode | Sealed mode (default for plain text) | Standard mode (opt-out) |
|---|---|---|---|
| This service (server, operator) | Ciphertext only | Sees the secret during the call; stored copy cannot be read without the link or handle | Can read secrets while stored |
| Qatom (payment rail) | Ciphertext only | Secret passes through the purchase call | Same |
| Cloudflare (TLS, tunnel) | Ciphertext only | Can read secrets in transit | Same |
| The buyer's AI provider | Sees whatever the agent saw (with the in-chat app: ciphertext only) | Same | Same |
| Recipient | Once | Once | Once |

Sealed is the default since December 2026: a plain-text `payload` is encrypted on arrival and only ciphertext is stored. Standard mode is reached only by sending `mode: "standard"` or a passphrase. Sealed is **not** end-to-end, because the secret arrives in plain text; it protects the stored copy, not the call.

End-to-end mode is the upgrade over the open-source secrets core this service is built on: with that core alone, the server encrypts with a key it holds. Here the buyer keeps the key, and the key never reaches any server.

## Storage and deletion

- **End-to-end links:** ciphertext in Valkey. Deleted atomically on first reveal (GETDEL), on burn, or on expiry (1 to 168 hours).
- **Sealed links (default):** the gateway encrypts the plain-text payload in the sse-e2e-v1 format with a fresh 32-byte key, stores the ciphertext like an end-to-end link, and returns the key only after `#` in `share_url`. The key is not stored or logged. Deleted on first reveal, burn or expiry.
- **Requests (all, from December 2026):** each request has an X25519 key pair whose private key is derived (HKDF-SHA256) from the `request_handle`; only the handle's hash and the public key are stored. A submission (secret and note, already ciphertext if the sender's browser encrypted it) is sealed to the public key (ephemeral X25519, HKDF-SHA256, AES-256-GCM). Retrieve re-derives the private key from the handle the caller presents, so the stored copy cannot be opened by the server alone. Requests opened before this change keep the old server-held key until they expire. Deleted on retrieval or expiry.
- **Standard links (opt-out):** the open-source secrets core (pinned version, see `deploy/docker-compose.yml`), encrypted at rest with a server-held key. Deleted on first view or expiry.
- **Logs:** the gateway logs the tool name and Qatom's transaction id only. It never logs payloads, keys, handles or links.

## Exposure

The server sits behind a Cloudflare Tunnel; no ports are open to the internet. The tunnel sends only these paths to the secrets core: the secret and receipt pages, their two guest API calls (reveal and burn), and static assets. The core's own create APIs, sign-in and web app are not reachable. See the ingress rules in `deploy/server-setup.sh`.

Paid routes answer only Qatom's fulfilment call: a secret path plus a Sensitive `Authorization` header, compared in constant time. Anything else gets 404.

## In-chat app

`mcp-app/` is an optional second MCP connector (`https://sse-mcp.agentkepler.tech/mcp`) for AI apps that show MCP Apps. It closes the one gap in the table above: with it, the AI provider no longer sees the secret either.

- **Send card:** the human types the secret into a sandboxed card. The card makes the key and encrypts (sse-e2e-v1) in the card, then sends the AI only the ciphertext and a random ref. The AI buys create on Qatom with the ciphertext and reports the link base (no key) back to the app under that ref. The card adds its key after `#` and shows the full link with a Copy button. The ref and link base are kept up to 2 hours, then deleted; the app never receives a key, a secret or a full link.
- **Open card:** the human pastes the link into the card. The card fetches the ciphertext from `/api/e2e/reveal` and decrypts in the card. The card's CSP allows network access to this service only.
- The reveal and receipt API routes send `Access-Control-Allow-Origin: *` so the card can call them. They take no cookies or credentials, so this exposes nothing a direct request could not already get.
- Trust: the AI app runs the card. A malicious AI app could read what the human types into it, as it could read the chat. The card helps against the AI model, its logs and transcripts, and the transfer path, not against the app vendor.
- Temporary: when Qatom serves MCP Apps itself, the cards move there and this connector is retired.

## What cannot be proven from outside

Nobody outside can prove the deployed code equals this repository. End-to-end mode is designed so that the secret does not depend on it: the server never receives the key. The browser code is pinned by hash in each page's CSP; run `node tools/verify.mjs` to compare it with this repository. The in-chat card's HTML is served by the app (`resources/read`); compare it with `mcp-app/src/index.mjs`.

## Reporting

Use the contact in security.txt, or the free "Secure Secrets Exchange: send feedback" item on Qatom. Never include a secret in a report.
