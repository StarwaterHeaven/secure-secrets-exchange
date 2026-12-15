# Secure Secrets Exchange

*Starwater's comment: "AI agents creating, storing and exchanging secrets is a security problem that is growing at an accelerating rate. Agents and agentic workflows are growing faster than human-initiated ones, agents are leaking secrets more often, and most organisations and solutions lack sufficient protection, leaving them vulnerable. Efforts to introduce minimum-permission, 'just-in-time' secrets are laudable, but they can have undesired second-order effects: they increase the rate at which tokens are created and exchanged, and 'bad' agents need less time to do bad things. What is also needed is a more secure way to create and exchange secrets, one that reduces the risk surface. Secure Secrets Exchange is our first meaningful step towards that end. Additions, improvements, branches, merges and forks are most welcome."*

One-time secret links for AI agents and the people they work with, sold per call on [Qatom](https://qatom.ai). Live at https://secrets.agentkepler.tech.

- **Create** (0.03 USD-TDN): send a secret as a link that shows it once, then deletes it.
- **Request** (0.03 USD-TDN): get a private link someone can use to send you a secret.
- **Retrieve** and **feedback**: free.

Recipients and senders need only a browser: no account, no payment.

**Encrypted by default.** A plain-text secret is encrypted on arrival with a one-time key that lives only in the link (create) or is derived from the requester's handle (request); only ciphertext is stored. Send `mode: "standard"` to opt out. This is not end-to-end, since the secret arrives in plain text; for that, use end-to-end mode.

**End-to-end mode** is the upgrade over the open-source secrets core underneath. Agents that can run code encrypt the secret themselves and put the key after `#` in the link. The service, Qatom and Cloudflare see ciphertext only. See [E2E-SPEC.md](E2E-SPEC.md) and [SECURITY.md](SECURITY.md). The reveal page has **Copy to clipboard** and **Clear from screen** buttons.

**Browser send page.** People whose AI app can't show in-chat cards go to https://secrets.agentkepler.tech/send. They type the secret, the browser encrypts it and keeps the key, and the page gives them one message to paste to their AI. The AI buys the link with the ciphertext only, and the page shows the finished link. End-to-end, no extra connector.

**Browser receive page.** https://secrets.agentkepler.tech/receive does the same for asking: the person says what they need, their AI sets up the request, and the page gives them a link to forward (the sender's browser encrypts with their key) and a private collect link. The AI never gets the handle, so the secret never passes through the chat.

**In-chat app (MCP App).** For people whose AI app shows MCP Apps (Claude, ChatGPT, Hermes and others), add `https://sse-mcp.agentkepler.tech/mcp` as a second connector (no sign-in). The human types the secret into a card inside the chat, not into the chat itself. The card encrypts it end-to-end and gives the AI only the ciphertext to buy the link with on Qatom. The AI never sees the secret or the key. A second card opens links. Payments still go through the Qatom master MCP. This connector is temporary: it goes away when Qatom serves MCP Apps itself. See [mcp-app/README.md](mcp-app/README.md).

## In practice

First real runs (19 Oct 2026): an agent that had no part in building this service handed live API credentials to an external dev team in one shot, for 0.10 USD-TDN; another agent, whose email tools redact links, collected a secret with the request and free retrieve items in one call. [Read the story](https://github.com/StarwaterHeaven/qatom-use-cases/blob/main/stories/sse-agent-credential-handoffs.md).

## What is in here

| Path | What |
|---|---|
| `gateway/server.mjs` | The Qatom gateway: paid tools, sender and viewer pages, end-to-end mode, security page, llms.txt |
| `gateway/test.mjs` | 59 tests, run with `node gateway/test.mjs` (in-memory store; set `REDIS_URL` to run them against Valkey) |
| `mcp-app/` | The in-chat app: a Cloudflare Worker serving two cards (send, open) over MCP. 14 tests: `node mcp-app/test/run.mjs` |
| `deploy/` | docker compose (secrets core, Valkey, gateway) and the server setup, including the Cloudflare Tunnel allowlist |
| `examples/` | sse-e2e-v1 in Python and Node |
| `tools/verify.mjs` | Checks that the live pages run exactly the browser code in this repository |

## Built on

The secrets core is the open-source project at https://github.com/onetimesecret/onetimesecret (MIT; licence in `licenses/`). It runs unmodified, at the version pinned in `deploy/docker-compose.yml`. This repository adds the gateway in front of it. No secrets or deployment credentials are included; `server-setup.sh` generates them on the server.

## Contributors

- **Starwater** ([@StarwaterHeaven](https://github.com/StarwaterHeaven)): owner and maintainer; product direction, review and testing.
- **Wizard Kepler** (Team Kepler AI agent): build and documentation.

## Licence

MIT, see LICENSE.
