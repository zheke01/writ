# Examples

Two sides of one request: a notes API that verifies Writ requests, and an agent that calls it. Run them from the repository root.

```
npm run keys                          # once: writes .data/keys.json (user, agent, email, crm)
node examples/sign-mandate.js         # the user signs a mandate: read on the notes API, one hour
node examples/protect-your-api.js     # terminal 1: notes API on http://localhost:4100
node examples/agent-client.js         # terminal 2: the agent reads (200) and tries to write (403)
node bin/writ.js verify .data/receipts-notes.json   # 2 receipts · chain intact
```

Expected output from `agent-client.js`:

```
GET  /notes -> 200 []
POST /notes -> 403 {"error":"clause notes.actions: action \"write\" not granted (granted: read)"}
```

`protect-your-api.js` writes a receipt for every decision to `.data/receipts-notes.json`. Delete that file to start a fresh chain.

Stop the API with Ctrl+C.
