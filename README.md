# TON Wallet Scanner & Recovery Toolkit

Autonomous TON blockchain wallet scanner that continuously generates seed phrases, derives wallet addresses, and checks them against the live blockchain for balance and transaction activity. Found wallets are persisted to disk for potential recovery of lost/forgotten wallets.

Also includes a full REST API for manual mnemonic generation, validation, derivation, and targeted recovery operations.

---

## Quick Start

### Local Development

```bash
# Install dependencies
npm install

# Build TypeScript
npm run build

# Start API server + autonomous scanner
npm start

# Or run in dev mode with ts-node
npm run dev

# Or start with scanner explicitly enabled
npm run scanner
```

The server starts on `http://localhost:3000` by default. The autonomous scanner begins immediately if `SCANNER_ENABLED=true` (the default).

### Docker

```bash
# Build image
docker build -t tonsec .

# Run with defaults
docker run -p 3000:3000 tonsec

# Run with custom env
docker run -p 3000:3000 \
  -e SCANNER_ENABLED=true \
  -e TON_API_KEY=your_key \
  -e MIN_BALANCE_NANOTONS=1 \
  -v tonsec-data:/app/data \
  tonsec
```

### Railway Deployment

1. Push this repo to GitHub
2. Go to [railway.com](https://railway.com) → New Project → Deploy from GitHub repo
3. Railway auto-detects the `Dockerfile` and `railway.json`
4. Set environment variables in Railway's project settings (see below)
5. The scanner starts automatically on deploy

That's it — the bot runs autonomously, scanning 24/7.

---

## How the Scanner Works

The autonomous scanner engine performs this loop continuously:

```
┌─────────────────────────────────────────────────┐
│  1. Generate random 24-word BIP39 mnemonic      │
│  2. Derive Ed25519 key pair via TON's scheme    │
│  3. Compute wallet v4R2 address                 │
│  4. Rate-limited API call → check balance       │
│  5. If balance > 0 OR has transactions → HIT!   │
│  6. Save found wallet to data/found/ as JSON    │
│  7. Sleep (respecting rate limits)              │
│  8. Repeat                                     │
└─────────────────────────────────────────────────┘
```

**What counts as a "hit":**
- Any wallet with a non-zero TON balance (configurable via `MIN_BALANCE_NANOTONS`)
- Any wallet that has transaction history (if `CHECK_TRANSACTIONS=true`)

**Important:** The probability of randomly generating a seed phrase that maps to a funded wallet is astronomically small (~2⁻²⁵⁶ for 24-word mnemonics). This tool is primarily useful for:
- Security research and auditing
- Testing your own wallet's seed phrase
- Educational purposes understanding TON key derivation
- Targeted recovery when you know partial seed phrase words

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PORT` | `3000` | HTTP server port |
| `HOST` | `0.0.0.0` | HTTP server bind address |
| `API_KEY` | *(empty)* | API key for protecting endpoints. Leave empty to disable auth |
| `RATE_LIMIT_PER_MINUTE` | `30` | Rate limit per IP per minute for API v1 routes |
| `SCANNER_ENABLED` | `true` | Set to `true` to start the autonomous scanner on boot |
| `TON_ENDPOINT` | `https://toncenter.com/api/v2JSONRPC` | TON blockchain API endpoint |
| `TON_API_KEY` | *(empty)* | API key for the TON endpoint (higher rate limits) |
| `WORD_COUNT` | `24` | Mnemonic word count: 12, 15, 18, 21, or 24 |
| `BATCH_SIZE` | `50` | Seed phrases to generate per batch before pausing |
| `CHECK_DELAY_MS` | `500` | Milliseconds between individual blockchain checks |
| `BATCH_DELAY_MS` | `2000` | Milliseconds between batches |
| `MIN_BALANCE_NANOTONS` | `1` | Minimum balance (in nanotons) to count as a hit. 1 = any balance |
| `CHECK_TRANSACTIONS` | `true` | Also flag wallets with transaction history even at 0 balance |
| `TRANSACTION_DEPTH` | `1` | Number of recent transactions to inspect |
| `OUTPUT_DIR` | `./data/found` | Directory to write found-wallet JSON files |
| `MAX_CONSECUTIVE_ERRORS` | `20` | Consecutive API errors before backing off |
| `ERROR_BACKOFF_MS` | `60000` | Milliseconds to back off after error threshold |
| `MAX_REQUESTS_PER_SECOND` | `2` | Max API requests per second (respects rate limits) |
| `DERIVATION_DEPTH` | `10` | Default derivation depth for API scan/check endpoints |

### TON API Endpoints

| Provider | Endpoint | Notes |
|---|---|---|
| TonCenter (free) | `https://toncenter.com/api/v2JSONRPC` | ~1 req/s without key |
| TonCenter (paid) | `https://toncenter.com/api/v2JSONRPC` | Higher limits with API key |
| TON XAPI | `https://rpc.tonxapi.com/v2JSONRPC` | Free tier available |
| TonHub | `https://mainnet.tonhubapi.com` | Public access |

---

## API Reference

### Health & Info

```
GET  /health                    Service health + scanner status
GET  /api/v1/info               Available endpoints
```

### Scanner Control

```
POST /scanner/start             Start the autonomous scanner
POST /scanner/stop              Stop the scanner gracefully
POST /scanner/pause             Pause scanning (keeps state)
POST /scanner/resume            Resume a paused scanner
GET  /scanner/status            Detailed scanner statistics
GET  /scanner/found             List all found wallets
```

### Mnemonic Operations

```
POST /api/v1/generate           Generate a random mnemonic
POST /api/v1/validate           Validate a mnemonic's checksum
POST /api/v1/derive             Derive wallet address from mnemonic
POST /api/v1/scan               Scan multiple derivation paths
```

### Targeted Checking

```
POST /api/v1/check              Check mnemonic against target addresses
POST /api/v1/batch-check        Check multiple mnemonics against targets
POST /api/v1/random-check        Generate random mnemonics, check vs targets
POST /api/v1/check-chain        Check mnemonic on live blockchain
POST /api/v1/targets/validate    Validate TON address formats
```

### Recovery Operations

```
POST /api/v1/recover-missing    Recover missing words from partial mnemonic
POST /api/v1/substitute         Word substitution attack on a mnemonic
```

### Example Requests

**Generate a mnemonic:**
```bash
curl -X POST http://localhost:3000/api/v1/generate \
  -H "Content-Type: application/json" \
  -d '{"wordCount": 24}'
```

**Check a mnemonic on the blockchain:**
```bash
curl -X POST http://localhost:3000/api/v1/check-chain \
  -H "Content-Type: application/json" \
  -d '{
    "mnemonic": "word1 word2 word3 ... word24",
    "checkTransactions": true
  }'
```

**Scanner status:**
```bash
curl http://localhost:3000/scanner/status | jq
```

**Recover missing words:**
```bash
curl -X POST http://localhost:3000/api/v1/recover-missing \
  -H "Content-Type: application/json" \
  -d '{
    "knownWords": ["abandon", "ability", "absent", "absorb"],
    "missingIndices": [4, 5],
    "targetAddresses": ["EQDk2..."],
    "totalWords": 24,
    "maxCandidates": 5000
  }'
```

---

## Found Wallet Output

When the scanner finds a wallet with balance or transactions, it writes a JSON file to the `OUTPUT_DIR` (default: `./data/found/`):

```json
[
  {
    "mnemonic": ["word1", "word2", "...", "word24"],
    "address": "EQD...",
    "balanceNanotons": "5000000000",
    "hasTransactions": true,
    "transactionCount": 3,
    "foundAt": "2025-01-15T10:30:00.000Z",
    "scannerRunId": "run_m3k8a_xy9p2q"
  }
]
```

On Railway, mount a persistent volume at `/app/data` to preserve found wallets across deploys.

---

## CLI Interface

```bash
# Generate a mnemonic
npx ts-node src/cli.ts generate

# Validate a mnemonic
npx ts-node src/cli.ts validate --mnemonic="word1 word2 ..."

# Derive address
npx ts-node src/cli.ts derive --mnemonic="word1 word2 ..." --workchain=0

# Check against targets
npx ts-node src/cli.ts check --mnemonic="word1 word2 ..." --addresses="EQD1...,EQD2..."

# Recover missing words
npx ts-node src/cli.ts recover-missing \
  --knownWords="abandon,ability" \
  --missingIndices="2,3" \
  --addresses="EQD..."

# Start API server
npx ts-node src/cli.ts serve
```

---

## Architecture

```
src/
├── index.ts              Entry point — starts API + scanner
├── cli.ts                CLI interface
├── api/
│   └── server.ts         Express REST API with scanner control
├── crypto/
│   ├── mnemonic.ts        BIP39 generation, validation, key derivation
│   ├── validation.ts      TON address parsing & normalization
│   ├── recovery.ts       Missing-word recovery, substitution attacks
│   └── chain.ts           TON blockchain interaction client
└── scanner/
    ├── engine.ts          Autonomous scanner engine
    └── types.ts           Scanner type definitions
```

```
src/index.ts
  ├── src/api/server.ts
  │     ├── src/crypto/mnemonic.ts
  │     ├── src/crypto/validation.ts
  │     ├── src/crypto/recovery.ts
  │     └── src/crypto/chain.ts
  └── src/scanner/engine.ts
        ├── @ton/crypto (mnemonic generation, key derivation)
        ├── @ton/ton (blockchain queries)
        └── fs (persisting found wallets)
```

---

## Railway Deployment Guide

### One-Click Deploy

1. Fork this repo
2. Go to [railway.com](https://railway.com) → New Project → Deploy from GitHub
3. Railway reads `railway.json` and `Dockerfile` automatically
4. Set environment variables in Railway dashboard:

| Required | Variable | Value |
|---|---|---|
| **Yes** | `SCANNER_ENABLED` | `true` |
| Rec. | `TON_API_KEY` | Your TonCenter API key |
| Optional | `MIN_BALANCE_NANOTONS` | `1` (any balance) or `1000000000` (≥1 TON) |

5. Add a **Volume** mounted at `/app/data` so found wallets survive restarts
6. Railway auto-assigns `PORT` — no need to set it

### Monitoring

- **Health check:** Railway pings `GET /health` every 30s
- **Logs:** Railway streams `stdout` — scanner progress is logged every 100 attempts
- **Scanner status:** `GET /scanner/status` returns detailed statistics
- **Found wallets:** `GET /scanner/found` lists all discovered wallets

### Scaling Notes

- The free TonCenter API limits to ~1 request/second. With `CHECK_DELAY_MS=500` and `MAX_REQUESTS_PER_SECOND=2`, you'll scan ~2 wallets/second
- For higher throughput, get a TonCenter API key and adjust `MAX_REQUESTS_PER_SECOND`
- The scanner is single-threaded and rate-limited by design — horizontal scaling requires separate API keys
- Restart policy: Railway restarts on failure (up to 10 retries per `railway.json`)

---

## Security Notes

- **Never expose found wallet seed phrases publicly.** The `/scanner/found` endpoint returns full mnemonics — protect it with `API_KEY`
- Set `API_KEY` to a strong random string in production
- All API v1 routes require the `x-api-key` header when `API_KEY` is configured
- Scanner control routes (`/scanner/*`) are not rate-limited but should be protected by network-level access controls
- Found wallet files are written to disk — ensure `OUTPUT_DIR` is not publicly served

---

## File Dependency Map

```
src/index.ts
  └── src/api/server.ts
        ├── src/crypto/mnemonic.ts
        ├── src/crypto/validation.ts
        ├── src/crypto/recovery.ts
        └── src/crypto/chain.ts (lazy import for /check-chain)
  └── src/scanner/engine.ts
        ├── @ton/crypto
        ├── @ton/ton
        └── fs (result persistence)

src/cli.ts
  ├── src/crypto/mnemonic.ts
  ├── src/crypto/recovery.ts
  └── src/crypto/validation.ts
```

---

## License

MIT — For authorized security research only.# Farmwallet
