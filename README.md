# @inixiative/vcr

> One of the [inixiative](https://www.inixiative.com) building blocks. Stop rediscovering what you need to build. See [all the projects](https://github.com/inixiative).

**Zero-dependency deterministic cassette recorder, replayer, secret scrubber, structural drift guard, and freshness verifier for HTTP, WebSocket, child processes, and custom transports.**

Live integration suites flake on network latency and spend real API quota, while hand-written mocks silently diverge from upstream payloads and ad-hoc fixture dumps leak tokens into git. `@inixiative/vcr` records real responses once, strips credentials and local paths before disk writes, holds structural API changes in `.pending.json` files for human review, and enforces cassette age and upstream version floors in CI. MIT licensed.

## Install

```bash
bun add -D @inixiative/vcr
# or
npm install -D @inixiative/vcr
```

Zero runtime or peer dependencies. Ships dual ESM and CJS bundles with `.d.ts` and `.d.cts` types for Node.js and Bun using built-in `node:*` modules (`node:fs`, `node:os`, `node:path`, `node:crypto`, `node:child_process`, `node:stream`, `node:util`).

## Record and replay HTTP calls

Queue cassette names per method on a `VcrRecorder`, wrap `fetch` with `createVcrFetch`, and drive the active mode from `VCR_MODE`: run `VCR_MODE=auto bun test` to record missing cassettes, `VCR_MODE=record bun test` to re-record and check structural drift, or omit `VCR_MODE` for strict offline `'replay'`. Each call pops one queued name and resolves `<fixturesDir>/<method>.<cassetteName>.json`, where `fixturesDir` is the directory passed as `createVcrRecorder`'s first argument (here `./tests/fixtures/billing`, so `.queue('invoices', 'create')` resolves `./tests/fixtures/billing/invoices.create.json`). A method is any queue label you pick for a group of calls (`'invoices'`), not the HTTP verb:

```ts
import { createVcrRecorder } from '@inixiative/vcr';
import { createVcrFetch } from '@inixiative/vcr/http';

const fixturesDir = './tests/fixtures/billing';

const recorder = createVcrRecorder(fixturesDir, {
  service: 'billing',
  version: '2026-04-01', // static version or async () => string probe
  metadata: { '@acme/billing-sdk': '2.4.0' }, // stamped into recorded.metadata for freshness checks
}).queue('invoices', 'create');

const vcrFetch = createVcrFetch(recorder, 'invoices', { matchBody: true });

const response = await vcrFetch(
  'https://api.billing.example/v1/invoices?api_key=live-key-999&currency=usd',
  {
    method: 'POST',
    headers: {
      Authorization: 'Bearer live-token-12345678',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ amountCents: 4900, email: 'billing@acme.example' }),
  },
);
```

When recorded against an endpoint returning `201` with `{ "id": "inv_101", "status": "open", "email": "billing@acme.example" }`, `@inixiative/vcr` writes `./tests/fixtures/billing/invoices.create.json`:

```json
{
  "version": "2026-04-01",
  "transport": "http",
  "key": "POST /v1/invoices?api_key=<REDACTED:QUERY_SECRET>&currency=usd",
  "request": {
    "method": "POST",
    "path": "/v1/invoices?api_key=<REDACTED:QUERY_SECRET>&currency=usd",
    "headers": {
      "authorization": "Bearer <REDACTED:BEARER>",
      "content-type": "application/json"
    },
    "body": { "amountCents": 4900, "email": "redacted@example.invalid" }
  },
  "status": 201,
  "headers": { "content-type": "application/json" },
  "body": { "id": "inv_101", "status": "open", "email": "redacted@example.invalid" },
  "recorded": {
    "service": "billing",
    "transport": "http",
    "recordedAt": "2026-04-01T12:00:00.000Z",
    "environment": "terminal",
    "durationMs": 42,
    "metadata": { "@acme/billing-sdk": "2.4.0" }
  }
}
```

Cassette fields:

- **`version` and `transport`:** The resolved `version` option (`'2026-04-01'`) and transport identifier (`'http'`).
- **`key` and `request`:** The canonical `METHOD path` string used in mismatch errors, paired with the scrubbed HTTP `method`, alphabetically query-sorted `path`, lowercase `headers`, and parsed `body`.
- **`status`, `headers`, and `body`:** The recorded HTTP status, kept response headers (`content-type` by default via `DEFAULT_KEPT_RESPONSE_HEADERS`, overridable with `keptResponseHeaders`), and scrubbed response payload. Binary media types (such as `image/*`, `audio/*`, `application/pdf`, archives, protobuf/gRPC, or non-UTF-8 bytes) write to a sibling sidecar file named `<method>.<cassetteName>.<ext>` (for example `invoices.create.pdf`) referenced by `bodyFile` instead of inline `body`.
- **`recorded`:** Provenance stamp with `service`, `transport`, `recordedAt`, `environment` (option `environment`, then `VCR_ENVIRONMENT`, then `'terminal'`), live call `durationMs`, and optional `cli` (a CLI binary name), `model`, and `metadata` populated from the matching recorder options.

Runtime behavior and overrides:

- **Mode precedence (`VCR_MODE`):** The recorder checks its `mode` option, then the environment variable named by `modeEnvVar` (default `VCR_MODE`), then `'replay'`; `resolveVcrMode({ mode, env, envVar })` runs the same check standalone (`env` overrides `process.env`). Missing cassettes in `'replay'` mode throw `VcrError('cassette_missing')`; `VcrError` is the library's error class whose `code` field identifies the failure ([all error codes](#typed-error-codes)).
- **Canonical request matching:** `createVcrFetch` scrubs headers and sorts query parameters before comparing `method` and `path` (and canonical key-sorted JSON bodies when `matchBody: true`), so replaying with a different `api_key`, `Authorization` token, or query order still matches while other changes throw `VcrError('request_mismatch')`. Additional `HttpCassetteOptions` matchers: `matchOrigin: true` pins the URL origin, `matchHeaders: string[]` pins named scrubbed headers, and `matchRequest: (recorded, incoming) => string | undefined` replaces default matching with a custom mismatch-message function.
- **Sessions and output routing:** Pass a session from `createVcrSession({ maxLiveCalls })` via `createVcrRecorder(fixturesDir, { ..., session })` to isolate version caches and live-call budgets (default `80` or `VCR_MAX_LIVE`, throwing `VcrError('live_budget_exceeded')`); output writes resolve `outputDir` (plus optional `outputSubdir`), then `<VCR_OUT>/<outputSubdir ?? service>`, then `fixturesDir` ([core exports](./docs/VERBS.md#core-recorder-session-transport-and-errors-srccore)).

## Secret scrubbing and the pre-write leak gate

Every `VcrRecorder` runs its `Scrubber` before persisting any cassette and calls `assertScrubbed` (`verifyScrubbed: true` by default) to refuse disk writes if a secret survived. You can also import `@inixiative/vcr/scrub` standalone to sanitize logs, snapshots, or fixtures outside VCR recording:

```ts
import { createScrubber } from '@inixiative/vcr/scrub';

const scrubber = createScrubber({
  knownSecrets: ['billing-signing-secret-9f2a'],
  scrubIps: true,
  rules: [
    {
      id: 'webhook_sig',
      pattern: /\bwh_live_[a-z0-9]+\b/g,
      placeholder: '<REDACTED:WEBHOOK_SIG>',
    },
  ],
});

const safeHeaders = scrubber.scrubHeaders({
  Authorization: 'Bearer live-token-12345678',
  'X-Api-Key': 'sk-ant-api03-1234567890abcdef',
  'Content-Type': 'application/json',
});
// { authorization: 'Bearer <REDACTED:BEARER>', 'content-type': 'application/json', 'x-api-key': '<REDACTED:HEADER_SECRET>' }

const safeUrl = scrubber.scrubUrl(
  'https://api.billing.example/v1/invoices?api_key=live-key-999&currency=usd',
);
// 'https://api.billing.example/v1/invoices?api_key=<REDACTED:QUERY_SECRET>&currency=usd'

const safePayload = scrubber.scrubValue({
  email: 'billing@acme.example',
  clientIp: '203.0.113.42',
  signingNote: 'signed with billing-signing-secret-9f2a',
  webhookSig: 'wh_live_99a1b2c3',
  url: safeUrl,
  headers: safeHeaders,
});
// {
//   email: 'redacted@example.invalid',
//   clientIp: '<REDACTED:IP>',
//   signingNote: 'signed with <REDACTED:SECRET>',
//   webhookSig: '<REDACTED:WEBHOOK_SIG>',
//   url: 'https://api.billing.example/v1/invoices?api_key=<REDACTED:QUERY_SECRET>&currency=usd',
//   headers: { authorization: 'Bearer <REDACTED:BEARER>', 'content-type': 'application/json', 'x-api-key': '<REDACTED:HEADER_SECRET>' }
// }

// Throws VcrError('unscrubbed_secret') listing every finding (without echoing raw secrets) if anything leaked
scrubber.assertScrubbed(safePayload);

const scrubbedPath = scrubber.scrubText('/srv/ci/billing/invoice.pdf', { cwd: '/srv/ci/billing' });
// '{{cwd}}/invoice.pdf'
const rehydratedPath = scrubber.rehydratePlaceholders(scrubbedPath, { cwd: '/tmp/replay' });
// '/tmp/replay/invoice.pdf'
```

- **Explicit secrets and custom rules:** `knownSecrets` (minimum trimmed length `4`, configurable via `minKnownSecretLength`) are replaced verbatim and `encodeURIComponent`-encoded before any regex runs, catching non-standard secrets that match no prefix rule. Custom `rules` (`{ id, pattern, placeholder, checkLeak? }`) run after built-in detectors and also participate in `assertScrubbed` unless `checkLeak: false`.
- **Built-in detectors and structured traversal:** Scans for PEM and PGP private keys, JWTs, `Bearer`/`Basic`/`DPoP` auth values, URL credentials, inline `key=...` assignments, and provider token prefixes (Anthropic, OpenAI, GitHub, Google, Slack, Render, Fly.io, AWS, npm, GitLab, Hugging Face, webhooks). `scrubValue` walks plain objects, arrays, `Headers`, `URL`, `Date`, `Map`, `Set`, and `Error` cycle-safely (replacing cycles with `'<CIRCULAR>'`), redacting secret keys and identity subtrees ([scrubber exports](./docs/VERBS.md#sanitization-and-secret-detection-srcscrub)).
- **Paths and optional normalizers:** `scrubPaths` (default `true`) rewrites `tmpdir()` to `{{tmp}}`, `accountHomeDirectory()` to `~`, the OS username to `user` (for non-generic names), the short hostname to `host`, and `context.cwd` to `{{cwd}}` when supplied (as in the snippet above), with `rehydratePlaceholders` restoring `{{cwd}}` and `{{tmp}}` on replay; `scrubEmails` defaults to `true` and `scrubIps`/`scrubUuids` default to `false` ([scrubber exports](./docs/VERBS.md#sanitization-and-secret-detection-srcscrub)).

## Structural drift hold-back and CI freshness policy

In `record` mode, before overwriting a committed cassette, `VcrRecorder` compares structural signatures via `signatureOfCassette` (HTTP status plus field-path types, ignoring value changes; see [freshness exports](./docs/VERBS.md#freshness-signatures-drift-and-versions-srcfreshness)). When a response's shape changes (for example, adding `taxCents`), `VcrRecorder` leaves committed files intact and writes the run's recordings as `*.pending.json` for review (pass `throwOnDrift: true` to also throw `VcrError('drift_detected')`).

Commit a `policy.json` beside your cassettes to gate CI on pending drift, leaks, age, and upstream versions:

```ts
import {
  acceptPendingCassettes,
  assertCassettesFresh,
  diffCassetteDrift,
  writeFreshnessPolicy,
} from '@inixiative/vcr/freshness';

const fixturesDir = './tests/fixtures/billing';

writeFreshnessPolicy(fixturesDir, {
  maxAgeDays: 30,
  blessed: { '@acme/billing-sdk': '2.4.0' },
});

// When VCR_MODE=record writes *.pending.json, inspect structural drift before accepting or discarding
const differences = diffCassetteDrift(
  `${fixturesDir}/invoices.create.json`,
  `${fixturesDir}/invoices.create.pending.json`,
);
// ['body added taxCents:number']

const accepted = acceptPendingCassettes(fixturesDir);
// [{ cassette: '<abs>/tests/fixtures/billing/invoices.create.json', pending: 'tests/fixtures/billing/invoices.create.pending.json', differences: ['body added taxCents:number'] }]
// (`cassette` is resolved to an absolute path; `pending` joins `fixturesDir` with the filename, so it stays relative when `fixturesDir` is relative)

// In CI: throws VcrError('stale_cassette') on pending drift, secret leaks, expiry, or stale versions
assertCassettesFresh(fixturesDir, {
  packageVersions: { '@acme/billing-sdk': '2.4.0' }, // installed versions; older recordings fail with below_installed_version
});
```

- **`policy.json` fields:** `maxAgeDays` caps cassette age from `recorded.recordedAt`; `blessed` keys are either a CLI binary name (set via the recorder's `cli` option; compared with `cassette.version`) or a `metadata` key (compared with `recorded.metadata[key]`) using SemVer or ISO-date floors. To discard pending drift or raise `blessed` floors from refreshed cassettes, see the freshness helpers in [`docs/VERBS.md`](./docs/VERBS.md#freshness-signatures-drift-and-versions-srcfreshness).
- **Finding codes and version probes:** `checkCassetteFreshness` reports typed findings with codes `pending_drift`, `unscrubbed_secret`, `invalid_cassette`, `missing_stamp`, `expired_cassette`, `missing_version`, `below_blessed_version`, and `below_installed_version`. Pass `version: () => fetchHttpVersion('https://api.billing.example/version', { header: 'x-api-version' })` or `version: () => fetchCliVersion('billing-cli')` to `createVcrRecorder` for dynamic version stamps, and pass `installed: await fetchInstalledVersions(['billing-cli'])` to `assertCassettesFresh` to compare installed CLI versions against `cassette.version` on cassettes stamped with `cli: 'billing-cli'` ([freshness exports](./docs/VERBS.md#freshness-signatures-drift-and-versions-srcfreshness)).

## Custom transports and streaming protocols

Use `defineVcrTransport` to plug any request/response protocol (SQL, GraphQL, RPC, or vendor SDKs) into the same queue, scrubber, canonical key matcher, drift hold-back, and freshness policy via `recorder.execute`:

```ts
import { createVcrRecorder, defineVcrTransport } from '@inixiative/vcr';

interface InvoiceQuery {
  readonly sql: string;
  readonly params: readonly unknown[];
}

const invoiceSqlTransport = defineVcrTransport<InvoiceQuery, Array<Record<string, unknown>>>({
  name: 'sql',
  canonicalKey: (req) => `${req.sql}::${JSON.stringify(req.params)}`,
  scrubRequest: (req, scrubber) => scrubber.scrubValue(req),
  scrubResponse: (rows, scrubber) => scrubber.scrubValue(rows),
  executeLive: async (_req) => ({
    status: 200,
    body: [{ id: 'inv_101', email: 'billing@acme.example', amountCents: 4900 }],
  }),
});

const sqlRecorder = createVcrRecorder('./tests/fixtures/billing', {
  service: 'billing-db',
  version: '16.4',
  mode: 'auto',
}).queue('sql', 'find-invoice');

const result = await sqlRecorder.execute('sql', invoiceSqlTransport, {
  sql: 'SELECT id, email, amount_cents FROM invoices WHERE email = $1',
  params: ['billing@acme.example'],
});
// result.body -> [{ id: 'inv_101', email: 'redacted@example.invalid', amountCents: 4900 }]
```

- **`name`:** Transport identifier stamped into `cassette.transport` and `recorded.transport` (here `'sql'`).
- **`canonicalKey`:** Produces the deterministic request string stored in `cassette.key` and compared on replay (optional `matchRequest(recorded, incoming)` overrides key comparison).
- **`scrubRequest` and `scrubResponse`:** Sanitize the request before matching and saving, and sanitize the live response before returning and persisting it.
- **`executeLive`:** Runs only when recording and returns `{ status, body, headers?, metadata? }`; skipped during replay.
- **Child-process transport (`@inixiative/vcr/process`):** Use `createVcrProcessSpawner` to record and replay child-process stdio and exit-code transcripts ([process exports](./docs/VERBS.md#process-transport-srcprocess)).
- **WebSocket transport (`@inixiative/vcr/websocket`):** Use `createVcrWebSocketFactory` to record and replay WebSocket message and close-event transcripts ([websocket exports](./docs/VERBS.md#websocket-transport-srcwebsocket)).

## Typed error codes

Every operational failure throws `VcrError` carrying a snake_case `code` (`isVcrError(err, code)` narrows it):

| Error code | Raised when |
| --- | --- |
| `cassette_missing` | `'replay'` mode cannot find the queued cassette on disk. |
| `cassette_exhausted` | A call pops from a method queue with no remaining cassette names. |
| `request_mismatch` | Replayed HTTP, WebSocket, process, or custom-transport input differs from the recording. |
| `unscrubbed_secret` | `assertScrubbed` or the recorder's pre-write check detects a surviving secret, identity value, email, or home path. |
| `drift_detected` | Structural drift occurred during `'record'` mode with `throwOnDrift: true`. |
| `stale_cassette` | `assertCassettesFresh` finds pending drift, leaks, invalid JSON, expiry, or stale versions. |
| `invalid_cassette` | Malformed cassette/policy JSON, unsafe path segment or traversal, escaping symlink, or invalid `VCR_MODE`. |
| `live_budget_exceeded` | Session live upstream calls exceed `maxLiveCalls` (`VCR_MAX_LIVE`). |
| `version_resolution_failed` | `version` callback returned empty, or `fetchCliVersion`/`fetchHttpVersion` failed. |

## Exports and footprint

Every runtime export across all six entry points (see [`docs/VERBS.md`](./docs/VERBS.md) for the complete symbol, constant, and TypeScript type catalog enforced by `tests/verbs.test.ts`):

| Entry point | Responsibility | Runtime exports |
| --- | --- | --- |
| `@inixiative/vcr` | Core recorder, modes, sessions, errors, custom transports, and full re-export barrel | `VcrError`, `isVcrError`, `resolveVcrMode`, `createVcrSession`, `defaultVcrSession`, `seedVcrServiceVersion`, `clearVcrVersionCache`, `resetDefaultVcrSession`, `VcrRecorder`, `createVcrRecorder`, `defineVcrTransport`, `VCR_MODES`, `DEFAULT_MAX_LIVE_CALLS`, `DEFAULT_MODE_ENV_VAR`, plus all subpath exports below |
| `@inixiative/vcr/scrub` | Standalone secret, identity, URL, header, and path sanitizer + leak gate | `createScrubber`, `scrubText`, `scrubValue`, `scrubLine`, `scrubUrl`, `scrubHeaders`, `rehydratePlaceholders`, `findUnscrubbedSecrets`, `assertScrubbed`, `accountHomeDirectory`, `defaultPlaceholderFor`, `REDACTED_UUID`, `REDACTED_EMAIL`, `REDACTED_IP`, `DEFAULT_PLACEHOLDERS`, `DEFAULT_SECRET_HEADERS`, `DEFAULT_SECRET_QUERY_PARAMS`, `DEFAULT_SECRET_KEY_PATTERN`, `DEFAULT_IDENTITY_KEY_PATTERN`, `BUILT_IN_SECRET_DETECTORS` |
| `@inixiative/vcr/http` | Drop-in `fetch` interceptor and structured HTTP transport | `createVcrFetch`, `createHttpTransport`, `describeHttpRequest`, `DEFAULT_KEPT_RESPONSE_HEADERS` |
| `@inixiative/vcr/process` | Child-process stdio and exit-code transcript replay | `createVcrProcessSpawner`, `jsonRpcLineProtocol` |
| `@inixiative/vcr/websocket` | Causal WebSocket frame and close-event replay | `createVcrWebSocketFactory` |
| `@inixiative/vcr/freshness` | Structural signatures, `.pending.json` review, version probes, and `policy.json` CI checks | `eventKindOf`, `signatureOfCassette`, `compareSignatures`, `compareVolatileSignatures`, `fetchCassettePaths`, `fetchPendingCassettes`, `diffCassetteDrift`, `diffVolatileCassetteNotices`, `acceptPendingCassettes`, `discardPendingCassettes`, `fetchCliVersion`, `fetchHttpVersion`, `fetchInstalledVersions`, `compareVersions`, `policyPathForDirectory`, `fetchFreshnessPolicy`, `writeFreshnessPolicy`, `blessFreshnessPolicy`, `validateCassette`, `checkCassetteFreshness`, `assertCassettesFresh`, `PENDING_CASSETTE_SUFFIX`, `POLICY_FILENAME`, `DEFAULT_SIGNATURE_MAX_DEPTH`, `DEFAULT_ID_KEY_PATTERN`, `DEFAULT_VOLATILE_KINDS`, `DEFAULT_VOLATILE_PATHS`, `DEFAULT_SEMVER_PATTERN`, `DEFAULT_CLI_VERSION_TIMEOUT_MS`, `DEFAULT_CLI_VERSION_MAX_BUFFER` |

**Footprint (`v0.1.0`):** 5,385 lines (177.3 KB) of production TypeScript across 23 files under `src/`; 2,108 lines (79.0 KB) across 6 test files (50 tests, 311 `expect()` calls); 61.6 KB minified ESM root bundle (`dist/index.js`; subpaths: 19.1 KB `scrub`, 6.7 KB `http`, 6.6 KB `process`, 5.2 KB `websocket`, 31.7 KB `freshness`) with zero runtime dependencies.

## Contributing

Contributions are welcome. Read the [contributing guide](https://github.com/inixiative/.github/blob/main/CONTRIBUTING.md) before you open a pull request. Aron Greenspan and the inixiative project own inixiative. You keep ownership of what you contribute and give them full rights to use it under the contributor agreement.

## License

MIT
