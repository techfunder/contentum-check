# Writing a check

A check is one file in `src/checks/`. It exports one plain object. The engine loads every file in that folder,
validates it against the contract below and runs it on every scan. Your name goes into every report that shows your
finding (`credit` in the JSON result) and into the README list of check authors.

## How it works

1. The engine (`src/check.js`) collects passive evidence once per scan: DNS records, one TLS handshake, the response
   headers of the start page and `security.txt`. Nothing else.
2. The evidence is frozen and handed to each check.
3. Your `evaluate(evidence)` returns `{ status, data }` or `null` when the check does not apply.
4. The result becomes a finding with your title, severity, explanation, fix and references, in the same format as the
   core checks (`schema/result.v1.schema.json`).

A check never makes a request, never reads files and never requires a module. A test enforces that. If your check
needs evidence that is not collected yet (another DNS record, another header, another well-known file), open a
**New check proposal** issue first: new evidence is an engine change and is reviewed on its own.

## Evidence

```js
{
  domain: 'example.org',          // the checked domain
  host: 'www.example.org',        // the host that answered on the web (domain or its www name)
  dns: {
    mx: [{ exchange, priority }], // MX records, [] when none
    txt: ['v=spf1 -all', ...],    // TXT records of the domain, each record joined into one string
    dmarc: ['v=DMARC1; p=reject'],// TXT records at _dmarc.<domain>
    caa: [{ critical, issue }],   // CAA records as returned by Node's resolver
    mtaSts: [...],                // TXT at _mta-sts.<domain>
    tlsRpt: [...]                 // TXT at _smtp._tls.<domain>
  },
  tls: { authorized, protocol, validTo, issuer } | null,  // null when no TLS connection could be made
  headers: { 'content-security-policy': '...', ... } | null, // start page response headers, lower-case names;
                                  // null when the start page did not answer or redirected to another domain
  securityTxt: '...' | null       // body of /.well-known/security.txt when it answered 200
}
```

List what you use in `needs` (`dns`, `tls`, `headers`, `securityTxt`). When a needed part is `null`, the engine skips
your check, so `evaluate` never has to guard against it.

## The contract

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Stable id, lower case, digits and `_`, 3 to 40 characters. The file name is `<id>.js`. Add the id to the `id` enum in `schema/result.v1.schema.json`. |
| `title` | yes | Short name shown in reports. |
| `group` | yes | `tls`, `headers`, `mail` or `org`. |
| `weight` | yes | 0 to 1. Weight in the score. Core checks use 0.5 to 3; community checks start at 1 or below. Use 0 for a check that informs but does not move the score. |
| `needs` | yes | Evidence parts the check reads. |
| `severity` | yes | `{ warn, fail }`, each `low`, `medium`, `high` or `critical`. Passing checks are always `info`. |
| `deeper` | no | `true` when a permission-based scan adds real information beyond this passive check. |
| `refs` | yes | At least one `https://` reference: an RFC, a W3C or WHATWG spec, MDN, a vendor document. |
| `fix` | yes | Concrete remediation in one or two sentences. |
| `text` | yes | `{ pass, warn, fail }`, each `data => string`: what this result means for this domain, in plain English. All three must return a sentence even with empty data. |
| `impact` | yes | `{ why, worst, cash }` for the owner report: why it matters, the realistic worst case, what kind of money is at risk. Never an amount. |
| `author` | yes | `{ name, url }`. The credit line. `url` is optional and must be `https://`. |
| `evaluate` | yes | `evidence => { status: 'pass'|'warn'|'fail', data: {} } | null`. Synchronous, no side effects. |
| `examples` | yes | At least one passing and one non-passing example: `{ name, evidence, expect }`. `expect` is the status, or `null` when the check should not apply. The test suite runs every example. |

If `evaluate` throws or returns anything else, the engine drops the result for that scan. It never breaks the scan.

## Start from the example

```bash
cp src/checks/permissions_policy.js src/checks/my_check.js
# edit id, texts, evaluate and examples; add "my_check" to the id enum in schema/result.v1.schema.json
npm test
node bin/contentum-check.js your-own-domain.example --json
```

## What gets accepted

- Passive and based on public, standard behaviour (RFCs, browser specs, widely documented vendor guidance).
- Low false-positive rate. Say in the pull request which real domains you tried it on (your own, or with permission).
- Honest severity. A missing header that is nice to have is `low`, not `high`.
- No personal data in `data`, no contact details, no telephone numbers, no secrets.
- Plain-English texts without marketing words, prices or promises.

Not accepted: active probing, payloads, login attempts, brute force, port scans, anything that sends mail or messages,
scraping of personal data, contact discovery or outreach. Those belong outside this repository.
