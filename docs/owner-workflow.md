# Owner workflow: from a scan to a fixed domain

CONTENTUM Check started as a grader. This guide covers the other half: what you do with a result when you want to help the
owner of a domain, and, if you run a security practice, turn that help into a paid engagement. Everything here is passive,
and nothing is ever sent for you.

The loop: **scan, find issues, reach the owner, help them fix it, get paid.**

| | What happens | Tool |
|---|---|---|
| 1 Scan | outside-in check of one domain | `contentum-check <domain>` |
| 2 Explain | a report the owner understands | `--report md` or `--report html` |
| 3 Reach | who to tell, from public sources | `--contacts` |
| 4 Offer | first message, written for you to review | `--outreach` |
| 5 Fix | you walk them through each fix | the fix text of every finding; rescan to confirm |
| 6 Get paid | the free first 30 days turn into a retainer if they want more | your own contract and invoicing |

Steps 2 to 4 in one go: `contentum-check <domain> --pack ./out` writes `result.json`, `report.md`, `report.html`,
`contacts.json` and `outreach-draft.txt`. It refuses to overwrite files, so use a new directory per domain.

## Ground rules (read once)

1. **Passive only.** DNS records, one TLS handshake, the headers of the start page and `security.txt`. The contact discovery adds one
   public RDAP lookup at the registry of the TLD. No port scans, no logins, no payloads, no exploitation. If you want to test
   further, you need the owner's written permission, and that is a different tool.
2. **You may look, you may not pressure.** Never use a finding to threaten, to imply you found a breach, or to demand money. The draft says what was
   seen, why it matters, offers help, and makes saying no easy.
3. **One message.** Send the draft once. If there is no answer, stop. If the answer is no, record it and never write again.
4. **Right recipient.** Prefer the contact the owner published for security reports (`security.txt`). Addresses marked `inferred` or
   `candidate` must be confirmed first. If nothing is published, use the contact page on the owner's own site. Do not guess addresses and do not verify them
   by probing mail servers.
5. **Keep findings private.** Do not publish, sell or share what you found with anyone but the owner (and their IT provider if they ask).
6. **Know your local rules.** Unsolicited business e-mail is regulated differently in different places (for example GDPR and UWG in the EU, CAN-SPAM in the
   US). This is not legal advice; a published security contact is the safest recipient.
7. **No telephone numbers.** The tool never collects them.

## Owner report

```bash
contentum-check <domain> --report html --out report.html --brand "Your Practice" --author "Your Name" --contact you@example.org
contentum-check <domain> --report md
```

Order: **In plain English** (a grade in words, then for the most important points: what we found, why it matters, the worst case and the possible cash impact, and what to do), **Fix plan** (do first, do soon, when convenient),
**Already in order**, **Technical details** (every check, status, severity, references), **Scope and limits**.

"Possible cash impact" names the kind of money at risk (for example invoice fraud, downtime, audit friction). It is a description, not an estimate:
the tool has no way to know what the domain earns, and it never invents a figure. Add your own estimate in the conversation if you have the facts.

The HTML file is self-contained: inline CSS, no script, no external requests; it prints cleanly to PDF. Everything that came from the remote side is escaped.
`--out` refuses to overwrite an existing file.

Samples built from a real scan of our own domain: [`samples/report-contentum.com.md`](samples/report-contentum.com.md) and [`samples/report-contentum.com.html`](samples/report-contentum.com.html).

## Owner contacts

```bash
contentum-check <domain> --contacts          # readable
contentum-check <domain> --contacts --json   # for scripts
```

Sources, best first, each with a confidence label:

| Source | Meaning | Confidence |
|---|---|---|
| `security.txt` `Contact:` | the owner published it for security reports (RFC 9116); an expired file is flagged | `published` |
| `rdap` | registrant, technical or administrative e-mail, only when the registry publishes it (most redact personal data; registrar abuse addresses are never listed because they reach the registrar, not the owner) | `published` |
| `dmarc-rua` / `dmarc-ruf` | report addresses of the domain's DMARC record; a third-party processor is labelled as such and is not for outreach | `inferred` |
| `soa` | DNS administrator in the SOA record, often the DNS host | `inferred` |
| `convention` | `security@<domain>` per RFC 2142, only for domains that receive mail, never probed | `candidate` |

The result also names the mail provider derived from the MX records (useful for the fix: SPF, DMARC and MTA-STS steps differ per provider) and the registrar and registration dates from RDAP.
`recommended` is a published contact, else an own-domain DMARC report address, else nothing. A tool that cannot find the owner says so.

## Outreach draft

```bash
contentum-check <domain> --outreach --from "Your Name" --company "Your Practice" --reply-to you@example.org
```

The draft states what was looked at and what was not touched, lists at most three findings in plain words with why they matter, offers to be the owner's external security
helper at no cost for the first 30 days (a before and after report included, no automatic charge afterwards), asks for a reply of "yes" and gives an easy "no".
Notes for the sender are printed to stderr (and appended in `--pack`): placeholders to fill in, whether the recipient is only inferred, whether the findings are too minor to justify a message.
When the domain has no open points, or the check did not complete, no draft is produced.

Format example: [`samples/outreach-draft-format.txt`](samples/outreach-draft-format.txt) (our own real scan; sender, company and recipient are placeholders).

## Output files of `--pack`

| File | Content |
|---|---|
| `result.json` | the result format of the check ([schema](../schema/result.v1.schema.json)) |
| `report.md`, `report.html` | owner report |
| `contacts.json` | contact discovery result (not written when the check did not complete) |
| `outreach-draft.txt` | the draft with sender notes (only when there is something to offer) |

Exit code: 1 when at least one check fails, otherwise 0; 2 invalid arguments or domain; 3 error.
