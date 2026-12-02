# Roadmap: from a domain grader to a security-services toolkit

Direction (decided 2 Dec 2026): the loop **scan a domain, find the issues, reach the owner, help them fix it, get paid**. Passive checks only, no exploitation, responsible-disclosure tone, zero dependencies, nothing sent without a human.
Each item says why it moves money for the person running the practice. "Money" here means revenue or cost the user sees; the repository contains no prices and no estimates.

## Shipped in 1.10.0
1. **Owner report** (`--report md|html`): plain-English summary first, then fix plan and technical details. Why: it is the document the owner reads and the one that makes them say yes.
2. **Owner contact discovery** (`--contacts`): published security contacts, RDAP when public, DMARC and SOA addresses with confidence labels. Why: reaching the right person is the step that stops most outreach.
3. **Outreach draft** (`--outreach`) and **pack** (`--pack`): one honest first message and all artefacts in one command. Why: a ready, compliant first message removes the blank-page cost per prospect.

## Next, in priority order
1. **Before/after rescan proof** (`--compare before.json`): "fixed 4 of 5, grade D to B" as a one-page proof. Why: it turns the free 30 days into a paid engagement; the owner sees the result with their own eyes, and it is the evidence behind an invoice.
2. **Batch scan with prioritisation** (`--list domains.txt`, CSV out): polite concurrency, an opportunity score (severity of findings, reachable published contact, mail-receiving domain). Why: it fills the pipeline; a practice works the top 20 of 500 instead of guessing.
3. **Monthly health report** (GitHub Action on a schedule, comparing with last month): Why: recurring revenue. A retainer needs something to deliver every month, and this delivers itself.
4. **Per-finding fix guides by platform** (nginx, Apache, Caddy, Cloudflare, Microsoft 365, Google Workspace, common DNS hosts and CMS): copy-paste snippets, selected by the detected provider. Why: it cuts delivery time per client, so margin per engagement rises.
5. **Pipeline log with opt-out list** (local file: scanned, drafted, sent, replied, fixed, paid; every "no" blocks future drafts): Why: it shows what converts, enforces the one-message rule, and protects the practice from complaints.

## Later
6. **Outreach in more languages** (de, fr, es, it, nl) with the same rules. Why: SMB owners reply far more readily in their own language.
7. **Web UI: owner report and contact panel** (needs a Paper design first, see the design brief). Why: visitors of the demo become leads and practices evaluate the toolkit in a minute.
8. **Branded reports** (logo, colours, footer) and a proposal template (scope, deliverables, placeholders for price). Why: the report is the sales document; looking professional wins engagements.
9. **Wider passive surface**: subdomains from certificate transparency, dangling CNAME hints, mail-provider specific checks. Why: more real findings per prospect and a stronger first message.
10. **Fix verification hooks** (`--expect dmarc=pass,hsts=pass` exit codes for CI and runbooks). Why: lets a practice automate acceptance of its own work and bill on a checked result.

Not planned: exploitation, credential testing, brute force, anything that sends mail or messages by itself, scraping of personal data, telephone numbers.
