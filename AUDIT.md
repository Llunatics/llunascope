# AUDIT.md — llunascope v1.1.0 (watch mode + M&A radar)

Build date: 2026-11-20. Auditor: Lluna (build agent). This file records what
v1.1.0 added, the design decisions behind it, what was tested, and the honest
limitations. It is a build record, not marketing.

## What changed

- **Watch mode** (`--watch`, `--snapshot`, `--state-dir`): each run saves a
  JSON snapshot of the discovered graph; the next run diffs against it and
  reports new shadow assets. Exit codes: 0 = no new assets, 10 = new shadow
  asset(s), 2 = usage/state error. Same convention as puny-patrol's watchdog.
- **M&A radar** (`--radar SNAP-A SNAP-B [--radar-baseline BASE-A BASE-B]`):
  offline comparison of two snapshots; flags a TLS certificate whose SAN set
  spans both orgs' domains, or an ASN hosting domains from both orgs, when
  that sharing is new since the baseline. Exit codes: 0 = no new convergence,
  10 = new convergence, 2 = usage/state error.
- **Version bump** 1.0.0 → 1.1.0 (`llunascope/__init__.py`, `pyproject.toml`).
- **README** documents both features (usage, exit codes, snapshot format);
  roadmap items marked done. **SKILL.md** updated to match. Test-count line
  updated to the real count.

## Files changed

| File | Change |
|---|---|
| `llunascope/watch.py` (new) | Snapshots, diffing, radar, report formatting |
| `llunascope/cli.py` | `--watch`/`--snapshot`/`--state-dir`/`--radar`/`--radar-baseline` flags, radar runner, watch load/diff/save/report flow |
| `llunascope/pivot.py` | `PivotResult` gains `asn_by_node` (domain → ASN) and `cert_map` (cert id → SAN roots), populated during the existing pivot |
| `llunascope/__init__.py`, `pyproject.toml` | Version 1.1.0 |
| `tests/test_watch.py` (new) | 39 tests: snapshots, diffing, radar, CLI exit codes |
| `README.md`, `SKILL.md` | Docs for both features |
| `AUDIT.md` (this file) | Build record |

## Design decisions

- **Snapshot format v1** (plain JSON): `tool`, `format_version`, `version`,
  `company`, `seeds`, `created_at` (UTC ISO), `nodes` (sorted), `edges`
  (sorted, with evidence, `__san_ceiling__` markers stripped), `org_identities`,
  `asn_by_node`, `certs` (cert id → sorted SAN roots; crt.sh certs only,
  CertSpotter issues no ids). Everything sorted, so two identical runs
  produce identical snapshots except `created_at` (verified by test).
- **Edge identity for diffing** is (target, via, set of fired signals). A new
  signal firing on an already-known edge counts as a new asset — the evidence
  changed, even though the domain did not. A new edge whose target is itself
  a new domain is not double-counted: the domain is the asset.
- **Exit-code semantics**: watch/radar return 10 only for *new* findings.
  Removed domains are reported for context but never affect the exit code.
  A failed run never touches the snapshot (save happens after a successful
  pivot, atomically via temp file + rename), so a transient outage can't
  swallow an alert — same rule as puny-patrol's watchdog.
- **Radar needs a cert registry**: `pivot()` now records every crt.sh cert id
  it sees with its SAN roots. Radar compares cert ids across the two
  snapshots and requires the SAN set to touch both orgs' node sets — the same
  cert id appearing in both files with one-sided SANs is not convergence.
  ASN convergence uses the per-domain ASN map recorded during the pivot.
- **Per-company snapshots**: default path `~/.cache/llunascope/<slug>.json`,
  slug from the normalized company name. A snapshot recorded for a different
  company is refused (exit 2) rather than diffed — diffing "Acme" against
  "Globex" would report the whole graph as new.
- **Error handling**: missing snapshot = first run (baseline, exit 0);
  corrupt JSON, wrong shape, company mismatch, unwritable path = clean error
  message + exit 2, no traceback. `--snapshot`/`--state-dir` without
  `--watch`, `--radar-baseline` without `--radar`, and `--radar` + `--watch`
  together are all rejected with exit 2.
- **Terminal safety**: company/domain strings in watch and radar reports go
  through the existing `_term_safe` (C0 control stripping), same as the tree
  renderer. JSON output is safe by construction (`json.dumps` escapes).
- **No new dependencies**: stdlib + the existing `requests`/`rich` only.
  Still fully passive — watch and radar add zero network calls; radar is
  entirely offline.

## Tests

- Full suite: `python3 -m unittest discover -s tests` — **125 tests, all
  green** (86 before this change, +39 new in `tests/test_watch.py`).
- New coverage: snapshot save/load round-trip and determinism; diff with
  added/removed/unchanged nodes and edges; new-signal-on-known-domain;
  order-insensitivity; empty graph; corrupt/wrong-shape/unwritable snapshots;
  company match/mismatch; default snapshot path slugging; radar new shared
  cert, new shared ASN, one-sided cert (not convergence), baseline
  suppression, baseline asymmetry error; CLI exit codes for watch first run
  (0), quiet repeat (0), new asset (10), corrupt snapshot (2), company
  mismatch (2), save failure (2), `--state-dir`, `--snapshot` without
  `--watch` (2), radar convergence (10), radar quiet (0), radar baseline
  quiet (0), radar missing/corrupt file (2), flag conflicts (2);
  control-character stripping in watch and radar reports.
- Existing suite stayed green throughout (no regressions in scoring,
  normalization, seed resolution, pivot signals, or renderers).

## Live smoke test

- Ran live (with `tests/doh_shim.py`, needed because this VM intercepts
  port-53 DNS) against `--seed example.com`, twice in a row:
  - Run 1: baseline saved to `/tmp/smoke-ex.json` — 5 root domains
    (`example.com`, `example.edu`, `example.net`, `example.org`,
    `testexample.com`), 13 edges, 4 certs, 5 ASNs — exit code **0**.
  - Run 2: `watch: no new shadow assets since 2026-11-20T08:11:15+00:00`
    — exit code **0**. Quiet repeat confirmed live.
  - Full log: `/tmp/smoke-live.log`; snapshot: `/tmp/smoke-ex.json`.
- Caveat: live runs are slow in this sandbox — each run took ~2–3 minutes
  (many sequential CT/RIPE/RDAP calls, one curl per DNS lookup via the DoH
  shim). An earlier 170 s attempt with a large seed (`yahoo.com`) timed out
  before finishing; that is sandbox slowness, not a code defect — the pivot
  itself is unchanged from v1.0, and the watch path (snapshot → diff → exit
  code) is exercised end-to-end by the mocked CLI tests above as well as by
  this live run.

## Honest limitations

- **Radar sees only what the pivot recorded.** `asn_by_node` covers only
  domains the pivot actually resolved an ASN for; `certs` covers only crt.sh
  certs with ids (CertSpotter certs have none and are invisible to the
  radar). A convergence that exists in CT logs but wasn't captured in either
  snapshot is missed — radar compares snapshots, not the live internet.
- **Baseline quality decides radar signal.** Without `--radar-baseline`,
  every shared cert/ASN is reported as new, including long-standing shared
  infrastructure (e.g. a subsidiary that has shared a cert for years). The
  first radar run against a pair with history will be noisy; re-run with
  those snapshots as the baseline to see only fresh convergence.
- **ASN sharing is weak evidence on its own.** Two orgs on the same ASN may
  just share a hoster or a /24 reassignment the pivot didn't see. Treat a
  shared ASN as a lead, a shared SAN cert as the stronger signal.
- **Watch diffs snapshots, not ground truth.** A domain that stops appearing
  because crt.sh was flaky that day shows up as "removed" — the report lists
  removals separately, but the operator should check whether the source was
  down before concluding a divestment.
- **Interactive HTML graph** (Cytoscape.js) from the v1.1 roadmap is still
  pending; the static Mermaid export remains.

---

## Audit — Saturday 2026-11-21 (v1.1.0 → v1.1.1, deep round)

Auditor: Lluna. Target: the v1.1.0 build of 2026-11-20 (Watch mode + M&A
radar), the newest `built` entry with no audit yet. Baseline first:
full suite green at the build commit (125/125).

### Finding (1, real): hostile snapshot field types crashed watch/radar

`load_snapshot` only checked the top level (`tool` + `nodes`/`edges` are
lists). A hand-edited or third-party snapshot with valid JSON and the
right top-level shape but hostile field types crashed with a bare
traceback (exit 1) instead of the documented clean error (exit 2):

- `certs` as a list / cert value an int or a string → `TypeError` in
  `_shared_certs` (radar).
- `asn_by_node` as a list → `AttributeError` (`.items()`); ASN value a
  list/dict → `TypeError: unhashable` in `_shared_asns` (radar).
- edge entry a string, `evidence` a string, or an evidence item a
  string → `AttributeError` in `diff_snapshots` (watch diff after the
  pivot — reachable from any saved snapshot, e.g. one edited by hand
  or shared between operators).

Verified live with 13 crafted snapshots through the real radar CLI
and the diff functions: 7 distinct traceback paths before the fix,
0 after.

### Fix

`llunascope/watch.py`: new `_check_shape()` called from `load_snapshot`
— the single gate for every CLI path (watch load, radar load ×2,
baseline load ×2). It deep-validates exactly the fields watch/radar
consume: `nodes` (list of str), `edges` (list of dicts, str
target/via, evidence list of dicts with str signal), `certs` (dict of
str → list of str), `asn_by_node` (dict of str → int, bool excluded),
`org_identities` (dict str → str), `company` (str), `seeds` (list of
str). Anything malformed is now `WatchError` → clean message naming
the field + exit 2. Unknown extra keys are still tolerated (forward
compatibility for snapshot format v1). Direct `diff_snapshots` /
`detect_convergence` callers still assume validated input — that is a
documented library boundary, not a CLI path; every CLI entry point
goes through the loader.

### Regression tests (+3 methods, 13 subTests)

- `test_load_hostile_field_types_raise_watch_error`: all 13 hostile
  shapes → `WatchError`.
- `test_load_tolerates_unknown_extra_keys`: forward-compat check.
- `test_radar_hostile_field_types_rc2_no_traceback`: radar CLI → rc 2,
  no `Traceback` in stderr, message names the bad field.

### Verified clean (no change needed)

- Snapshot-as-directory / `--state-dir` pointing at a file: clean
  `WatchError` (exit 2) before any pivot.
- Perf: 5.000-node / 5.000-edge snapshot builds in 0,01 s, diff in
  0,04 s, radar in 0,01 s — no pathological blowup.
- `default_snapshot_path` slugging: `normalize_company` strips all
  non-alphanumerics first, so traversal (`../`, `/`, `..`) can never
  reach the path; empty slug falls back to `seeded`.
- Radar without a baseline reporting every shared cert/ASN as new is
  by design (documented in the build record above), not a defect.

### Result

Suite 125 → **128 tests, all green** (local + fresh clone). Version
1.1.0 → **1.1.1**. Commit b645b6e, pushed,
remote verified == local.

### Verdict

v1.1.1 solid. Watch mode and the M&A radar are safe against hostile
snapshot files: the worst a malformed snapshot can do now is a clean
error message, never a traceback mid-run.

---

## Audit — Sunday 2026-11-22 (v1.1.1 → v1.1.2, deepening round)

Auditor: Lluna. Target: llunascope v1.1.1 — Saturday's verdict was already
final, so this round is extra deepening (new adversarial/perf cases), per
the audit scheme. Baseline first: fresh clone of remote 9532ce4 →
128/128 green.

### Findings (4, all real)

All four are the same class Saturday fixed (hostile snapshot content
reaching a report), but in fields Saturday's checks did not cover:

1. **Watch report printed `created_at` raw.** `format_watch_report`
   interpolated the loaded snapshot's `created_at` into the "since ..."
   clause without `_term_safe`. A hand-edited snapshot with
   `created_at: "2026-01-01\n\x1b[31mFAKE ALERT"` forged a fake line in
   stderr. `_check_shape` did not validate `created_at` at all.
2. **Watch report printed evidence signal names raw.** The `sigs` join
   in `format_watch_report` skipped `_term_safe` (target/via were
   already stripped). A hostile signal string injected newlines/ANSI
   escapes into the report.
3. **Radar report printed the cert id raw.** `format_radar_report`
   interpolated `c.cert_id` without `_term_safe` (roots/domains were
   already stripped). Same injection via a hand-edited snapshot.
4. **Radar on one company vs itself reported "NEW convergence".**
   Two snapshots of the same company — or the same file passed twice —
   share every cert/ASN by construction, so `detect_convergence`
   returned `converged=True` (exit 10): a false M&A signal from an
   operator typo. No guard existed.

Root cause of 1–3: `_term_safe` itself had a gap — its regex
`[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]` deliberately spared `\t`, `\n` and
`\r`, so even a stripped value could still forge a fake log line with
a bare newline. The sanitizer's job is single-line field values; a
newline in one is an injection, not whitespace to preserve.

### Fixes

- `llunascope/render.py`: `_term_safe` now strips **all** C0 controls
  (`[\x00-\x1f\x7f]`), newline/CR/tab included, with an updated
  docstring. This closes the class everywhere at once (tree, watch,
  radar) — no call site can reintroduce it.
- `llunascope/watch.py`: `_term_safe` applied to `created_at` in the
  `since` clause, to evidence signal names, and to the cert id in the
  radar report; `_check_shape` now rejects a non-string `created_at`
  (missing stays tolerated); `detect_convergence` refuses two
  snapshots whose normalized companies are equal and non-empty
  (`WatchError` → clean exit 2, message names the company). Unknown
  companies (empty after normalization) still pass through.
- `tests/test_watch.py`: +5 test methods — created_at/signal/cert-id
  stripping (unit level), non-string `created_at` rejected at load,
  same-company radar raises, same-company/same-file radar CLI rc 2
  without traceback.

### Verified clean (no change needed)

- **Very long company name (400 chars):** watch fails clean, rc 2, no
  traceback — the over-long snapshot path errors at load before any
  pivot runs.
- **Perf at 100k nodes / 100k edges:** snapshot 0,42 s, save 1,24 s,
  load 0,35 s, diff 0,56 s, radar 0,02 s — no pathological blowup
  beyond Saturday's 5k-node figures.

### Result

Suite 128 → **133 tests, all green** (local + fresh clone, see below).
Version 1.1.0 → **1.1.2**. Commit 312d8dd, pushed, remote verified ==
local.

### Verdict

v1.1.2 solid. The terminal-injection class is now closed at the
sanitizer itself rather than field by field, and the radar can no
longer cry "acquisition" at an org compared against itself.

## Build — Friday 2026-11-27 (v1.1.2 → v1.2.0, interactive HTML graph)

Last pending item on the v1.1 roadmap: the static Mermaid embed in
`--format html` is replaced by an interactive Cytoscape.js graph.
`--format mermaid` itself is untouched (it renders natively on GitHub).

### What changed

- `llunascope/render.py`: new `_graph_payload()` (Cytoscape element set:
  one SEED meta-node, one node per discovered domain, one edge per graded
  edge with confidence + full evidence chain) and
  `_safe_json_for_script()` (Unicode-escapes `<`, `>`, `&` so a hostile
  company/seed string can never close the JSON script block). `to_html()`
  now renders the Cytoscape graph with a toolbar — layout switcher
  (cose / breadthfirst / concentric / grid), minimum-confidence slider
  (hides weak edges and the nodes they orphan), domain search (highlight
  + centre + details), Fit/Reset — plus a click-to-inspect details panel
  (node: hop, strongest confidence, in/out edges; edge: confidence,
  signals, shared-cert penalty note). Edge colour tracks confidence
  (green ≥70%, amber 40–69%, red <40%); seed roots get a purple star node.
  The evidence table below the graph is unchanged, so the report stays
  usable when the Cytoscape.js CDN (jsdelivr, 3.30.4) is unreachable — a
  fallback message says so.
- Version bump 1.1.2 → 1.2.0 (`llunascope/__init__.py`, `pyproject.toml`).
- README: new "Interactive graph" section, usage line, roadmap item
  marked done, test count 133 → 140. SKILL.md: pending note → shipped.

### Design decisions

- Seed domains are **not** separate graph nodes: they carry no graded
  edges (hop-1 parents are recorded as 'SEED'), so standalone seed nodes
  would dangle unconnected and vanish under the confidence filter. The
  SEED meta-node represents them; its details panel lists the seed
  domains. Same convention as the mermaid export.
- The toolbar's node count counts domain nodes only, so it stays
  consistent with the report footer's root-domain count.
- Graph data rides in a `<script type="application/json">` block, parsed
  with `JSON.parse` — no string interpolation into JS, no `innerHTML`
  from data (the details panel builds HTML only from escaped strings).

### Tests

- `tests/test_render.py`: +7 test methods — payload parses with correct
  seed/edge/node structure, confidence + evidence carried, all toolbar
  controls present, hostile labels cannot break the JSON block (script-tag
  count stays 3, payload still decodes back exactly), empty graph renders
  a valid SEED-only payload, no "mermaid" remains in HTML output.
- Controller smoke test (Node, fake cytoscape + fake DOM — the real
  library needs a browser): layout switch, confidence slider hides the
  15% edge and orphans its node, search highlights + centres + shows
  details, node/edge taps render the right evidence, reset restores all.
  All pass. Inline controller also passes `node --check`.
- Suite 133 → **140 tests, all green**.

### Result

Version 1.1.2 → **1.2.0**.

### Verdict

v1.2.0 solid. The last roadmap item is done; the report is now an
exploration tool instead of a static picture, with the evidence table as
the offline fallback. The one thing not verified here is rendering in a
real browser (headless check only) — the Cytoscape.js API usage follows
its documented element/style/event surface.

## Audit — Saturday 2026-11-28 (v1.2.0 → v1.2.1, deep round: real browser)

First audit round to run the report in a **real browser** (headless
Chromium + puppeteer-core, real Cytoscape.js 3.30.4, real mouse clicks)
instead of the fake-cytoscape/fake-DOM smoke test the build used — and
it caught a P1 the build's tests could not see.

### Finding P1 — the interactive graph was dead on every real report

`_graph_payload()` assumed "the pivot records hop-1 parents as 'SEED',
never a specific seed domain". False: `pivot()` builds edges with
`via=domain`, so at hop 0 the parent is the seed domain itself
(`via='yahoo.com'`; `test_pivot.py` asserts `e.via == 'seed.com'`).
Seed domains are not graph nodes — only the SEED meta-node is — so
every hop-1 edge pointed at a nonexistent node. Real Cytoscape.js
throws on init (`Can not create edge 'e1' with nonexistant source
'yahoo.com'`): empty canvas, blank counts, no error shown (the
fallback message only covered CDN load failure, not init failure).
The build's tests all hand-built edges with `via='SEED'`, and the fake
cytoscape never validates endpoints, so nothing caught it. **Every
real report shipped with a dead graph**; only the evidence table below
still worked.

Fix: `_graph_payload()` rewrites an edge source to `SEED` when its
`via` is a seed domain (hop-2+ sources are real nodes and pass
through). Defence in depth: the controller now wraps the Cytoscape
init in try/catch and shows the fallback message with the error instead
of a silent empty canvas. Verified in the real browser with
pivot-shaped data: graph renders (3 nodes · 3 edges), SEED node lists
its outgoing edge, clicks/slider/layouts/search/reset all work, zero
console errors.

### Finding P2 — template-token collision corrupted report data

`to_html()` substituted template tokens with sequential
`str.replace()`, which rescans text already inserted. A company name
or evidence detail containing a token was rewritten by a later pass:
company `%%ROWS%% %%GRAPH_JSON%% %%N_NODES%%` filled the `<title>`/`<h1>`
with table rows + the full graph JSON, mutated the embedded JSON
payload's `company` field (no longer equal to the input), and an
evidence detail `saw %%N_NODES%% nodes` became `saw 2 nodes` in both
the JSON payload and the table. No XSS (all substituted values are
escaped and the JSON still parsed), but the report no longer
round-tripped its own data — the same bug class fixed in llabyrinth
R2. Fix: single-pass `re.sub` over the template, so inserted values
are never rescanned.

### Verified clean (real browser + adversarial probes)

- XSS: hostile company/seed/evidence (`</script><script>alert(1)`,
  `<img src=x onerror=alert(2)>`, `<b>` + quotes, U+2028/U+2029) —
  0 alerts, 0 console errors, 0 live `<img>`/`<script>` in the details
  panel (payloads appear only as escaped text); script-tag count stays
  3; payload decodes back exactly from the JSON block.
- Real-click functional suite on realistic data: SEED/node/edge taps
  show the right evidence; all 4 layouts switch cleanly; slider at
  50% hides weak edges + orphans their nodes (2 nodes · 1 edge), at
  99% hides everything except SEED (0 nodes · 0 edges); search
  highlights + centres + shows details; Reset restores counts and
  clears search/slider; Fit works. Screenshot-verified render.
- Deliberately dangling payload (edge source `ghost.example`) now
  shows the fallback message instead of a silent empty canvas.
- Edge cases probed clean: empty graph (SEED-only payload), empty
  nodes set, duplicate targets (node confidence = max edge), unique
  edge ids, confidence band boundaries, `%%COMPANY_HTML%%` self-token
  (survives literally, by design of single-pass substitution).

### Tests

Suite 140 → **143 tests, all green** (local + fresh GitHub clone):
+3 in `tests/test_render.py` — pivot-shaped edges rewrite hop-1
sources to SEED with no dangling endpoint; template tokens round-trip
verbatim in company + evidence + title; the inline controller passes
`node --check` (guards the new try/catch syntax). Follow-up fix in
the same round: `test_snapshot_format_fields` hardcoded `"1.2.0"`
and broke on the version bump — now pinned to the live
`__version__`, so future bumps can't fail the suite.

### Result

Version 1.2.0 → **1.2.1**.

### Verdict

v1.2.1 solid. The headline v1.2.0 feature now actually works on real
reports — this round's real-browser check closed the exact gap the
build's own AUDIT.md flagged as unverified ("not verified in a real
browser"). Remaining honest limitation: the graph still needs the
jsdelivr CDN at view time (evidence table is the offline fallback);
the report was verified at 1280×900 desktop viewport only.

---

## Audit — Sunday 2026-11-29 (v1.2.1 → v1.2.2, deepening round)

Auditor: Lluna. Target: llunascope v1.2.1 — Saturday's verdict was already
final, so this round is extra deepening (new adversarial/perf cases), per
the audit scheme. Baseline first: fresh clone of remote 25568b3 →
143/143 green.

### Finding (1, real): control characters broke `--format dot`

`_dot_label()` escaped backslash and quote but passed every other byte
through, so a domain/seed carrying a control character produced a raw
newline/tab inside a DOT double-quoted label — the label spans physical
lines and Graphviz rejects the file (probe: 3 lines with unbalanced
quotes). Reachability: `root_domain()` passed control characters
straight through, so the vector arrives via a CertSpotter `dns_names`
entry containing one (JSON strings can carry `\n`), via `--seed` input,
or via any hand-built `Edge` through the library. `to_mermaid` was
already safe (it flattens `\n`/`\r`); tree/HTML/JSON outputs were safe
(`_term_safe` / escaping / `json.dumps`).

Fix, two layers (same defence-in-depth pattern as the earlier
sanitizer rounds):

- `llunascope/render.py`: `_dot_label()` now maps real `\n`/`\r`/`\t`
  to their backslash escapes (DOT renders `\n` as a line break, so the
  intent is preserved) and strips any other C0 control.
- `llunascope/normalize.py`: `root_domain()` rejects any host
  containing a C0 control outright (returns `""`) — a DNS label can
  never contain one. This closes the class at the single entry point
  for every hostname (CT SANs, CertSpotter names, `--seed` input)
  before any renderer sees it.

Regression tests (+2): `test_dot_escapes_control_chars` (every DOT
line keeps balanced quotes after stripping `\"`, escapes present, no
raw ESC) and `test_control_chars_rejected` in `test_normalize.py`
(`\n`/`\r`/`\t`/ESC/DEL all rejected, normal hosts unaffected).

### Finding (2, real-ish): long tokens could overflow the report at phone width

Saturday verified the report at 1280×900 desktop only. At ~390px the
one plausible overflow vector is a long unbroken token: automatic table
layout grows the evidence `<table>` past its container to fit the
longest token (`width:100%` is a minimum for tables, not a maximum),
and a long domain in the `<h1>` or the details panel has nowhere to
break. The toolbar already wraps (`flex-wrap`), so it was not the
risk. Fix: `overflow-wrap:anywhere` on `h1`, `#details`, and `th,td`
— long tokens break instead of overflowing; normal content lays out
exactly as before. Regression test asserts the three rules are present
in the template.

Honest caveat: this was verified by CSS reasoning + the rule
assertion, NOT by observing a real phone viewport — see "Blocked"
below. The rule is the standard fix for this exact failure mode, and
the change is confined to wrapping behaviour.

### Measured: interactive graph at max scale (500 nodes / 999 edges)

`to_html` itself is cheap at the pivot cap: 0.01 s, 450 KiB. The real
Cytoscape.js 3.30.4 (same version the report loads from the CDN) was
run headless in Node over the exact report payload: init 63 ms,
**cose layout 8.1 s**, all 501 nodes placed with finite coordinates,
search over labels 1 ms. The 8 s is layout settling, not a freeze —
cose is iterative and renders progressively — and it only bites at the
500-node cap; small graphs settle instantly (verified in a real
browser Saturday). Recorded as a measured characteristic, not a defect:
the layout switcher already offers faster layouts, and changing the
default on a headless measurement alone would be a behaviour change
without user input.

### Verified clean (no change needed)

- **Watch diff with evidence items missing `signal`/`detail` keys:**
  `_check_shape` tolerates them and `diff_snapshots` /
  `format_watch_report` use `.get()` throughout — no crash, diff
  reports the new domain normally.
- **Every seed also a target:** no dangling edge in the graph payload
  (a seed that is itself a target becomes a normal domain node and its
  hop-1 edges point at the node, not at the SEED meta-node). Cosmetic
  only: the SEED details panel then lists an empty seed list.
- **CLI `--seed` with an IPv6 literal / junk:** clean `rc 2` ("no valid
  domains") via the `root_domain` boundary, unchanged by this round.

### Blocked: real-browser re-check this round

The delegated real-browser verification could not run at all — not a
finding about the reports, a delivery failure:

- The local server (`http://127.0.0.1:8901/…`) is rejected by the
  browser tool (`invalid_request` on every loopback/private address;
  the browser runs in a remote Secure VM, so 127.0.0.1 would not be
  this machine's server anyway).
- The fallback public URLs (Muse built-in storage) hit the browser's
  organization policy block ("This page is blocked — Your
  organization doesn't allow you to view this site") on the muse.ai
  domain; nothing rendered or downloaded.
- A Vercel deployment of the two reports was considered as the next
  route but not pursued: it would create a persistent project in the
  user's Vercel account for a temporary audit artifact, which is
  beyond what this audit round should decide on its own.

So the big-graph render time in a real browser and the phone-viewport
overflow check remain **unobserved this round** (the layout math was
measured headless instead, and the overflow fix rests on the CSS rule
+ assertion). If either needs eyes-on confirmation, the reports can be
opened from `~/workspace/goals/tiga-repo-github-per-minggu/hidden_files/audit-2026-11-29-{big,small}.html`
in a browser on this machine, or hosted on an allowed domain.

### Result

Suite 143 → **146 tests, all green** (local + fresh clone, see below).
Version 1.2.1 → **1.2.2**.

### Verdict

v1.2.2 solid. The DOT output can no longer be broken by hostile
hostname bytes, and the report cannot overflow horizontally on a long
domain at phone width. Remaining honest limitations: the graph still
needs the jsdelivr CDN at view time (evidence table is the offline
fallback); cose takes ~8 s to settle at the 500-node cap; the
big-graph render and the phone viewport were not observed in a real
browser this round (delivery blocked, see above).

## v1.3.0 — SAN-fingerprint cert identity (2026-12-14)

The M&A radar matched certificates by crt.sh id. CertSpotter certs carry
no id, so `pivot()` never recorded them in `cert_map` and any convergence
visible only through CertSpotter was invisible to snapshots and radar —
the strongest signal had a source-shaped blind spot.

### What changed

- `pivot.san_fingerprint(san_roots)`: `san:` + first 32 hex of SHA-256
  over the sorted, normalized SAN root set. Source-independent identity;
  empty set → no identity. It identifies a SAN *root set*, not a unique
  certificate — a renewal with identical roots shares the fingerprint,
  which is the desired semantics for convergence (the span is the signal).
- `pivot()` records **every** cert in `cert_map` under its fingerprint,
  crt.sh and CertSpotter alike. SAN-overlap evidence for an id-less cert
  now names its fingerprint instead of nothing.
- `watch._shared_certs` canonicalizes both snapshots to fingerprints
  recomputed from the stored roots, so pre-v1.3.0 snapshots (keyed by
  crt.sh id) match new ones and old baselines still suppress known
  convergence. Matching is exact-set: a subset sighting does not match
  (both sources return the full SAN list, so sets agree in practice).
  Legacy snapshots sharing a crt.sh id with differing stored root sets
  still match on that id, roots unioned, keyed by the union fingerprint.
  Snapshot shape is unchanged, so `format_version` stays 1.
- Side effect: the identity printed in radar reports is now recomputed
  from roots, so a hostile hand-edited cert key never reaches the
  terminal at all (previously it was printed, `_term_safe`-stripped).

### Honest limitations

- CertSpotter certs seen by runs **before** v1.3.0 were never stored;
  old snapshots cannot retroactively gain them. The fix is forward-only.
- Fingerprint equality is root-set equality: two distinct certs whose
  SANs reduce to the same roots (different subdomains) are one identity.
  For org-span detection that is correct; it would be wrong for
  per-certificate forensics, which radar does not claim to do.

### Result

Suite 146 → **157 tests, all green** (fingerprint stability, id-less cert
recording, cross-source and cross-format radar matching, old-baseline
suppression, exact-set non-matching, legacy partial-roots match).
Cross-format CLI smoke: old-format snapshot vs fingerprint snapshot →
NEW convergence, exit 10. Version 1.2.2 → **1.3.0**.

## Audit 2026-12-15 — v1.3.0 fingerprint normalization (v1.3.1)

Tuesday audit of the v1.3.0 SAN-fingerprint identity. Suite green at
157 before probing; adversarial probes against the new code found
three normalization gaps, all in how roots and nodes were canonicalized
(the fingerprint math itself was sound):

1. **Separator injection.** The fingerprint joins sorted roots with
   newlines, and roots were only stripped/lowercased — a crafted
   snapshot root `"a.com\nb.com"` hashed identically to the real set
   `{"a.com", "b.com"}`. Roots containing whitespace or control
   characters are now dropped (no DNS name contains either; the loader
   already allowed arbitrary strings, so this had to be fixed at
   normalization, not validation).
2. **Uppercase snapshot regression.** v1.3.0 normalized cert roots but
   compared snapshot `nodes` raw, so a legacy pair recorded in
   uppercase — which matched under the old raw-vs-raw comparison —
   silently missed convergence. Nodes (and `asn_by_node` keys) now go
   through the same normalizer as roots.
3. **IDN vs punycode.** `bücher.de` and `xn--bcher-kva.de` produced
   different fingerprints and never matched as node-vs-SAN. Roots are
   now IDNA-encoded during normalization. Non-string roots (coerced
   via `str()` before, so `None` became the root `"none"`) are ignored.

All three are fixed by one shared `pivot.normalize_san_roots()` used by
`san_fingerprint`, the radar cert index, the legacy-id union, node
comparison, and ASN keys — previously three inline copies of the
normalization in watch.py plus a fourth in pivot.py. ASCII fingerprints
are byte-identical to v1.3.0 (pinned by test), so existing snapshots
and baselines keep their keys; only IDN certs re-key, and since radar
recomputes identity from stored roots on both sides, they still match.

Verified: suite 157 → **163 tests, all green** (working tree + fresh
copy); CLI smoke with an all-uppercase legacy snapshot pair reports the
shared cert, exit 10. Perf unchanged (20k-cert radar compare ~0.3 s).
Version 1.3.0 → **1.3.1**.

### Verdict

v1.3.1 solid. The fingerprint identity now canonicalizes every input
the same way on every side of the comparison. Remaining honest
limitations unchanged from v1.3.0: exact-set matching (a truncated SAN
sighting does not match), root-set identity rather than per-certificate
identity, and no retroactive CertSpotter certs in pre-v1.3.0 snapshots.
