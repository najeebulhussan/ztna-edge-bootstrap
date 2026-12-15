# Fleet change history

Review a series of audits on a reporting workstation. The history command reads local archives and checks the evidence again. It never connects to the hosts, changes a policy or starts a Cloudflare request.

## Try 14 simulated audits

Run from the repository root with Python 3.10 or later. Use `python` on Windows if required.

```bash
python3 -IB audit.py demo --history --html changes.history.html --json-out changes.history.json --markdown changes.history.md
```

Open the HTML file in a browser with JavaScript enabled. Select a bar to review that audit, then select a finding for the first and last observed failure, the individual checks and the suggested next step. Use **Servers** for the full inventory, including healthy machines.

In the demo, select **Reopened** and open the Cloudflare ingress finding on `islamabad-01`. The earlier drift cleared and returned. Then select **Unverified** to see why an unknown routing result on `london-01` cannot confirm a fix. The example uses synthetic data throughout.

## Archive a real collection

1. Follow the [fleet collection guide](fleet-audit.md) to prepare your approved inventory, per-node signing keys and incoming directory.
2. Keep the collector's key directory, incoming snapshots and private archive separate. Use a new incoming directory per run. Only the reporting process should be able to modify the archive.
3. Run the normal fleet gate with `--archive`. The following example requires signed reports.

```bash
python3 -IB audit.py fleet incoming --inventory inventory.json --keys audit-keys --archive archive
```

The command creates a new UTC-stamped file such as `20261215T120000Z.cycle.json`. It never overwrites a file. Archive once per collection, using distinct UTC seconds. A valid collection is archived even if drift, unavailable hosts or expired evidence cause a nonzero gate result. Invalid reports fail validation before archiving.

Repeat after a new collection. An empty incoming directory is a valid cycle with every expected node missing. Keep the corresponding reports private. For an unsigned local exercise, omit `--keys` from both commands. The reporting workstation must use an administrator-controlled directory and trusted input files.

## Compare archived cycles

Run this command after at least two cycles. Choose fresh output filenames each time.

```bash
python3 -IB audit.py history archive --inventory inventory.json --keys audit-keys --last 14 --max-hours 24 --html review.history.html --json-out review.history.json --markdown review.history.md
```

| Output | Contents |
| --- | --- |
| HTML | Self-contained dashboard, selectable audit dates, per-server and per-control history, filtering and a print view |
| CSV | Select **Export CSV** in the dashboard to export every matching row across pages for the selected audit |
| JSON | Machine-readable `ztna-edge/history-1` result with counts, status, evidence flags and findings per cycle |
| Markdown | Latest findings with their first observed drift and suggested action, for a private operations review |

The default window includes the latest 14 cycles. Choose 2 to 90 with `--last`. To bound the offline report, the selected cycle count times the inventory size must be at most 30,000. A 2,000-server inventory fits 15 cycles. The history strips show up to 30 cycles ending at the selected audit. Chart bars are equally spaced by collection order. Actual UTC times appear on selection. The browser never polls for new information.

## Interpret a change

Each finding tracks one node and control. A server can have several findings. The chart counts servers. Totals in the outcome panel count findings. Applying the filters changes the table and CSV, while the overview still includes the whole fleet.

| State | Rule |
| --- | --- |
| First observed | The first reliable result for this control in the selected window is drift. Earlier evidence is unavailable. |
| New | A previously passing check now shows drift, with no earlier failure in the selected window. |
| Ongoing | A previously failing check still shows drift. Gaps do not reset the first confirmed failure. |
| Reopened | Drift returned after a confirmed resolution in this window. A new episode starts. |
| Resolved | A previously failing check now has a fresh, matching result. It appears as resolved for that cycle only. |
| Unverified | Earlier drift awaits a reliable result. Missing, stale, mismatched or repeated evidence cannot close it. |
| Evidence gap | A host-wide problem appears once per affected server. An unknown check without earlier drift also appears here. |

The first and last failure timestamps come from the original host reports. They describe the observed window. The number seen counts fresh failing observations in that episode. For current status, the reporting workstation compares the latest timestamps with the time the history command runs. Earlier cycles are checked against their own archive time using the same freshness limit. A repeated or older host timestamp within the selected window counts as unavailable evidence, even across a missing cycle.

The same node IDs must be expected in each selected cycle. Use a new archive when changing membership. Historical policy hashes and platforms are compared with the **current** approved inventory. A different policy or platform blocks a valid comparison and counts as drift at the host level. A policy change cannot clear a previous finding. Keep a separate history for each baseline when you need to preserve a view of the policy that was approved at the time.

## Gate and evidence handling

The history gate uses the latest cycle. An older, resolved finding does not block a current passing result.

| Exit | Meaning |
| --- | --- |
| 0 | All expected servers have fresh, matching evidence |
| 1 | Invalid inputs, signature, checksum, clock, window or output |
| 2 | Known drift, including platform or policy mismatch |
| 3 | Incomplete evidence with no known current drift |

A stale report that still shows drift can retain a server-level failure while the individual checks are unverified. Treat any nonzero status as a failed gate. The synthetic demo command exits successfully after writing its example outputs.

Each archive stores the original structured snapshots, node IDs, signature mode and collection time. The SHA-256 checksum detects accidental corruption. Anyone with write access could recompute it. In signed mode, the tool verifies each selected snapshot's HMAC against its node-specific key at read time. The snapshot HMAC does not authenticate the archive timestamp, prove completeness of the folder or prevent a compromised node from reporting false results. A repeated timestamp can only be detected if the earlier sample is also in the selected window.

Retain historical keys securely for archived signed reports. When rotating keys, start a new archive and keep the previous keys accessible only to authorized reviewers. Protect backups and all exports. Do not publish real audit data in a public repository, issue or workflow log.
