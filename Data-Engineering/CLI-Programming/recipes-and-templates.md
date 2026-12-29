# ⌨️ CLI Recipes & Reusable Templates

[CLI Programming](./README.md) · [Worked labs](./worked-labs.md) · [Script and program map](./script-map.md)

## 🎯 Purpose

Use these with synthetic inputs first. Read the source and dependencies before transferring a pattern to a production environment.

<a id="recipe-python-for-the-repetitive-work"></a>
## 💻 Recipe: Python For The Repetitive Work

From this subsection's directory, preview how an inventory program accepts paths:

~~~bash
python3 offline_records.py --help
python3 offline_records.py inventory fixtures/inventory.csv
python3 offline_records.py html fixtures/sample.html
~~~

Adapt the same pattern to equipment lists, status exports or backup reports: collect an authorized export, check its schema, transform deterministically, identify exceptions, and send **only** a reviewed report. Do not treat a folder timestamp as proof that backups restore or a missing field as confirmation that nothing needs review. Keep sample records separate from real ones.

<a id="recipe-inspect-the-completed-json-report-with-jq"></a>
## 🌐 Recipe: Inspect The Completed JSON Report With jq

~~~bash
set -o pipefail
bash run_inventory.sh fixtures/inventory.csv |
  jq '{total, needs_review, source_sha256}'
~~~

This is a display-only pipe over the wrapper's already validated report; it isn't a transaction. Save artifact output in a private staging location if another job relies on it. Do not make a pass/fail claim from part of a pipeline without checking the producing process.

<a id="recipe-sqlite-for-repeatable-record-review"></a>
## 🗄️ Recipe: SQLite For Repeatable Record Review

This is self-contained, uses a scratch database in memory, and never accesses a live database. Use the Python SQLite driver if the standalone CLI isn't installed. The identical SQL can be executed with Python's SQLite connection in a test harness.

~~~bash
sqlite3 -header -column :memory: <<'SQL'
CREATE TABLE inventory(
  asset_id TEXT PRIMARY KEY NOT NULL,
  backup_status TEXT NOT NULL CHECK(backup_status IN ('current','stale','unknown'))
);
INSERT INTO inventory VALUES ('LAB-01','current'), ('LAB-02','stale'), ('APP-03','unknown');
SELECT backup_status, COUNT(*) AS assets
FROM inventory
GROUP BY backup_status
ORDER BY backup_status;
SQL
~~~

The result has one asset in each status. When adapting this to Python, use placeholders (for example, <code>db.execute("SELECT backup_status FROM inventory WHERE asset_id = ?", (asset_id,))</code>), not string formatting. If adding a data-refresh job, use a transaction and verify the row counts before making the refreshed report available.

<a id="template-reviewable-cli-starter"></a>
## ⌨️ Template: Reviewable CLI Starter

Copy the runnable [Python CLI template](./review_template.py), then replace only its purpose, validation and report fields first. Run it beside the other examples:

~~~bash
python3 review_template.py "Backup review" --dry-run
python3 review_template.py "Backup review"
~~~

Both commands are read-only. The template accepts an argument, validates it, and outputs a versioned plan; **there is deliberately no apply action**. In a real utility, retain a read-only default and make any approved state change an explicit, separate action with independent confirmation, rollback and a narrow path or object scope.

| Template part | Keep this idea |
|---|---|
| parse arguments | Generate help automatically and reject unsupported choices. |
| build a plan | Make the unit of work visible without changing anything. Keep transformation separate from I/O. |
| validate | Reject missing or misleading inputs before emitting a plan. |
| emit or fail | Keep stdout machine-readable; put errors on stderr; return an agreed status. |
| version | Introduce a new schema version for breaking changes and note minimum runtime support. |
| test | Include success, empty input, bad input, boundary limits, deterministic reruns and regression fixtures. |

For a Bash project, adapt the local [wrapper](./run_inventory.sh) and keep parsing in a real parser. For a compiled tool, use the [Rust lab workspace](../../Programming/Rust/labs/README.md) as a tested layout reference. For a larger pipeline, see [secure data pipelines](../data_pipelines.md).

Primary references: [jq manual](https://jqlang.org/manual/), [Python sqlite3](https://docs.python.org/3/library/sqlite3.html), [SQLite CLI](https://www.sqlite.org/cli.html).

## 📎 See Also

- [Worked Labs: Local Inventory, Backup Review & Saved HTML](worked-labs.md)
- [Existing Scripts & Programs By Purpose & Language](script-map.md)
- [Secure Data Pipelines & Security Automation](../data_pipelines.md)
- [Choose A CLI Language & Make Tools Interoperate](language-and-interoperability.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../../README.md) | [Start Here](../../START_HERE.md) | [Documentation Index](../../DOCUMENTATION_INDEX.md) | [Legal Notice](../../LEGAL.md)
<!-- /guide-footer -->
