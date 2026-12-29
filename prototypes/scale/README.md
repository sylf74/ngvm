# Prototype: a run of 50 million findings

Measures the design of [`docs/lld/scale.md`](../../docs/lld/scale.md). Not part of the product: no
package imports it, no image holds it.

| File | What |
| --- | --- |
| `codes.py` | The decision as a table, computed by the product's SSVC tables and policy |
| `check_table.py` | That table against `Triage.run`, and the rate of `Triage.run` on this machine |
| `schema.sql`, `bench.py` | The run: load, batches, workers, next day with a worker killed, closing, reads |
| `vectors.py`, `vectors.json` | The SSVC inputs of CISA's public Vulnrichment, counted per vendor |
| `results-50m.json` | The run of 29 December 2026: 2 vCPU, 7 GB, PostgreSQL 16, local disk |

It needs a PostgreSQL 16 or later and an empty database, owned by an ordinary role (neither superuser nor
`BYPASSRLS`). **The schema `scale` of that database is dropped and made again.** For 50 million findings: 30 GB
of disk free on the database, 1 GB in `/tmp` (`NGVM_SCALE_TMP`), about 15 minutes.

```bash
export PYTHONPATH=ngvm/src:verdict/src:via/src:prototypes/scale
export NGVM_SCALE_DSN="host=... dbname=scale user=scale password=..."
python prototypes/scale/check_table.py
python prototypes/scale/bench.py all --findings 2000000
python prototypes/scale/bench.py all --findings 50000000 --workers 2 --out results.json
```

Settings of the database for the run kept: `shared_buffers=1536MB`, `work_mem=64MB`,
`maintenance_work_mem=768MB`, `max_wal_size=8GB`, `wal_compression=lz4`, `random_page_cost=1.1`; `fsync` and
`synchronous_commit` on.

Invented: the assets (5 % open, 10 % of high mission), 454 findings per asset on average, the popularity of the
CVEs, the mix of vendors (`MIX`), the WAFs, 5 % of the CVEs raised by EPSS, the changes of the next day.
