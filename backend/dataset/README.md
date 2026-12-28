# Test dataset

| Folder | What it is for |
| --- | --- |
| `storefront-api` | An online store that nobody updated since 2021: a shop, an API, reports, search and payments, with problems planted on purpose. |
| `real-projects` | The dependency files of four real open-source projects. The answers come from npm and PyPI, not from DEPSCOPE. |
| `notes-service` | A clean project with values that only look like secrets. Measures false alarms. |
| `known-versions` | Well-known problems in old versions, and the same packages after the fix. Measures both. Only names and versions, no harmful code. |
| `expected.json` | The correct answers, written before the scan. |

Run the evaluation from the app (Accuracy page) or with one command: `depscope evaluate`.

To add a problem, put it in `storefront-api` and add its answer to `expected.json`.
