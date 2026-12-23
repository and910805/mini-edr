# Detection coverage

[中文](COVERAGE.md)｜**English**｜[Back to the README](README.en.md)

What mini-edr sees of the 70 CVE labs in [cve-repro-2026](https://github.com/and910805/cve-repro-2026). Measured on 2026-12-23 with v0.1.0; `test/coverage.py` writes this page.

## Method

Each PoC sends the same input to the vulnerable and to the patched version. **Only alerts and events that appear with the vulnerable version alone count as caused by the vulnerability.** Everything runs twice, and only what appears both times is listed. The labs were not changed.

- Labs with both versions in one container: the PoC runs once with the vulnerable version in both places and once with the patched version in both, and the two runs are compared.
- Labs with one container per version: the script of the lab runs as it is, and the two containers are compared.
- PyJWT is an exception. The vulnerable version is needed to make the test token, so the two versions are told apart by their path inside one container.
- The official patch of Gitea does not stop the attack. It is compared with a setting that switches the feature off.

14 of the 70 labs are held out: about a fifth of each category, chosen by the hash of the CVE number. Only the number of their alerts is published, and nobody looks at the content while writing rules. The tables below list the other 56.

## Results

| Category | High alert | Clue only | Events, no alert | Nothing | Total |
|---|---:|---:|---:|---:|---:|
| Injection and code execution | 4 | 5 | 1 | 9 | 19 |
| Memory safety | 1 | 1 | 0 | 6 | 8 |
| Access control and authorisation | 0 | 1 | 1 | 10 | 12 |
| SSRF and steered input | 3 | 0 | 2 | 4 | 9 |
| Exhausted resources | 0 | 1 | 0 | 4 | 5 |
| Cryptography and verification | 0 | 0 | 0 | 3 | 3 |
| **Total** | **8** | **8** | **4** | **36** | **56** |

The 14 held-out labs: high alert 1, clue only 3, no alert 10.

A clue is an alert of medium or low severity.

Labs with lost events: GitLab (27,145). Only file events, while the service started for the first time and wrote many files. The other labs lost none.

**Some high alerts depend on the command in the PoC.** 2 of the 8 (React2Shell, cyclonedx-npm) only trigger EDR-003, because the PoC runs `id` or a similar command. With another command there may be no more than a clue.

## Gaps

What it would take to see the 40 labs without an alert:

| Needed | Labs | Why | Lab |
|---|---:|---|---|
| Reads of files | 4 | The PoC reads a made-up secret of the lab. EDR-012 knows the names of real credential files only | lxml, Spring Web Services, GitLab, h3 |
| Crashes | 4 | No signal ends the program, so EDR-011 sees nothing | Oj, Ruby json, ujson, dr_libs |
| Use of resources | 4 | Too much CPU time or memory, which is not recorded | Pillow, Addressable, node-tar, urllib3 |
| A baseline | 1 | The service connects to other services of the machine. To judge this, one has to know which connections are normal | css_parser |
| A baseline | 1 | The service overwrites its own settings. To judge this, one has to know which writes are normal | unzipper |
| Not visible | 2 | Wrong memory content or results, while the program runs on | Java4Shell, CImg |
| Application logs | 24 | For the operating system the attack looks like a normal request. Only the log of the application or database shows it | Handlebars, i18next-http-middleware, GraphQL Tools, Jellystat, Django, mysql2, mongoose, PyMongo, Gitea, ConvertX, Hono, Pydantic AI, n8n, Strawberry, Fluentd, Symfony Routing, Cedar for Express, LubeLogger, MCP Ruby SDK, Tornado, React Router, PyJWT, Authlib, LightSaml |

## False positives

High alerts that the patched version raises too, so they are not about the vulnerability:

| Lab | Rule | Kinds | Example |
|---|---|---:|---|
| virtualenv | EDR-027 | 1 | `bash --norc --noprofile -i` |

## Lab by lab

| CWE | Lab | Result | Rule or gap |
|---|---|---|---|
| CWE-78 | cyclonedx-npm (CVE-2026-55849) | High alert | EDR-003 |
| CWE-78 | shell-quote (CVE-2026-102422) | Clue only | EDR-001, EDR-003, Sigma: Local System Accounts Discovery Attempt - Linux |
| CWE-78 | virtualenv (CVE-2026-113725) | Clue only | EDR-007 |
| CWE-88 | GitPython (CVE-2026-78676) | High alert | EDR-006 |
| CWE-88 | NLTK (CVE-2026-79675) | Clue only | EDR-013 |
| CWE-88 | simple-git (CVE-2026-134815) | High alert | EDR-003, EDR-013 |
| CWE-89 | Django (CVE-2026-132092) | Nothing | Application logs |
| CWE-89 | Jellystat (CVE-2026-41167) | Events, no alert | Application logs |
| CWE-89 | mysql2 (CVE-2026-139877) | Nothing | Application logs |
| CWE-94 | Handlebars (CVE-2026-106446) | Nothing | Application logs |
| CWE-94 | binary-parser (CVE-2026-134814) | Clue only | EDR-007 |
| CWE-94 | jmespath.php (CVE-2026-54133) | Clue only | EDR-001, EDR-003, EDR-005, EDR-007, Sigma: Local System Accounts Discovery Attempt - Linux |
| CWE-502 | React2Shell (CVE-2026-126187) | High alert | EDR-003 |
| CWE-611 | Spring Web Services (CVE-2026-40998) | Nothing | Reads of files |
| CWE-611 | lxml (CVE-2026-41066) | Nothing | Reads of files |
| CWE-943 | PyMongo (CVE-2026-88029) | Nothing | Application logs |
| CWE-943 | mongoose (CVE-2026-125120) | Nothing | Application logs |
| CWE-1321 | GraphQL Tools (CVE-2026-104852) | Nothing | Application logs |
| CWE-1321 | i18next-http-middleware (CVE-2026-48714) | Nothing | Application logs |
| CWE-122 | Pillow（TIFF） (CVE-2026-112393) | Clue only | EDR-011 |
| CWE-122 | dr_libs (CVE-2026-29022) | Nothing | Crashes |
| CWE-190 | CImg (CVE-2026-42144) | Nothing | Not visible |
| CWE-190 | ujson (CVE-2026-32875) | Nothing | Crashes |
| CWE-416 | Oj (CVE-2026-54897) | Nothing | Crashes |
| CWE-416 | PHP2Shell (CVE-2026-109618) | High alert | EDR-003, EDR-011 |
| CWE-787 | Java4Shell (CVE-2026-114938) | Nothing | Not visible |
| CWE-787 | Ruby json (CVE-2026-141523) | Nothing | Crashes |
| CWE-284 | Gitea (CVE-2026-20896) | Nothing | Application logs |
| CWE-284 | vm2 (CVE-2026-92957) | Clue only | EDR-001, EDR-002, EDR-003, Sigma: Local System Accounts Discovery Attempt - Linux |
| CWE-306 | Fluentd (CVE-2026-44025) | Nothing | Application logs |
| CWE-306 | Strawberry (CVE-2026-35523) | Nothing | Application logs |
| CWE-306 | n8n (CVE-2026-65014) | Nothing | Application logs |
| CWE-352 | ConvertX (CVE-2026-59977) | Nothing | Application logs |
| CWE-352 | Hono (CVE-2026-126355) | Nothing | Application logs |
| CWE-352 | Pydantic AI (CVE-2026-107295) | Events, no alert | Application logs |
| CWE-639 | LubeLogger (CVE-2026-62277) | Nothing | Application logs |
| CWE-639 | MCP Ruby SDK (CVE-2026-33946) | Nothing | Application logs |
| CWE-863 | Cedar for Express (CVE-2026-49473) | Nothing | Application logs |
| CWE-863 | Symfony Routing (CVE-2026-118516) | Nothing | Application logs |
| CWE-22 | GitLab (CVE-2026-85706) | Nothing | Reads of files |
| CWE-22 | h3 (CVE-2026-86253) | Nothing | Reads of files |
| CWE-22 | unzipper (CVE-2026-59972) | Events, no alert | A baseline |
| CWE-434 | CodeIgniter 4 (CVE-2026-48062) | High alert | EDR-010 |
| CWE-434 | Vvveb (CVE-2026-41938) | High alert | EDR-010 |
| CWE-601 | React Router (CVE-2026-139997) | Nothing | Application logs |
| CWE-601 | Tornado (CVE-2026-116578) | Nothing | Application logs |
| CWE-918 | Crawl4AI (CVE-2026-53754) | High alert | EDR-014 |
| CWE-918 | css_parser (CVE-2026-53727) | Events, no alert | A baseline |
| CWE-770 | node-tar (CVE-2026-59873) | Nothing | Use of resources |
| CWE-770 | urllib3 (CVE-2026-97689) | Nothing | Use of resources |
| CWE-770 | ws (CVE-2026-140009) | Clue only | EDR-011 |
| CWE-1333 | Addressable (CVE-2026-35611) | Nothing | Use of resources |
| CWE-1333 | Pillow (CVE-2026-112901) | Nothing | Use of resources |
| CWE-347 | Authlib (CVE-2026-96760) | Nothing | Application logs |
| CWE-347 | LightSaml (CVE-2026-63182) | Nothing | Application logs |
| CWE-347 | PyJWT (CVE-2026-102268) | Nothing | Application logs |

## Limits

- All PoCs are harmless. Most run `id` or write a marker file. Real attacks go on and leave more traces, and the same vulnerability used in another way can give another result.
- The gaps were judged by hand from what the PoC does. They are not measured.
- Most labs are minimal test programs, not whole products, so the number of false positives says little about production.
- Measured on Docker Desktop (WSL2) only.

## Measure again

```sh
python3 test/coverage.py run            # labs without a result; give names to repeat some
python3 test/coverage.py report         # updates this page
```

This needs cve-repro-2026 beside this folder, or `--labs` with its place. Run the `fetch.sh` of React2Shell and PHP2Shell first.
