# Changelog

All notable changes to inspeciona. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/inspeciona:<version>-<build>`.

## 0.8.1 — 2026-12-31

### Changed
- "Report a problem" is quieter: a line of text with two links above the footer, no longer a box, and a plain button at
  the top. ui 0.9.0.

## 0.8.0 — 2026-12-30

### Added
- "Report a problem" in the header, and a block above the footer to report a problem or ask for a feature on
  [Relata](https://relata.gutocarvalho.net), where an e-mail address is enough. The sign-in page has them too.
  They are links with the app's name and version, and nothing is sent until a click. `feedback.show: false` takes them
  off and `feedback.url` names another Relata.

### Changed
- The line of sections looks as in the central panel and stays in sight while the page scrolls. "Report a problem" is at its end.
- goweb 0.56.0 and the family's ui 0.8.0.

## 0.7.0 — 2026-12-28

### Added
- **What to solve** (`/groups`): the alerts gathered by what is done about them, one line per image or per
  rule, worst first, with what to do. The same CVE in ten packages counts once. On a real cluster 5,568
  alerts became 188 lines.
- **Shared systems**: the system packages that repeat in two or more images, by system ("debian 13"),
  with the CVEs they have in common.
- Inside an image or a system (`/problems`), one line per CVE with its packages and images.
- A rule's line opens the exception form filled in, for what is expected in the whole cluster.
- API: `GET /groups`, `GET /problems`, the exact filters `resource` and `ident` in `GET /findings`, and
  `groups` in `GET /summary`.

### Changed
- The summary counts what there is to solve, and how much of it is critical, instead of every alert. What
  is stored, the history and the exceptions are the same.

## 0.6.2 — 2026-12-27

### Changed
- The small label above the titles reads "vigia · inspeciona", as in every module of the family; it named the
  site that runs inspeciona for its authors. The texts speak of your images, not of ours.

## 0.6.1 — 2026-12-27

### Changed
- The running version sits under the name at the top, aligned to its right end (open/base/ui 0.6.2).

## 0.6.0 — 2026-12-27

### Added
- The running version beside the name at the top of every page, and in the footer where inspeciona runs
  (Kubernetes, Docker, Podman or directly on the machine).
- Administrators see a notice at the top when a new version is out. The panel looks it up once a day
  in the public repository and registry, and sends nothing about the installation;
  `updates.check: false` turns it off (goweb 0.41, its decision 0022).

## 0.5.0 — 2026-12-27

### Added
- With `vigia_central`, each report says where inspeciona runs (Kubernetes, Docker, Podman or directly on
  the machine), which it finds out by itself (goweb 0.40).

### Changed
- The README says it: inspeciona is made and tested for containers, and running the binary directly on a
  machine is not recommended.

## 0.4.2 — 2026-12-25

### Added
- The summary and the front page says what the module uses to do its work, with links: Trivy
  Operator and kube-bench.

## 0.4.1 — 2026-12-23

- `inspeciona collect` ends in error when nothing of a cluster could be read (its access ended, or
  it can't be reached). The collection is still delivered, as not read.
- With several clusters: reading each one stops after 5 minutes, so one that never answers does
  not take the time of the others; the same API server under two names is refused.
- Kubeconfigs: impersonation, passwords, unknown keys of the user and repeated names are refused
  instead of ignored; `tokenFile` wins over `token`, as in kubectl.

## 0.4.0 — 2026-12-23

- One collector can read several clusters: `collect.clusters` in its file, each with a kubeconfig.
  One collector per cluster still works, with the same file as before. The panel holds no access
  to any cluster (decision 0009).
- `inspeciona collect --cluster <name>` reads only one of them.

## 0.3.0 — 2026-12-22

- Reporting to vigia (optional, `vigia_central` in the config file): after each collection the
  worker sends the cluster's summary. Counts only: no image, workload or CVE leaves the
  installation (decision 0008).

## 0.2.2 — 2026-12-22

From a security review before the first installation:

- Findings no longer look fixed when they were not read: after days without a collection, when
  one tag's report is missing, when a benchmark's result is empty, or when an older collection is
  processed after a newer one.
- Listing fewer severities no longer makes findings look fixed, nor listing them again news.
- An ignored finding that becomes more severe is open again.
- One odd name in a report no longer stops the whole delivery.
- A collection the database could not store is tried again, and a worker that is stopping
  finishes the one it has.
- A collection is limited to 30,000 rows, a cluster to 24 collections a day and 100,000 findings
  kept. The worker's memory
  limit is 256 MB in docker-compose.yml.
- Links to a vulnerability's page are made only from a well-formed CVE or GHSA id.

## 0.2.0 — 2026-12-22

- The panel can run several replicas, with the accounts, tokens and sessions in the database
  (`INSPECIONA_AUTH_DB`, optional).

## 0.1.1 — 2026-12-22

- The size limit of a collection holds when its parts arrive at the same time.
- The summary asks for the viewer level itself, like the other pages.

## 0.1.0 — 2026-12-22

First version.

- A daily collection from inside the cluster brings the reports of the Trivy Operator and
  kube-bench; the panel never enters the cluster.
- Summary with what appeared and what was resolved since the previous collection.
- Findings: critical and high vulnerabilities, secrets inside images, configuration, RBAC (cluster
  roles included), nodes and compliance, with filters; ignore one, or make it an exception.
- Images in use with every vulnerability counted, the workloads that were not scanned, and our own
  images that only need a rebuild.
- Read API with tokens made on the API page.
