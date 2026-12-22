# Changelog

All notable changes to inspeciona. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/inspeciona:<version>-<build>`.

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
