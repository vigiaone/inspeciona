# 0008. What inspeciona reports to vigia: counts per cluster, never the findings

- Status: Accepted
- Date: 2026-12-22

## Context

inspeciona can report to vigia, the family's central platform (`report.go`, goweb decision 0013).
What it knows is a list of what is vulnerable in a cluster, and where: images, workloads, CVEs,
failed checks, places where a secret was found. The platform shows an organization's data to
everyone in it, has its own sign-in and keeps what it receives. Sending the findings would put
that map in a second place with a second set of readers, and once sent it cannot be taken back.

## Decision

- **One item per cluster, kind `cluster`, keyed by the cluster's name in the file**
  (goweb's `report.InspecionaCluster`), queued in the same transaction that stores the collection,
  so the platform's copy is never ahead of the database.
- **Counts only**: the collection's state and time, the kinds it could not read, images in use,
  ours to rebuild, workloads without a report, findings open (by kind and severity, and how many
  are news), appeared and resolved in this collection. The numbers of the summary page.
- **Never** an image, a workload, a CVE, a check, an exception or an error's text. The platform
  links to inspeciona's own panel for those, behind its sign-in. `TestReportCluster` checks that no
  name of the test cluster is in what is queued.
- A collection that could not be stored reports too, as `failed`, with the counts still open. One
  that a newer collection replaced (`superseded`) does not: it says nothing about the cluster now.

## Consequences

- The platform answers "how is the cluster, and what changed" without becoming a second copy of
  the findings; looking closer always goes through inspeciona's own permissions.
- A collector that stops sends nothing: the platform shows the installation as quiet after two
  missed days, and inspeciona's own health is degraded after `stale_hours`.
- Sending more needs a new kind in goweb, a new check in the platform and a new decision here.
