# 0005. The collector runs in the cluster and delivers; the panel never enters it

- Status: Accepted
- Date: 2026-12-22
- Completed by: [0009](0009-one-collector-several-clusters.md) (one collector for several clusters)

## Context

The reports are custom resources of the Trivy Operator and the logs of kube-bench pods, readable
only from the API server. The panel runs elsewhere. Either the panel holds a cluster credential
and reads, or something inside the cluster reads and sends.

A real day is 24 MB of reports; what the panel needs of it is about 1.5 MB. It crosses a web
application firewall whose rules see attacks in the texts of vulnerabilities (they describe
attacks): of a real day's 8 bodies, 6 were refused.

## Decision

- `inspeciona collect` is the same binary and image, run daily by a CronJob, with a service
  account that can only `get` and `list` the operator's reports, and the pods and logs of
  kube-bench's namespace. It reads no Secret, and no pod of another namespace (a pod's
  environment can hold a password).
- It delivers over HTTPS in three steps, each safe to repeat: begin, parts of up to 200 KB,
  finish. Its token holds the scopes `collections:write` and `cluster:<name>` and nothing else: it
  can't read a finding, nor deliver for another cluster, whose collections it is told don't exist.
- The finish says which kinds were read in full. Nothing is resolved by a kind that was not, and
  no reports at all counts as not read.
- What stays in the cluster: the text that matched a secret, and the messages of a failed check
  (they can quote values from the object). The structs that read the reports don't have them.
- Someone who has such a firewall must let the bodies of `POST /api/v1/collections/{id}/items`
  through, on that route only. So the app counts on no inspection there: it checks the token, its
  scopes and whose the collection is before it reads a byte, limits a body to 1 MiB and a
  collection to 8 MiB and 30,000 rows, refuses unknown fields and bad names, stores what it checked (never what
  was sent), and escapes every text on the way out.

## Consequences

- A stolen collector token can send a false collection of its own cluster, not read or ignore anything. Revoking it
  is `inspeciona token revoke`.
- The panel holds no way into a cluster, and more clusters are more names in its file.
- If the collector stops, nothing arrives: the health is degraded after `stale_hours`.
- The contract (`internal/wire`, `openapi.yaml`) has a version: a change that breaks it raises
  `schema`, and the panel goes first.
