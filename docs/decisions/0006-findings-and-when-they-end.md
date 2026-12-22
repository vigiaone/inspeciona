# 0006. What a finding is, and when it is over

- Status: Accepted
- Date: 2026-12-22

## Context

The value of the panel is "what changed since yesterday". Two real days of the same cluster, read
naively, differ in hundreds of findings although nobody changed anything: names carry a hash or a
time, the operator deletes a report before making the next one, it keeps the reports of old
revisions, and unrated vulnerabilities come and go as the databases change.

## Decision

- **Identity.** A finding is a cluster, a kind, a resource and what is wrong with it. Tags, digests
  and versions are not part of it: an update that does not fix a CVE is the same finding. A
  ReplicaSet is named by its Deployment, a scheduled Job by its CronJob, a Job named by the time
  without it. The key is a hash (`wire.Key`); changing it makes everything news again.
- **Only the current revision counts**: of an object's reports, the ones of its latest revision.
- **News** is a finding stored for the first time, or back after it was over (and then an old
  "ignored" no longer covers it). What is there when a kind is first read in full is `baseline`,
  not news; so is what appears because the collector began to list more severities.
- **Over** only when its kind was read in full: at once when its image or resource was reported
  without it; after 7 days when nothing was said about the image or resource (15 for nodes, whose
  benchmark is weekly), counted from the first full reading that left it out and only while
  somebody reads: a gap counts for two days at most. An image with several tags in use counts as reported only when each tag
  was (its vulnerabilities and its secrets, each by its own reports), or when the workload that
  used the tag began to use another one and no other tag of its is missing.
- **Not listed is not fixed**: when the collector lists fewer severities, theirs leave the open
  list without counting as over, and come back without being news.
- **An empty result is not a clean one**: a benchmark that checked nothing, or that counts more
  failures than it names, is a source not read.
- **In order and whole**: of a collection read before what is stored, only the kinds that one did
  not read count (none: `superseded`), and one with a part missing is never stored.
- **Finished Jobs** keep old images around: an image counts as in use by them only when nothing
  else runs it.
- **Listed or counted.** Critical and high vulnerabilities are listed one by one; every severity is
  counted by image. The collector's file can list more. Unrated ones are only counted: on a real
  cluster about 50 of them appear or go every day by themselves.
- **Ignore or except.** Ignoring lasts until the finding is over or becomes more severe. An exception, with a reason, is
  for good: one finding, an image or resource (or all under a prefix ending in `/`), a CVE or
  check, never a whole kind.
- What is over is kept for `retention_days`; a cluster's last collection always stays.

## Consequences

- The tags in use are known from the vulnerability reports. In a cluster that never delivers them,
  a secret is over as soon as any tag of its image is reported without it.
- Two real days with no change give nothing new and nothing resolved (`TestRealDays`, run by hand
  on archived days).
- Something removed from the cluster stays listed for up to 7 days.
- One package fixed in one of two tags stays open until both are.
- The totals the collector logs are the operator's own (old revisions and repeated images
  included), to compare with other reports; the findings are fewer.
