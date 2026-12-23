# 0009. One collector may read several clusters; the access stays with it

- Status: Accepted
- Date: 2026-12-23
- Completes: [0005](0005-the-collector-delivers.md)

## Context

0005 has a collector inside each cluster, reading with its own service account. With several
clusters that is a CronJob, an image to update and a way out to the panel in each one. Some
clusters are small, or closed, or not ours to install things in.

The panel could read them itself, with a list of kubeconfigs. Then the program that faces the
internet, with sign-in and an API, would hold a way into every cluster.

## Decision

- **One collector per cluster stays the default**, and nothing changes for it.
- **A collector may read a list** (`collect.clusters`): each entry has a name and, except the
  cluster it runs in, the path of a kubeconfig. They are read one after the other; one that fails
  does not stop the rest. A cluster of which nothing could be read is still delivered, as not read
  (the panel's health is degraded), and the command ends in error, so the Job shows it too.
- **The panel still holds no way into a cluster.** The list with kubeconfigs exists only in the
  collector's file. What the collector sends has no address and no credential.
- **The kubeconfig is a file, not a variable**, unlike the secrets of
  [0003](0003-env-only-secrets.md): it is what every cluster tool hands out and what a mounted Secret is. The
  config file has only its path.
- **Only what authenticates by itself is taken**: a token, a token file or a client certificate,
  over https, with the certificate checked. Refused: `exec` and `auth-provider` (they run a
  program), `insecure-skip-tls-verify`, `proxy-url`, passwords, impersonation and any other key of
  the user, and two entries with one name. An error never has a value.
- **The access is as small as inside**: `deploy/remote-access.yaml` makes the same read-only
  account of 0005, with a token.
- Each entry may have the panel's token of its own (`token_env`), so that each can be revoked
  alone. One token with a `cluster:<name>` scope for each cluster works too.

## Consequences

- The collector's Secret opens the reports of every cluster in its list: whoever reads it learns
  what is vulnerable in all of them, though can change none. Where that is too much, use one
  collector per cluster.
- The collector needs a route to each API server.
- The service account's token does not expire; deleting its Secret in the cluster ends it.
- Reading a cluster stops after 5 minutes, and what was not read is said. The CronJob's
  `activeDeadlineSeconds` is for the whole list: raise it past two or three clusters.
