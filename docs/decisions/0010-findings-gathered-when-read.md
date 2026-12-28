# 0010. Findings are gathered by what solves them, when read

- Status: Accepted
- Date: 2026-12-28

## Context

A finding is one CVE, in one package, of one image (0006). That is right to know what changed, and
useless as a list of work: a real cluster had 5,568 open findings. One CVE of ImageMagick is ten
findings in the same image, two images held 39% of everything, and the same Debian packages came
back in image after image.

## Decision

- **A group is one thing to do.** By image for vulnerabilities and secrets (one update solves them
  all), by rule for the rest (one change of a manifest, repeated). Each open finding is in exactly
  one group, so the total can be trusted.
- **A problem is a CVE or a rule**, counted once however many packages and images it is in. It has
  its worst severity.
- **The systems are a second look, not more work.** The system packages of two or more images on
  the same release are shown by system. They repeat findings of the images, so they are never added
  to the total. Debian 13.7 and 13.8 are one release (updating replaces one by the other); Alpine
  3.23 and 3.24, or two Ubuntu releases, are not.
- **The system is not the base image.** The reports name the system, not the layers. The page says
  the fix reaches each image *rebuilt* on the new version, never that one update solves them all.
- **Gathered when read, never stored.** What is stored, what is news, ignoring and exceptions stay
  as in 0006, and an ignored or excepted finding leaves its group by itself.

## Consequences

- Reading a page gathers every open finding in memory: about 10 ms for 5,568. With hundreds of
  thousands it would have to be gathered in SQL.
- An image with tags on two releases counts in both systems: a finding does not name its tag.
- "Fixable" means at least one package has a fix, not all of them.
- Telling which images share the same base would need their layers from the registry, or from a
  report that names them.
