# Security

## Report a vulnerability

Report privately through GitHub: **Security** tab → **Report a
vulnerability**. Do not open a public issue.

Include the version (commit), what you ran, and what happened. Remove cluster
names, hostnames, IP addresses, tokens and certificates first.

## What counts

- A playbook makes a lasting change to the cluster without showing its plan
  and asking first.
- A playbook reports success when the change or backup did not complete.
- A backup copy is reported verified when it differs from the node.
- Secret material ends up anywhere other than the backup folder.
- A documented command that can break a cluster.

## Never share backups

An etcd backup contains every secret in the cluster. Keep it in encrypted
storage, never in a repository, ticket or chat.
