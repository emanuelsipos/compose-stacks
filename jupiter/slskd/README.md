# slskd autoban

One Compose sidecar checks incoming private messages every five seconds and
adds matching usernames to `transfers.groups.blacklisted.members` in slskd's
existing YAML. It needs no webhook, API key, host service, or custom slskd image.

## Private Settings

Add the two entries from `example.env` to the stack's existing private Komodo
environment, which Komodo writes to the ignored `.env`. Retain all other
settings. Only these named policy variables are forwarded to the sidecar; it
does not inherit slskd's credentials from the environment file.

- `AUTOBAN_TERMS_JSON`: manually supply a JSON array of literal terms. Empty or
  invalid policy is rejected, never interpreted as match-all. No actual terms
  are stored in this repository, image, tests, or example.
- `AUTOBAN_MODE`: `monitor` only logs prospective bans; `enforce` applies bans.
  Start in monitor mode, review the logs, then change it and redeploy.

Matching is case-insensitive with Unicode word boundaries, not arbitrary regex.
Supply plural forms separately. Quotes and reclaimed usage can still match.
Changing policy requires recreating the sidecar. Never commit populated env
files, real messages, usernames, or configuration backups.

## Deployment And Behavior

Review, merge, and deploy through Komodo after supplying the private settings.
`pull_policy: build` rebuilds the helper from the checkout, even if a previous
image exists. The build needs registry/package access; the runtime has no
network, listener, API credentials, Docker socket, or music mount. It runs as
UID/GID `1000:1000` with a read-only root, dropped capabilities, and the shared
restart/logging defaults. Errors exit visibly for Docker to restart the helper.

The sidecar waits for slskd to be healthy. Its first successful snapshot skips
all existing messages: **no historical bans**. Stable identities prevent repeat
actions after replay or restart; older restored messages are skipped too.
Switching from monitor to enforce does not backfill monitored messages.

The application directory must be writable by UID/GID `1000:1000` for atomic
YAML replacement and SQLite's WAL/shared-memory housekeeping. Even read-only
SQLite connections may need to recreate `-wal`/`-shm` files after the last writer
closes. Queries use `mode=ro` and `PRAGMA query_only=ON`; database reads are
protected at the connection level, not by a read-only filesystem mount. The
helper therefore has filesystem write access to the data directory as well.
Existing settings and bans are preserved. State and one mode-0600 original
configuration backup live in `.autoban/` under the app directory, outside Git.
Treat that backup as sensitive. Logs omit message text and policy terms.
SQLite failures include their numeric and symbolic error codes, not exception text.

Compose enables configuration watching; YAML that disables it is rejected in
enforce mode. Avoid simultaneous manual YAML edits: detected changes are
rejected, but an editor can still race the final compare-and-rename. Blacklist
structures aliased to other settings are rejected rather than modifying both.

After deploying, check the helper logs and confirm live slskd picks up a
deliberately added test blacklist entry before relying on it. Do not involve a
real user in testing. Existing queued/active transfers need separate cancellation.

## Tests And Rollback

```sh
docker build --target test --tag slskd-autoban-test jupiter/slskd/autoban
```

Tests use neutral synthetic data; PR validation does not deploy or restore the
live instance. To stop future bans, switch to monitor mode and recreate the
sidecar, or stop it. Existing bans remain. Undo individual bans by removing only
the relevant member; do not overwrite later edits with the full backup or
delete state as an unban mechanism. Corrupt state is an error, not an automatic
reset; missing state establishes a new baseline and may miss intervening messages.
