# Changelog

All notable changes to the Artifact Keeper CLI (`ak`) will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `ak setup uv` configures uv, which doesn't read `pip.conf`. It adds an `[[index]]` named `artifact-keeper` with `default = true` to uv's user config (`~/.config/uv/uv.toml`, or `%APPDATA%\uv\uv.toml` on Windows), and puts the token in `.netrc` (the file `$NETRC` names, if there is one), so `uv.toml` holds no secret. The `.netrc` entry is for the host without its port, the only form uv matches. Other indexes, settings, comments and `.netrc` entries stay. uv uses only the first default index, so if there's another, Artifact Keeper's goes before it and setup says so. `ak setup auto` configures uv rather than pip for a project with a `uv.lock`, and `ak doctor` checks `uv.toml`.
- `ak quarantine release --expected-digest sha256:<hex>` binds a release to the OCI image it was decided for, as `hold` and `reject` do. If the tag has moved to another image since, only the named digest's hold is released, the newer image's hold stays, and the output names the released row and digest. It needs a 1.12.4 server: an older one ignores the digest and would release whatever the tag names, so on 1.12.3 or 1.11 the flag fails with exit code 6 and changes nothing. A malformed digest now fails with exit code 2 before anything is sent, on `hold` and `reject` too. Like `hold` and `reject`, `release` now prints the ID of the row it released (`held_artifact_id` when the tag moved), in the table line and with `-q` (#333).
- `ak mcp version` changes one server version on a Local or Staging MCP registry, through the registry's own `/mcp/<repo>/v0.1` routes. `ak mcp version status --status active|deprecated|deleted [--message]` sets one version's status, or every version's when no version is given. `ak mcp version delete` soft deletes a version, and `ak mcp version purge` then removes a deleted one for good (instance administrators): its server.json and bundles go to the trash, what it pinned is released, and the version number stays taken. `ak mcp version edit --document @server.json` replaces a version's document, named by its own `name` and `version`, and `ak mcp version probe` queues the repository's introspection jobs for a version now. Purge, delete and `--status deleted` need `--yes`. On a 1.11 server each says it needs 1.12. The coverage gate now counts these routes as covered, and excludes only a publisher's bundle uploads and capability reports on `/v0.1`, and every write on the registry's `/v0` alias. A refusal from these routes shows the server's explanation next to its code, such as `mcp_version_not_deleted: Only a deleted server version can be purged` (#329).

### Changed

- `ak` is now built for API 1.13.0 and supports servers on 1.13 and 1.12. Servers on 1.11 are no longer supported: `ak doctor` warns about them, as it does about any version outside that range. Keep a 1.12.x CLI for a 1.11 server. With the pin on 1.13.0, `ak doctor` no longer reports a 1.13 server as newer than the CLI supports (#358, #361).
- CI's Clippy job now lints the tests too (`cargo clippy --workspace --all-targets -- -D warnings`), and the warnings that had built up in them are fixed (#336).

### Fixed

- `ak admin settings update` takes `build_retention_days` (`0` to `36500`, `0` = off) and `build_retention_keep_last` (`0` to `100000`, `0` = off), which a 1.13 server added, where it refused them as unknown, so a `--json` body from `ak admin settings show` on 1.13 couldn't be sent back. A 1.12 or 1.11 server doesn't have them and would ignore them, so there `ak` says the server's version doesn't support them, exits with code 2 and sends nothing. Every writable setting is now checked against the range the server takes before anything is sent. `ak admin settings show` lists the two in its table when the server reports them (#361).
- `ak profile tokens create` and `ak admin users tokens create` now require `--scopes`, where without it they sent an empty scope list. A 1.13 server refuses that with a 400 ("A token needs at least one scope", backend #6898), and an older one made a token with no scopes, which can do nothing an anonymous caller can't. An empty entry, such as `--scopes ","` or `--scopes "read:artifacts,"`, fails with exit code 2 and sends nothing. The scope names themselves are still the server's to check. The help gave `read,write` as an example, which aren't scopes; it now gives `read:artifacts,write:artifacts`, or `*` for all of your access. `ak auth token create`, which defaults to `*`, is unchanged.

- `ak quality-gate artifact-health` and `ak quality-gate check` no longer fail to read the response for an artifact the server hasn't scored yet. Since 1.13 the server sends a null health score and grade for an unrated artifact; the table now shows `unrated`, and `--format json` and `yaml` keep the server's `null`.

### Security

- `ak auth ci-exchange` no longer prints the whole access token in table output, where a CI step that runs it without `-q` or `--format json` put a live token in the job log. The table shows only its first four characters, such as `eyJh…`, and says that `-q` prints only the token and `--format json` the whole response, which both still do. On a pipe without `--format`, `ak` prints JSON, which holds the token, so on GitHub Actions (`GITHUB_ACTIONS=true`) it also sends the runner an `::add-mask::` line on stderr first with `-q`, `--format json` or `yaml`, which masks the token in the rest of the job's log (#334).
- `ak` no longer sends credentials over plain `http://` to a host that isn't this machine unless you've allowed it, where it sent the token with only a warning, and refused only a password login. Every command that would send the instance's login, an `AK_TOKEN`, a token being logged in with, a device or SSO code, a TOTP ticket from `ak auth verify-totp` or `ak totp enroll`, or a CI token now stops before sending anything, exits with code 2 (3 for `ak api`), and says how to allow it: `ak instance update <name> --insecure-http` records it in the config for an instance you already have, `ak instance add --insecure-http` for a new one (`--allow-insecure-http` also works), and `AK_ALLOW_INSECURE_HTTP=1` allows it for one command. `--insecure-http=false` takes it back. Instances on `localhost`, `127.0.0.0/8` or `::1` are always allowed, and https is unaffected. Commands that answer the same whoever asks, such as `ak system healthz`, go without the login rather than failing. `ak instance info` and `--format json` of `ak instance list` show the setting, and `ak doctor` says when an instance is on plain HTTP: a warning when credentials are allowed to go, and a failure when you're logged in and they aren't. **If you use an instance on plain HTTP across a network, run `ak instance update <name> --insecure-http` once after upgrading** (#335).

## [1.12.0] - 2026-11-19

This release is built for API 1.12.1 and supports servers on 1.12 and 1.11. It
has commands for what 1.12 added, and drops servers on 1.10.

### Before you upgrade

These can change what you see, or break a script, coming from 1.11:

- **Servers on 1.10 are no longer supported.** A 1.12.x CLI supports servers on 1.12 and 1.11, and `ak doctor` warns about any other. The checks that refused a flag or command on a 1.10 server are gone, so on 1.10 a command goes ahead and the server answers as it does. Keep a 1.11.x CLI for a 1.10 server.
- **The biggest deletes ask first.** `ak lifecycle execute` and `execute-all`, `ak admin storage-gc run` unless it's `--dry-run`, and `ak admin cleanup` ask for confirmation, and say what they would delete. So do `ak lifecycle update --all-repos true`, `ak lifecycle create --all-repos` unless it's `--disabled`, `ak pkg helm delete` and `ak instance remove`. With `--no-input` and no `--yes` they fail with exit code 2 and send nothing, so scripts that run these have to add `--yes` or `-y` (#282).
- **A bare `ak auth login` at a terminal signs in through the browser** when the server offers device sign-in (1.12 with `DEVICE_AUTH_ENABLED=true`). It prints a code, opens the browser (on Windows too) and waits for the approval, rather than asking for a username and password. The session asks for every scope the device grant gives a non-admin: `read:artifacts`, `write:artifacts`, `read:repositories`, `write:repositories` and `read:users`, so pushing works. It never has `*`, `admin` or the admin-only scopes, so deleting, promoting and `ak admin` need a password login or an API token, and a refusal for scope says so. Pass `--password` for the old username and password prompt, or `--token` for an API token. Without a terminal, with `--no-input`, or on a 1.11 server or one with device sign-in off, `ak auth login` asks for a password or a token as before, and it falls back to that prompt with a note when the server can't start a browser sign-in. `--oidc-device` is now `--device`, and the old name still works. `--device` with no `--scope` still asks only for `read:artifacts`, and `--scope` narrows either and implies `--device` (#174).
- **`ak admin settings update` refuses what the server would drop.** An unknown field, a `null`, or a change to a read-only field (`max_upload_size_bytes`, the storage fields, and `allow_anonymous_download`, which 1.12 no longer has) now fails with exit code 2 and sends nothing, where the server answered `200` and changed nothing. A script that sends the whole settings body back still works, since the values `ak admin settings show` prints match. Its table output now names each change (#301).
- **`ak admin settings show` has no Allow Anonymous Download line.** 1.12 doesn't send the setting, and it was never enforced; anonymous access is `ak admin settings system update --guest-access`. JSON and YAML still print the server's body as sent (#319).
- **`ak repo delete --wait` exits 0 when a deletion job ends `completed_with_errors`.** The repository is gone, and the objects left in storage are retried by storage garbage collection, so `ak` prints a one-line warning on stderr rather than waiting until `--wait-timeout` and failing (#300).

### Added

- The 1.12 admin and operations commands (#315). `ak admin config export [--repositories a,b] [-o file]` writes the instance's repositories and their settings as one JSON document, as the server sent it, with each credential a `secret_ref` placeholder. `ak admin config plan <file>` says what an apply would create and update, and exits 7 when the document can't be applied as it is, such as for a missing secret. `ak admin config apply <file>` plans first, says what it will change and asks; `--yes` skips the question. Both take `--secrets-file` for the placeholders' values and `--prune`, which also deletes the repositories the document doesn't name: the prompt lists them, and servers up to 1.12.1 refuse it. `ak admin trash purge <id>` deletes a soft-deleted artifact for good and frees its path, and asks first. `ak admin repo backfill-debian <key>` registers a migrated Debian repository's packages from its own storage, with `--dry-run`, `--limit` and `--after`, and asks unless it's a dry run. `ak system quota` shows the storage and transfer quotas and the upload limit. `ak admin instance proxy patch` relays a PATCH. New flags: `--downloader all|anonymous|authenticated` on `ak admin downloads list|by-ip|by-user`, `--hidden-nav-items`, `--no-hidden-nav-items` and `--upstream-jobs-paused` on `ak admin settings system update` (which now shows both settings), `--token-ttl-secs` on `ak admin ci-oidc create|update`, and `--repository-key` on `ak catalog versions`. On a 1.11 server the new commands say they need 1.12, and the new flags are refused before anything is sent, where the server would ignore them or refuse the whole request.
- Every request `ak` sends carries `User-Agent: ak/<version> (<os>; <arch>)`, such as `ak/1.12.0 (linux; x86_64)`, so a server's download records and access logs can tell `ak` apart from other clients. It sent none before (#293).
- The 1.12 security surface. `ak scan finding ack` takes `--scope all_repositories`, `--expires-at` and `--repository-id`, and `scan finding revoke` takes `--repository-id`; `ak scan ack list` and `scan ack revoke` list and revoke the decisions themselves. `scan policy create` and `update` take `--block-uncataloged`, `scan security uncataloged-policy set` sets a repository's uncataloged policy and needs `--yes`, and `scan security update` and `age-gate set` take `--instance-locked` (`--instance-locked=false` hands the policy back). New views: `scan coverage artifacts`, `scan proxy-blocked`, `admin security findings`, `admin security scan-queue` and `admin holds policy-blocks`, and `scan show --artifact-id` lists one copy of a reused scan. `admin holds quarantine` filters by `--hold-source`. `ak age-gate repo-reviews list`, `show`, `approve`, `reject` and `reopen` work a repository's own review queue as its administrator; approve and reject need `--yes`. `quarantine hold` and `reject` take `--expected-digest`, and `quality-gate create` and `update` and `promotion rule create` and `update` take `--accepted-grade-status`. Tables show grade status, coverage, proxy blocks, instance locks, the uncataloged policy and the accepted grade status. Each of these needs a 1.12 server: a flag is refused on 1.11 before anything changes, and a new command says it needs 1.12 (#314).
- `ak pkg proto call` sends the three Buf registry RPCs new in 1.12: `upload-v1` and `download-v1` (the `buf.registry.module.v1` Upload and Download that `buf` uses by default) and `get-owners`. On a 1.11 server they say the server is too old rather than reporting a missing module. The coverage gate now counts `ak agent plugins` against the Agent Plugins wire routes it uses, and excludes, with reasons, the Buf catch-all route, the token-in-URL Agent Plugins routes and `/.well-known/terraform.json` (#318).
- The 1.12 identity commands. `ak sso oidc groups create <provider> <name>` creates the group an OIDC group claim maps to before anyone from it signs in. `ak group members list <group>` lists a group's members a page at a time (`--limit`, `--offset`). `ak service-account token scope-analysis <account> <token>` shows which members of virtual repositories a token can't reach, and why. `ak service-account token create --token` (or `--token-stdin`) uses a token you chose, so it can live in an external store, and `ak service-account preview-selector --service-account-id` also shows what that account couldn't reach. `ak sign key trust-attestation challenge`, `verify` and `show` link a signing key to an external OpenPGP issuer key: sign the challenge payload with the issuer key and send the detached signature. Each needs a 1.12 server and says so on a 1.11 one, and the new flags are refused there before anything is sent (#316).
- The 1.12 repository settings. `ak repo create` takes `--quarantine-enabled`, `--quarantine-duration-minutes`, `--virtual-metadata-partial`, `--upstream-mode` and `--egress-proxy-mode` (with `--egress-proxy-url`, `--egress-proxy-url-stdin` and `--egress-no-proxy`), which a 1.12 server stores before any job picks the new repository up, and `--release-repository-key`, which it sets in an update right after the create because the server refuses it on create. `ak repo create` and `ak repo update` take `--repodata-mode` and `--virtual-member-fallback`. New commands: `ak repo proxy-cache-cap show|set|clear`, `ak repo on-upstream-not-found show|set`, `ak repo stale-if-error-grace show|set`, `ak repo upstream-mode show|set`, `ak repo cache seed start|status` (with `--wait`, which fails if a path couldn't be fetched) and `ak repo rpm repodata rebuild [--root] [--wait]`. `ak artifact delete --permanent` also purges the artifact from the trash, so its path can be uploaded again at once. All of these need a 1.12 server: on 1.11 a flag is refused before anything changes, and a command says it needs 1.12 rather than that the repository wasn't found (#313).
- `ak mcp` manages MCP Registry repositories (format `mcp`), new in 1.12. `ak mcp namespace-proof list`, `create`, `show`, `verify` and `delete` record and check that a domain's owner controls a namespace. `ak mcp catalog list`, `show`, `approve`, `block`, `reopen`, `request-approval`, `bulk-approve`, `bulk-block`, `bulk-decide` and `pin` work a Remote registry's catalog; `ak mcp sync start` and `status` and `ak mcp seed start` and `status` run its sync and seed jobs, and `--wait` follows them and fails if the pass recorded an error or a version wasn't pinned. `ak mcp health` shows a server version's packages, gates and lint, and `ak mcp pending` counts the approval queue across registries. Approvals, blocks, pins, seeds, bulk decisions and deleting a proof need `--yes`. `ak mcp catalog reopen` accepts `--yes` and ignores it, so a script can pass it to every decision. `ak repo create` and `update` take `--mcp-package-policy`, `--mcp-package-repo TYPE=KEY` and `--mcp-namespace-allow`. On a 1.11 server each says it needs 1.12. Publishing MCP servers stays with `mcp-publisher`, so the coverage gate excludes the registry's own `/mcp/<repo>/v0.1` writes with that reason, and the introspection worker's queue routes. An administrator's purge of a soft-deleted version, status change, edit and probe request are on those wire routes, and are reachable through `ak api` until `ak mcp` has commands for them (#317, #329).

### Changed

- Regenerated the SDK from the API 1.12.1 spec, the first published 1.12 (there is no 1.12.0 spec), adding the 64 operations and the fields new since 1.11.11. `ROUTES.json` is read from backend 1.12.1, and the fields 1.12.1 requires but 1.11 servers don't send are generated as optional, so a 1.11 server still works (#294, #302, #308).
- `ak` is now 1.12.0. Commands still send what they sent before: the new 1.12 request fields go out unset until their flags arrive (#319).
- Updated the prompt and progress libraries together: `indicatif` 0.18, `console` 0.16 and `dialoguer` 0.12. `indicatif` 0.18 drops the unmaintained `number_prefix` (RUSTSEC-2025-0119), and with one `console` in the build, `--color never` and `NO_COLOR` keep reaching every prompt, spinner and progress bar. The unused `cliclack` dependency is gone (#161).

### Removed

- Support for servers on 1.10. The checks that refused a flag or command on a 1.10 server, and asked `/health` for the version first, are gone, so those commands make one request fewer (#319).

### Fixed

- A staging repository can be set up for a curation sync on 1.12, which syncs only a staging repository with curation enabled and a source and refused every other with `409 Conflict`. `ak repo create` and `ak repo update` take `--curation-source <remote-key>` (`""` removes it on update), and `ak repo create` now takes `--curation-enabled` and `--curation-default-action`, which it sets in an update right after the create because the server refuses them on create. `--curation-default-action` takes `allow` or `review`, the two values the server accepts. `--curation-source` needs a 1.12 server and is refused on 1.11 before anything changes (#310).
- `ak admin settings update` works on 1.12 and 1.11 again, and never reports a change the server didn't make. On 1.12 it sends only the fields that change. A 1.11 server takes nothing less than the whole settings body, so on 1.11 `ak` reads the settings in force, applies the change and sends them all back: an update to one field no longer fails there with `422`. `--json` takes `retention_days`, `audit_retention_days`, `backup_retention_count` and `edge_stale_threshold_minutes`. An unknown field is refused, with its name, before anything is sent, where the server would drop it and answer `200`. So is a change to a read-only field the server reports, with the reason: `max_upload_size_bytes` is the server's `MAX_UPLOAD_SIZE`, the storage fields are its environment, and `allow_anonymous_download` was never enforced and is gone in 1.12 (anonymous access is `ak admin settings system update --guest-access`). A `null` is refused too, where 1.12 would read it as no change and 1.11 would fail. The body `ak admin settings show` prints can be sent back as it is, and a read-only number matches by value, so `5.0` is the `5` the server reports. `ak` tells 1.11 from 1.12 by the server's version, and only by the settings body when the version can't be read. The table output names each change, old and new value (#301).
- `ak repo delete --wait` stops at a deletion job that ends `completed_with_errors`, where it waited until `--wait-timeout` and then said the job was still running. The repository is deleted, but some of its stored objects weren't and storage garbage collection retries them, so `ak` exits 0 and prints a one-line warning with the number of objects left and the server's summary. With `--format quiet` the warning, still on stderr, leaves out the summary (#300).
- `ak repo delete --wait` follows the deletion job through the SDK's typed `GET /api/v1/repository-deletions/{id}`, rather than a hand-built request, and the coverage registry now lists that route under `repo delete` (#182).
- `ak sso providers --public` works without being logged in. The public provider list doesn't need credentials, but the command refused to run without them (#311).
- The SDK generator and the route walker work on API 1.12.1. Generation no longer panics on an operation that answers both with a body and without one, or emits code that doesn't compile for an optional nullable header. The walker reads a handler's child modules, routes built in a `for` loop over a list of strings, and constants inside `format!`, so `ROUTES.json` now has the MCP registry routes under `/mcp` (and the real Alpine signing-key path); a loop it can't evaluate is an error rather than a shorter table. `/mcp` and `/agentplugins` count as package-format wire routes in the coverage gate. A route path built from a constant the walker can't find, which left `{NAME}` in the path as a fake parameter, and a `for` loop it can't evaluate whose body only sets a fallback, are errors too, and a `let` inside a loop body no longer outlives the loop (#312).

## [1.11.0] - 2026-11-15

The CLI minor version now tracks the server API minor it's generated from. This
release is built for API 1.11.11 and supports servers on 1.11 and 1.10.

### Before you upgrade

These can change what you see, or break a script, coming from 1.2:

- **`--no-input` no longer means yes.** `--no-input` and `AK_NO_INPUT` mean never prompt, and `--yes` is the only consent. A destructive or security-decision command run without `--yes` now fails with exit code 2 and sends nothing. That's every command that asks for confirmation, such as `ak repo delete`, `artifact delete`, `quarantine release`, `release-proxy`, `reject` and `hold`, `curation approve` and `block`, `sign key revoke` and `rotate`, and `import job delete` and `source delete`. Scripts that ran these with only `--no-input` have to add `--yes` or `-y`. On every other command, `--no-input` still just turns prompts off. `ak setup` and `ak migrate` keep their own rule: they go ahead with `--no-input`, since they write configuration or copy rather than delete.
- **A prompt with no terminal exits 2**, not 1, as a usage error.
- **`ak admin backup restore` has `--yes`.** It asked for confirmation with no way to answer it but `--no-input`, so a script that restores has to pass `--yes` now.
- **Version numbers and supported servers.** The first two numbers of the `ak` version tell you the server version; the last is the CLI's own and doesn't match the server's patch number. New commands may ship in CLI patch releases (1.11.x). A 1.11.x CLI supports servers on 1.10 and 1.11. Other servers aren't tested, and `ak doctor` warns about them.
- **Snap is gone.** The Snap package never published. Use the installer, Homebrew, the `.deb`/`.rpm` packages or the static binaries (#148).
- **Linux binaries are static musl builds**, and so are the `.deb`/`.rpm` packages that wrap them. They no longer need any particular glibc, but they also don't use glibc's NSS: names resolve through `/etc/hosts` and the DNS servers in `/etc/resolv.conf` only. A hostname that only an LDAP or `systemd-resolved` NSS plugin can resolve won't work (#178).
- **JSON and YAML changed on some commands.** `auth whoami`, `auth token list`, `repo`, `artifact`, `lifecycle`, `webhook`, `curation`, `scan`, `sbom`, `sign` and `quarantine` commands (the full list is under Changed) print the server's response as sent. Lists are `{"items": [...], "pagination": {...}}` rather than a bare array, and fields use the API's names: `repo_type` rather than `type`, `is_public` rather than `public`, `is_admin` rather than `admin`. Scripts that read this output need updating. Table output is unchanged.
- **JSON and YAML changed on the rest of the commands that read from the server.** `dt`, `import`, `analytics`, `monitoring`, `service-account`, `repo-token`, `label`, `email-subscriptions`, `sso list`, `system config`, `system health`, `totp enroll setup` and `license policy delete` now print the server's response too. Table output is unchanged. What a script could notice:
  - Fields use the API's names. In `dt`, findings nest under `component` and `vulnerability` rather than flat `vulnId`, `severity` and `component_version`, a violation's policy is under `policyCondition`, `last_bom_import` is `lastBomImport`, and `is_internal`, `conditions`, `include_children` and `violation_state` are `isInternal`, `policyConditions`, `includeChildren` and `violationState`.
  - `monitoring health` and `monitoring ready` nest each check under `checks`, as `{"status": ...}` rather than a string, and `monitoring health` no longer has `commit`, `dirty` or a flat `db_pool` unless the server sends them.
  - `service-account list`, `service-account token list`, `repo-token list`, `label repo list` and `label artifact list` are `{"items": [...]}` rather than a bare array, `email-subscriptions list` is `{"subscriptions": [...]}`, and `service-account preview-selector` is `{"matched_repositories": [...], "total": n}`.
  - `sso list` is three requests, so it prints `{"ldap": [...], "oidc": [...], "saml": [...]}` with each list as the server sent it, rather than a flat array with `type`, `enabled` and `url`. A type the server wouldn't list is `null`.
  - `label repo add`, `label artifact add`, `label repo set` and `label artifact set` print the label the server stored, not a `status` of `added` or `set`, and `profile update` prints the updated user, not `{"status": "updated"}`. `license policy delete` prints the server's `{"deleted": true}`.
  - An empty list prints the server's body rather than nothing on stdout.
  - Commands that printed nothing on stdout now print the response: `service-account create` and `update`, and `import job pause`, `resume` and `cancel` and `import assess run`. With `--format quiet`, those `import` commands now print the job ID.
  - `service-account token create` and `repo-token create` print the whole response, which holds the new token, as they did. `auth refresh`, `totp enroll complete` and the login commands still leave out the session tokens the server returns, and `monitoring metrics` still wraps Prometheus text in `{"metrics": ...}`.
- **`ak lifecycle create` needs `--repo` or `--all-repos`, and fails with neither**, so scripts that pass neither have to add one. A policy is enabled as soon as it's created, and one made with `--all-repos` deletes artifacts across every repository when it runs.
- **`ak setup` creates a token.** When you're logged in with a session and agree to the write (`--no-input` counts as agreeing), it creates an API token named `ak-setup-<tool>-<repo>` that lasts 90 days, rather than writing your 30-minute login token. Each re-run adds another token and doesn't replace the last. See them with `ak auth token list` and revoke old ones with `ak auth revoke-token <id>`.
- **Secrets piped with `--no-input` need `--<flag>-stdin`.** With `--no-input` or `AK_NO_INPUT`, a secret you didn't give is no longer read from stdin, so `echo "$S" | ak --no-input webhook create ...` now gets no secret. Use `--secret-stdin`.
- **Device login needs backend 1.12.0**, which isn't released yet. On an older server, `ak auth login --oidc-device` says so and stops. `ak auth login` itself still asks for a password or takes `--token`.
- **Security decisions ask first.** `ak curation approve`, `block`, `bulk-approve`, `bulk-block`, `re-evaluate` and `version publish` now ask for confirmation. With no terminal, pass `--yes`.
- **`ak scan security update` changes only what you pass.** It used to send `false` for each flag you left out, and `HIGH` for the threshold, so setting one option turned scanning and blocking off. If a script relies on that, pass the settings it wants. With no settings it's now an error.
- **Finding decisions ask first.** `ak scan finding ack`, `revoke` and the new `ingest` ask for confirmation. With no terminal, pass `--yes`.
- **More security decisions ask first.** `ak quarantine hold`, `release` and `reject`, `ak sign key revoke` and `rotate`, and `ak sbom cve update-status` and `update-status-by-artifact-cve` now ask for confirmation. With no terminal, pass `--yes`.
- **`ak sign config update` changes only what you pass, and can turn things off.** A flag on its own still means true, and `--require-signatures false` now works. With no settings it's now an error.
- **`ak setup` can exit 1 where it used to pass.** It leaves a Maven `settings.xml` or `NuGet.Config` that it didn't write alone, prints what to add and exits 1; `--replace` replaces the file and keeps a backup. It also exits 1 and writes nothing if it can't create its API token, which includes a server whose token policy allows less than 90 days, the default. Pass a `--token-days` the policy allows, or put an API token in `AK_TOKEN`.
- **More commands fail when the work failed.** `ak promotion promote` and `bulk-promote` when a policy blocks a promotion, and commands where the server answers 2xx and reports a failure in its response, such as `admin backup execute`, `lifecycle execute` and `webhook test` (the full list is under Fixed). They exited 0 before, so a script that relied on that will now stop. They exit 7, like any failure a 2xx reports.
- **Exit codes mean something now.** Every failure used to exit 1. It's now 1 for anything generic, 2 for usage and validation, 3 for network and TLS, 4 for auth (401, 403), 5 for not found, 6 for any other server error or a server too old for the command, and 7 when a 2xx response says it failed or a check didn't pass, which includes `quality-gate check`, `license check`, `scan` finding critical or high issues, `bundle validate` and `import` connection tests. A script that tests for non-zero is fine, and one that tests for `$? -eq 1` has to change. `ak api` keeps its own table (`ak api --help`), and `ak setup` still exits 1 when it leaves a file alone or can't create its token.
- **`ak promotion bulk-promote` JSON changed.** It's the server's `{"total", "promoted", "failed", "results"}`, not a bare list, and each result has its `policy_violations`.
- **Error messages say what kind of failure it was.** A 401 reads `Not authenticated` and says to run `ak auth login`, a 403 reads `Permission denied`, a 404 reads `Not found`, a failed connection reads `Network error` with the `ak doctor` hint, and something you typed reads as itself rather than `Configuration error`. A script that matches `Server error` or `Configuration error` on stderr needs to change, and the diagnostic codes `ak::forbidden`, `ak::not_found`, `ak::usage`, `ak::local` and `ak::unsupported_server` are new.
- **`-o -` writes to stdout.** On `ak artifact pull` and `ak sbom export`, `proxy` and `environment`, and `ak pkg oci manifest get` and `blob get`, it used to create a file named `-`. Give `-o ./-` for a file with that name. Everything but the bytes goes to stderr, so `ak artifact pull repo x.tgz -o - | tar tzf -` works.
- **A closed pipe is a normal exit.** `ak completion bash | head -1` panicked with exit 101, and `ak repo list | head -1` could. They now exit 0.
- **One name for each command.** `ak artifact show` takes `<repo> <path>` too and is the name for `artifact info`; `ak admin stats` for `admin metrics`; `ak monitoring health` for `system health` and `system info`, which now prints its `-q` status there; `ak auth whoami` for `profile show`, and it prints your ID with `-q` and shows it in the table; `ak auth token revoke` for `auth revoke-token`; `ak auth token` for `profile tokens`; and `ak catalog` for `ak packages`, which was two letters from `ak pkg`. The old names still work and are hidden from help. `profile tokens` still uses its own route, and a token made with it has no scopes unless you give some.
- **`--revision`, not `--version`, on `artifact pull` and `artifact show`.** This is 1.11.0-rc.1's `--version` under a name that doesn't mean the CLI's version. It's now an error on a repository that isn't versioned, which answers any revision with its one artifact, so a script got the wrong file with no warning.
- **`--version` and `-V` are on `ak` alone.** `ak repo --version` is now a usage error, so a script that reads the version has to use `ak --version`.
- **`ak instance add` checks the URL.** A URL with no scheme, a username or password, or a query is refused, and a trailing `/api/v1` is taken off with a warning. Check any script that adds an instance with `host:port`.
- **`ak auth login <url>` adds the instance** if none has that URL, named from its host, once the login works. `--instance` and `AK_INSTANCE` also take a URL, so `AK_INSTANCE=https://... AK_TOKEN=...` works with no config file. A login stored for an instance only goes to that instance's exact URL. An empty `AK_INSTANCE` now means none rather than failing with `Instance '' not found`.
- **`ak config set output_format` and `color` now work.** They were accepted and ignored. If your config sets `output_format` to `json`, `yaml` or `quiet`, or `color`, you get that now wherever `--format` or `AK_FORMAT` doesn't say otherwise. `--color always` and `AK_COLOR=always` also beat `NO_COLOR` now, and actually turn color on.
- **JSON keeps the server's key order on a terminal**, as it already did on a pipe, instead of sorting. YAML keeps it too. `ak api` on a terminal is pretty printed with a trailing newline, like other commands; on a pipe it's still the bytes as received.
- **`ak doctor` exits 1 when a check fails**, and 0 with only warnings. It used to exit 0 whatever it found, so a script that runs it and carries on needs `|| true`. On a pipe it now prints its checks as JSON on stdout, as other commands do, and honours `--format`. With `--instance` or `AK_INSTANCE`, it checks only that instance.
- **Not being logged in is on stderr now.** Commands that also work without a login, such as `ak repo list`, say that this is the public view. Stdout and the exit code don't change.
- **`ak quarantine hold` refuses an artifact that's already held**, unless you pass `--reason`. Holding it again replaced the stored reason with the server's default. With `--reason`, it warns and shows the reason it replaces.
- **Redirects are stricter.** API requests don't follow a redirect to plain http or to another server. A redirect from `http://host:8080` to `https://host:8080` now drops your token, as other changes of port or host already did, so an instance set up over http that redirects like this needs its URL changed to https.

### Added

- `ak ls`, `ak rm`, `ak login`, `ak logout`, `ak whoami`, `ak upload` and `ak download` are shortcuts for `ak repo list` (or `ak artifact list` with a repository), `ak artifact delete`, `ak auth login`, `ak auth logout`, `ak auth whoami`, `ak artifact push` and `ak artifact pull`.
- `ak system openapi` prints the server's OpenAPI document, on a server running with `ENABLE_SWAGGER=true`. `ak system healthz`, `ready` and `swagger-ui` are hidden commands for the remaining routes that aren't in the spec.
- `ak quarantine release-proxy <repo> --path <path>` releases a held path from a remote repository's cache, which `quarantine release` can't reach because proxied content has no artifact ID. Needs a 1.11 server.
- `ak attestation policy` shows which publishers and keys the server trusts for attestations. Needs a 1.11 server.
- `ak quarantine release-proxy`, `ak sbom proxy` and `ak scan proxy list --path` and `rescan` wait a few seconds for a path the server hasn't recorded yet. A server answers a download, or the 409 for a held one, before it has recorded the path. If it's still not there they say it may still be being recorded.
- `ak sbom proxy <repo> --path <path>` shows the SBOM of a proxied artifact, and `ak sbom environment <lockfile>` makes SBOMs from a lockfile without storing anything (needs a 1.11 server). Both take `--sbom-format` and `-o`, and `environment` takes `--environment`, `--platform` and `--filename`.
- `ak sign artifact <artifact> [--yes]` signs an artifact with its repository's active key. `ak sign key create` no longer needs `--type` or `--repo`, which the API leaves optional.
- Scan commands, with every field the API has: `ak scan proxy list|rescan`, `ak scan finding ingest`, `--predicates`, `--require-signature`, `--min-staging-hours` and `--max-artifact-age-days` on `ak scan policy create` and `update`, `--proxy-scan-action` on `ak scan security update`, `ak scan run <repo>` for a whole repository and `--bypass-dedup`, `--artifact`, `--status` and `--scan-type` on `ak scan list`, and `--exact-severity`, `--source`, `--cve` and `--finding-class` on `ak scan show`.
- Curation commands, with every field the API has: `ak curation search <repo>`, `ak curation sync <repo>`, `ak curation version create <repo>`, `ak curation version publish <repo> <number>`, `ak curation rules --scope`, and `--rule-type`, `--config` and `--scope` on `ak curation create-rule` and `update-rule`. `sync` fails when the server reports that the upstream sync failed.
- `ak doctor` reports each server's version and warns when ak doesn't support it: older than the previous minor (upgrade the server) or newer than the minor ak is built for (upgrade ak).
- `ak quarantine hold <artifact-id> [--reason]` to quarantine an artifact immediately, blocking downloads until an admin releases or rejects it (#156). `--reason` is optional; the server records a default when it is omitted.
  Requires backend 1.7.0 or newer.
- `ak auth login --oidc-device` (`--device` alias) signs in with Artifact Keeper's RFC 8628 device authorization grant, for headless hosts and SSO-backed instances. Requires backend 1.12.0 or newer. The CLI prints the verification URL and user code, polls at the server's interval, honours `authorization_pending` and `slow_down`, reports `expired_token`, `access_denied` and `invalid_grant` clearly, and stores the returned access and refresh tokens through the existing credential store. `--scope` selects AK scopes (default `read:artifacts`); `--no-input` keeps the flow non-interactive and never opens a browser. Tokens are never printed (artifact-keeper#3462)
- `AK_CREDENTIAL_STORE=file` skips the OS keychain and keeps credentials in the 0600 credentials file.
- Every command that takes a repository ID also takes its key (#180): `sign`, `lifecycle`, `license`, `curation`, `quality-gate`, `promotion`, `sbom`, `scan policy`, `webhook`, `analytics repo-trend`, `peer subscription`, `service-account`, `admin ci-oidc`, and `permission` with a repository target. `quarantine` commands take `<repo-key>/<path>` as well as an artifact ID. `repo show`, `repo list`, `artifact info`, `artifact list` and `artifact search` now include `id` in JSON, and `repo show` shows it in the table.
- `ak api <METHOD> <path>` sends any HTTP request to the instance with its auth and TLS settings, so anything curl can do works here even without a first-class command: any method, repeatable `-H` and `-Q`, `--body` (JSON text, `@file`, `@-`), `--raw-body` (streamed), `--form` (multipart), `--urlencode`, `-o` (streamed), `--include`, `--head-only`, `--no-follow`, `--fail`, `--no-fail`, `--url`, `--anon` and `--max-time`. The instance's token goes only to the instance's own scheme, host and port. Run `ak api --help` for exit codes and examples.
- `ak project` manages projects and their members: `list`, `show`, `create`, `update`, `delete` and `members list|add|remove`. Every command takes a project's key or its ID.
- `ak lifecycle attach|detach <policy> <repo>` and `ak lifecycle capabilities`. `ak lifecycle create --repos a,b`, and `ak lifecycle update --repos` and `--all-repos true|false`, set what a policy applies to. These need a 1.11 server: a 1.10 server would ignore them and could leave a policy deleting across every repository, so `ak` refuses first.
- `ak webhook jwks` shows the keys that verify asymmetric signatures, with no login. `ak webhook create` takes `--signing-mode`, `--event-schema-version`, `--payload-template` and `--header`, and `webhook list` and `webhook deliveries` take `--page` and `--per-page`.
- `ak sso create` and `ak sso update` can set every field: for LDAP `--user-filter`, `--username-attribute`, `--email-attribute`, `--display-name-attribute`, `--groups-attribute`, `--group-base-dn`, `--group-filter`, `--admin-group-dn`, `--ca-certificate`, `--insecure-skip-verify`, `--priority` and `--is-enabled`; for OIDC `--admin-group`, `--scope`, `--attribute-mapping`, `--attribute-mapping-replace`, `--allow-legacy-rsa-keys`, `--map-groups-to-groups`, `--pkce-enabled` and `--is-enabled`; for SAML `--slug`, `--sp-entity-id`, `--slo-url`, `--name-id-format`, `--admin-group`, `--attribute-mapping`, `--map-groups-to-groups`, `--require-signed-assertions`, `--use-absolute-acs-url` and `--is-enabled`. `--certificate` and `--ca-certificate` take `@file`.
- `ak permission create|update --conditions` (needs a 1.11 server) and `ak permission list --principal --target`.
- `ak admin backup create --name --repos --exclude-repos --since`, `admin backup list --status --type`, `admin backup restore --target-repo --allow-unverified-archive`, `admin ci-oidc create|update --key-source --static-jwks` and `admin ci-oidc mapping create|update --group-binding-ids` (the last two need a 1.11 server).
- More flags for what the API already takes: `group show --member-limit --member-offset`; `peer list --page --per-page`; `peer tasks --region --page --per-page`; `peer register --api-key-stdin --cache-size-bytes --sync-filter`; `peer test --latency-ms --bandwidth-estimate-bps`; `peer subscription assign --replication-filter`; `approval approve|reject --skip-policy-check`; `builds create --started-at`; `packages show --repo`; `promotion rule create --disabled --min-staging-hours --max-artifact-age-days --max-cve-severity --min-health-score --allowed-licenses --require-signature`; `promotion history --artifact`; `quality-gate create` and `update --min-health-score --min-metadata-score --min-quality-score --min-security-score --enforce-on-download --enforce-on-promotion`, and `update --max-medium --description --required-checks`; `sync-policy create --precedence --filter`; `sync-policy update --precedence --enabled --repo-selector --peer-selector --artifact-filter`; `sync-policy preview --mode --description --priority --precedence --enabled`; `age-gate set --mode`; `admin cleanup --stale-uploads`; `admin plugins list --status --type`.
- `ak banner` manages system-wide maintenance banners: `list`, `show`, `create`, `update` and `delete` for admins, and `active`, which needs no login. `update` changes only what you pass, and `--no-link-url`, `--no-starts-at` and `--no-ends-at` clear a field. Needs a 1.11 server, and on 1.10 says so.
- `ak search quick|checksum|suggest|recent|trending` for the server's search routes, and `ak events tail [--count N] [--max-time SECONDS]` to follow its stream of change events.
- `ak auth login` works without a terminal: `--username` with `--password-stdin`, or `--token-stdin`. It answers a TOTP challenge, at a prompt or with `--totp-code-stdin` or `AK_TOTP_CODE`, and when the server's policy requires enrollment it walks you through it. `--print-totp-ticket` prints the one-time ticket instead, for `ak auth verify-totp` or the new `ak totp enroll setup|complete`. Sessions are stored and never printed.
- `ak auth login --sso ldap:<id>` logs in through an LDAP provider. `--sso oidc:<id>` and `--sso saml:<id>` print the identity provider's URL, and `ak auth sso-exchange` takes the code from the callback URL. An instance serving the web UI redeems that code itself and it works only once, so there use an API token or, on 1.12, `--oidc-device`. These SSO flows are tested only against a mock server.
- `ak admin users set-password`, `ak profile change-password` without a terminal, and `ak admin users create --password-stdin`. `ak admin users list` takes `--is-active`, `--is-admin` and `--is-service-account`. `ak profile access-tokens list|create|revoke` covers the route the web UI uses for tokens.
- `ak auth token create` takes `--scope` and `--repo-selector`.
- `ak totp enable`, `ak totp disable` and `ak auth verify-totp` take `--code-stdin`, `--password-stdin` and `--totp-token-stdin`. The `ak totp disable` prompt no longer echoes the code, and a secret given on the command line gets a warning.
- `ak repo create` and `ak repo update` can set every field in the 1.11 API: `--visibility`, `--project-id`, `--versioning-enabled`, `--repodata-depth`, `--custom-user-agent`, `--trusted-gpg-key`, `--curation-allow-unverified`, `--allow-public-with-upstream-credentials`, `--apt-origin`, `--apt-label`, `--apt-description`, `--apt-release-version`, `--npm-allowed-scopes`, `--npm-allowed-name-patterns`, `--npm-allow-unscoped`, `--npm-virtual-isolate-hosted-names`, `--oci-trusted-bearer-realms` and `--debian` (JSON). `create` also takes `--name`, `--allow-anonymous`, `--promotion-only`, `--quota-bytes`, `--index-upstream-url`, `--pypi-upstream-index-path`, `--format-key`, `--member`, `--storage-backend`, `--upstream-auth-type`, `--upstream-username`, `--upstream-password` and `--upstream-password-stdin`. `update` also takes `--upstream-url`, `--curation-enabled`, `--curation-default-action`, `--virtual-metadata-partial`, `--clear-project` and `--clear-trusted-gpg-key`.
- `ak repo allowlist get|set|delete` for the package allowlist of a virtual conda repository, `ak repo upstream-filter get|set|delete`, `ak repo egress-proxy get|set` and `ak repo npm-scope-policy get|set` for remote repositories, `ak repo capabilities`, `ak repo storage [--tree]` and `ak repo storage-gc`.
- `ak repo upstream-auth` takes `aws_ecr` and `aws_codeartifact` with `--aws` (JSON), `--allow-public-with-upstream-credentials` and `--password-stdin`. `ak repo list` takes `--project`.
- `ak artifact versions`, `ak artifact missing` (`--item path=sha256`, or `--from` with JSON or `sha256sum` output), `ak artifact package-analysis` and `ak artifact upload-session list|status|cancel`. `ak artifact show`, `metadata`, `stats` and `package-analysis` take `<repo-key>/<path>` as well as an ID.
- `ak artifact push` takes `--multipart`, `--version-label` and the upload session fields `--skip-if-present`, `--artifact-name`, `--artifact-version`, `--package-description`, `--package-metadata`, `--artifact-metadata`, `--artifact-metadata-format` and `--artifact-metadata-properties`. A session field makes the push chunked whatever the file's size.
- `ak artifact pull` and `ak artifact show` take `--revision` for a revision of a versioned artifact. `ak artifact list` takes `--path-prefix`, `--group-by` (with a table for grouped results), `--cursor` and `--count`. `ak artifact search` takes `--name`, `--path`, `--version`, `--min-size`, `--max-size`, `--created-after`, `--created-before`, `--sort-by`, `--sort-order`, `--page` and `--per-page`, and the query is optional.
- `ak repo delete --wait` follows a background deletion to its end, and `--wait-timeout` limits how long it waits (default 30 minutes).
- Admin observability commands, with every filter the API has: `ak admin audit list`, `ak admin downloads list|by-ip|by-user`, `ak admin blast-radius artifact|cve [--accessible-users]`, `ak admin proxy-scan-verdict show|delete`, `ak admin npm-feed status`, `ak admin holds quarantine|summary`, `ak age-gate reopen` and `ak quality-gate checks --all`. On a 1.10 server, `admin holds` and `admin npm-feed` say they need 1.11, and `admin downloads --repo` or `--source` fail rather than print an unfiltered list, because 1.10 ignores those filters.
- `ak bundle` covers offline bundles: `format`, `validate-manifest`, `jobs list|show|items`, `export` and `import`. `validate-manifest` exits 1 for an invalid manifest. The 1.11.11 server answers 501 to `export` and `import`, and the command shows that message. Needs a 1.11 server, and on 1.10 says so.
- `ak environment` stores lockfiles and searches them: `ingest`, `list`, `show`, `delete`, `advisories`, `lookup <purl>` and `advisory-transitions`. Commands take an environment's name or its ID. Needs a 1.11 server, and on 1.10 says so.
- `ak image-build` builds container images on the server and inspects pushed ones: `list`, `show`, `log`, `create`, `render`, `settings`, `base-info` and `inspect`. A spec comes from flags (`--base-image`, `--apt`, `--pip`, `--conda`, `--env`, `--label`, `--user` and more), from `--spec` as JSON, or both. `render` checks a spec and prints the Containerfile without building. `create` needs a server with a builder configured.
- Admin settings and storage commands: `ak admin settings system|token-policy|totp-policy`, `ak admin storage-scrub run|findings`, `ak admin reindex-storage`, `ak admin trash list|restore` and `ak packages backfill`. `ak admin plugins install` also takes a local JSON manifest or ZIP file as well as a git URL. Operators also have `ak admin storage ledger-backfill` and `ak admin diag memory|heap-profile`, which aren't in the help. The `diag` routes exist only on a server built with its `profiling` feature. `admin settings system`, `storage-scrub`, `reindex-storage` and `trash` need a 1.11 server, and on 1.10 they say so.
- **`ak pkg <format>` publishes packages without the format's own client.** `ak pkg npm publish`, `ak pkg pypi publish`, `ak pkg cargo publish`, `ak pkg helm publish` and `ak pkg nuget publish` build the request that format's client sends. `ak pkg npm` also has `dist-tag`, `unpublish` and `audit`, `ak pkg helm` has `delete`, and `ak pkg pypi` has `xmlrpc`.
- **`ak pkg` for system packages:** `ak pkg debian`, `rpm`, `alpine`, `pacman`, `conda`, and `incus`/`lxc` for images, with chunked uploads. `publish` waits until the server has stored the image, since it does that after answering, and fails if it couldn't. `--no-wait` returns at once. `ak pkg conda` also has `attest` and `withdraw`, and can send an API token in the URL.
- **`ak pkg` for build tools and languages:** `ak pkg maven` (with checksums and a generated POM), `ivy`, `bazel`, `go`, `gems`, `composer`, `cran`, `hex`, `pub` and `terraform`.
- **More of `ak pkg`:** `conan` (recipes, packages, removal and its token exchange), `lfs` (the batch upload and locks), `huggingface`, `swift`, `ansible`, `puppet`, `chef`, `cocoapods`, `jetbrains`, `vscode` and `proto` (a module upload, and any RPC of the Buf API).
- **`ak agent plugins` publishes and installs AI coding-agent plugins** from an Agent Plugins repository (artifact-keeper/artifact-keeper#5251). `publish` finds the plugin's manifests, checks its name and SemVer version, sets `--version` in each manifest of the upload without touching the directory, and uploads a reproducible zip with its SHA-256. `install` checks the download against the repository's index, unpacks it safely for Claude Code, Cursor, Codex or Copilot / VS Code (`--harness claude,cursor`), records it in `.ak/plugin-info.json`, and runs or prints the agent's own follow-up commands. `list --check-updates`, `update`, `uninstall`, `search` and `delete` complete the set.
- **`ak pkg oci`:** `catalog`, `tags`, `manifest get|head|put|delete`, `blob get`, which checks the digest, and `referrers`.

### Changed

- Regenerated the SDK from the API 1.11.11 spec, adding the operations and fields new since 1.4.0. 1.11.11 has the same operations and schemas as 1.11.10; only the version number differs. Two multipart operations (`POST /api/v1/plugins`, `POST /api/v1/plugins/install/zip`) remain outside the generated SDK.
- `ak lifecycle create` now requires `--repo` or the new `--all-repos`, and fails with neither, so **scripts that pass neither have to add one**. A policy is enabled as soon as it's created, so its reach is no longer implied by a missing flag. Omitting `--repo` used to mean every repository on a 1.10 server, and a dormant policy that never deleted anything on 1.11. `--all-repos` gives a policy for every repository on both. `ak lifecycle list` and `show` now show the scope. `create` fails, and deletes what it made, if the server's response doesn't show the scope that was asked for, and `update` fails if the server didn't apply it. Without that, a 1.10 server with `/health` out of reach would turn `--repos a,b` into a live policy over every repository. `--repos` with one repository works on 1.10. New `ak lifecycle create --disabled` creates a policy that doesn't run until `ak lifecycle update <id> --enabled`, and `ak lifecycle preview` works on it. An enabled policy can start deleting within about a minute, even with no `--cron-schedule`. `--disabled` needs a 1.11 server: 1.10 ignores it and would create a live policy, so it's refused there and nothing is created.
- `ak webhook rotate-secret` no longer shows a new secret, because the server no longer returns one. It shows the digest, and `--format quiet` prints the webhook ID.
- `ak quality-gate checks` now requires `--artifact`, as the API does.
- `ak scan scores`: the `UNSCANNED` column is now `OPEN`. It subtracted acknowledged findings from `total_findings`, which the server already counts as open findings only.
- `ak peer subscription list` shows each subscription's sync state, mode and last replication.
- `ak curation update-rule` changes only what you pass. An update used to turn a disabled rule back on and reset its engine, config, priority, architecture and version constraint, and it had to name the action, pattern and reason every time.
- `ak admin users role assign` warns that the role grants no repository access, since backend 1.11 deprecated the endpoint in favour of `ak permission create`.
- `ak lifecycle update` and `ak email-subscriptions subscribe` use the generated SDK instead of raw HTTP.
- `ak setup` no longer writes your 30-minute login token into permanent config files. It creates an API token named `ak-setup-<tool>-<repo>` with `read:artifacts` and `write:artifacts` that lasts 90 days (`--token-days`), and prints its ID and how to revoke it. `--session-token` keeps the old behavior with a warning. An API token in `AK_TOKEN` is used as it is. If the API token can't be created, such as when `--token-days` is outside the server's token policy, setup fails and writes nothing, rather than writing a config that starts returning 401 errors later. A backup of a replaced file never overwrites an earlier backup: the first is `<name>.bak`, then `<name>.bak.1` and so on, so a second run no longer loses what the file held before the first.
- `ak setup` no longer destroys other config. For npm, pip and Cargo it changes only its own keys in `.npmrc`, `pip.conf`, `config.toml` and `credentials.toml`, so other registries, tokens and comments stay, and it says if it replaced a value of yours such as the default registry. A Maven `settings.xml` or `NuGet.Config` that setup didn't write is left as it is: **setup exits 1** and prints what to add, and `--replace` replaces the file, keeping a backup. `setup auto` carries on with the other tools first. The Gradle init script and the yum and apt files are setup's own, so they're still replaced. If an npm, pip, Cargo or `.netrc` file can't be edited safely, setup exits 1, leaves it alone and prints what to add: a pip config pip itself couldn't read, an `index-url` in another section that would win, a legacy `~/.cargo/config` that Cargo would use instead, or a file that doesn't parse.
- `ak setup go` replaces this host's entry in `.netrc` rather than adding another. go and curl use the first entry for a host, so after a renewal they kept using the old token. Other hosts' entries and comments stay, and a backup is kept.
- `ak sbom`, `ak sign` and `ak quarantine` print the server's response for `--format json` and `yaml`, including an empty list. Commands that take an artifact in `ak sbom` also take `<repo-key>/<path>`.
- `ak sbom export --target-format` writes the converted document. It used to write the whole API response around it, which no SBOM tool could read.
- `ak scan` prints the server's response for `--format json` and `yaml`, including an empty list. `ak scan artifact` also takes `<repo-key>/<path>`, and `ak scan run` matches the path exactly rather than scanning the first artifact whose name contains it.
- `ak curation` prints the server's response for `--format json` and `yaml`, including an empty list. Bulk decisions and `re-evaluate` print the count the server sends.
- `ak artifact push` and `ak artifact copy` print the server's response for `--format json` and `yaml`. They printed nothing on stdout before.
- `ak repo members add|reorder`, `routing-rules`, `cache`, `pypi-tracks`, `tree`, `upstream-auth` and `test-upstream` print the server's response for `--format json` and `yaml`, including an empty list. `upstream-auth`, `test-upstream` and `routing-rules delete` use raw HTTP for this, because the spec gives those routes no response body and the SDK drops it.
- For `--format json` and `yaml`, these commands now print the response body as the server sent it, including fields this version of the CLI does not know: `auth whoami`, `auth token list`, `repo list|show|create|update|members list`, `artifact list|info|show|metadata|stats|search`, `lifecycle list|show|create|update`, `webhook list|show|create`. **This changes their JSON shape**: lists are `{"items": [...], "pagination": {...}}` rather than a bare array, and fields use the API names (`repo_type` rather than `type`, `is_public` rather than `public`, `is_admin` rather than `admin`). `size` and `storage_used` strings and `whoami`'s `instance` and `url` are gone from JSON, and an empty list prints the body rather than nothing. `admin`, `quality-gate`, `age-gate` and `packages` now do the same, so their JSON uses API field names (`is_enabled` rather than `enabled`, `size_bytes` with no `size` string), and `admin backup restore`, `admin plugins install`, `admin plugins install-zip` and `admin users reset-password` now print their response in JSON rather than nothing on stdout. Other commands keep their shape for now and move as their workstreams land. Table output is unchanged.
- `ak sso show|create|update|test|providers`, `ak permission list|show|create|update`, `ak lifecycle preview|execute|execute-all` and `ak webhook test|rotate-secret|deliveries|redeliver` print the server's response for `--format json` and `yaml`, including an empty list. `ak sso list` combines three responses, so it stays as it was, except that it now prints an empty list too.
- `ak auth token create`, `auth download-ticket`, `auth ci-exchange`, `auth setup-status`, `ak profile show|whoami`, `ak profile tokens list|create` and `ak totp setup|enable|status` print the server's response for `--format json` and `yaml`. `ak profile tokens list` now prints an empty list there too. `ak auth refresh` and the logins don't print it: it holds the session's tokens.
- `ak group`, `peer`, `approval`, `builds`, `promotion`, `sync-policy` and `license` commands print the server's response for `--format json` and `yaml`, including an empty list. `builds create|update` and `approval approve|reject` printed nothing on stdout before, and `ak promotion history --artifact` warns that servers up to at least 1.11.11 ignore the filter and applies it to the page it gets.

### Fixed

- `AK_NO_INPUT=1`, which the README tells CI users to set, made every command exit 2. It takes `1`, `true` or `yes`, and `0`, `false`, `no` or an empty value for off. Any other value is an error.
- `-y` works wherever `--yes` does.
- `ak artifact push a b c --multipart --path d` puts the files at `d/a`, `d/b` and `d/c`, as a push without `--multipart` does. All three were sent to `d`, so a real server took the first and refused the rest with 409.
- `ak scan security update --proxy-scan-action fail_closed` and `fail_open` work on a 1.10 server, which stores them. Only `record_only` is refused there, because 1.10 stores `fail_open` in its place, and the command fails if the server stored anything but what was asked.
- `ak auth token create --repo-selector` works on 1.10.2, which honours it. It's refused below that, because 1.10.1 ignores it and makes a token with all of your access.
- Commands exit 7 when the server answers 2xx and its response says the work failed. They printed the failure, or "complete", and exited 0, so a CI script saw success. This covers `admin backup execute` and `restore`, `lifecycle execute`, `execute-all` and `preview`, `admin storage-gc`, `repo storage-gc`, `admin storage-scrub`, `admin reindex-storage`, `webhook test` and `redeliver`, `sso test`, `admin smtp-test` and `packages backfill`. The response still prints first. `curation sync` no longer prints "Synced" before failing, and `curation bulk-approve` and `bulk-block` report the number the server changed, and exit 1 if it's fewer than asked.
- `ak auth verify-totp`, `sso-exchange` and LDAP login fail if the server answers with an empty token. They stored it and said "Logged in", and every later command got a 401.
- A flag that needs a newer server warns on stderr when the server's version can't be read, because then nothing has checked it.
- `ak admin backup restore --artifacts` no longer restores the database too, and `--database` no longer restores artifacts too. The server defaults a field it isn't sent to true. With either flag, both are now sent. With neither, the server's default still restores both.
- `ak promotion promote` and `bulk-promote` exit 1 with the policy's reason when a promotion is blocked. The server answers 200 for these, so they exited 0 and a CI script saw success, including `--format quiet`, which printed nothing. For `--format json` and `yaml` both print the server's response on stdout, as received, so `bulk-promote` JSON is now `{"total", "promoted", "failed", "results"}` rather than a bare list, with each result's `policy_violations`.
- `ak admin plugins list` and `show` no longer fail on a server with a plugin that has no config schema. The server sends null there although the API spec doesn't allow it.
- `ak auth login` no longer stores an empty token and reports success when the server requires TOTP enrollment.
- Virtual repositories show the size of their members in `ak repo list`, `ak repo show` and the TUI, rather than 0 (#181).
- The `ak lifecycle create` help names the right config key for `size_quota_bytes`: `quota_bytes`.
- `ak admin plugins install-local` explains that the server doesn't implement it and points to `install-zip`.
- `ak artifact push` now sends a detected `Content-Type` instead of always using `application/octet-stream`, so the server stores a meaningful `content_type` for each artifact. The type is guessed from the file extension via `mime_guess`, with overrides for extensions its database gets wrong (for example `.rpm` is `application/x-rpm` and `.deb` is `application/vnd.debian.binary-package`) and an `application/octet-stream` fallback for unknown types. A new `--content-type` flag sets the type explicitly. Applies to both the single-PUT and chunked-upload paths. This changes only the stored `content_type`, not how the server classifies or indexes packages (#185)
- Linux release binaries (and the `.deb`/`.rpm` packages that wrap them) are now fully static musl builds, so they run on any Linux distribution regardless of its glibc version: Debian 12, Ubuntu 22.04, RHEL/Alma/Rocky 8 and 9, Amazon Linux 2023, Alpine and distroless images. They were previously built on `ubuntu-latest` and required glibc 2.39. CI now fails if a dependency breaks static linking (#178)
- `ak admin storage-gc run` now always sends `dry_run` explicitly, so a live run posts `{"dry_run": false}` instead of an empty body. Companion to artifact-keeper#3619, which makes `dry_run` required on the storage-GC endpoint and rejects unknown fields (422)
- `ak setup` writes working URLs (#155). Package-manager endpoints are mounted at the server root, not under `/api/v1`. NuGet uses `/nuget/<repo>/v3/index.json`, apt uses `/debian/<repo>/`, and Cargo uses the sparse protocol. It no longer forces https on http instances, and `setup docker` keeps the port. For http instances it adds the setting each client needs (`allowInsecureProtocol`, `allowInsecureConnections`, `trusted-host`, a protocol on the apt `machine` line). `setup go` now says the go command will not send credentials over plain HTTP. `setup go` no longer suggests the nonexistent `GONOSUMCHECK`.
- Failed commands now show the status and the server's own message, such as `409 Conflict: Artifact is quarantined and pending security review`, instead of response headers or a debug dump of the response. The SDK has its own error type for this, and it holds no headers.
- `ak lifecycle create --repo` no longer creates a policy for every repository on a 1.10 server. It sent only `repository_ids`, which 1.10 ignores. If you created policies with `--repo` against 1.10 using a build of this release, check their scope with `ak lifecycle list`.
- `ak artifact show` fetches the exact path. It used to search and take the first match, so `a.bin` could show `dir/a.bin.old`.
- `ak doctor` no longer reports false problems: the repo count uses your credentials when it has them (it read "0 repos" on a private instance) and says "public" when it does not, a login token shows the minutes left rather than warning "expires in 0 days", and a package manager config that points at the instance but not at its real route (like one from an older `ak setup`) is a warning rather than "configured". It also recognises a pip config with credentials in its URL.
- A prompt with no terminal now says what to pass, rather than failing with `IO error: not a terminal`. It goes by the error's type, so a server message containing those words is shown as it is.
- With `--no-input` or `AK_NO_INPUT`, a secret that was not given (such as `ak webhook create` without `--secret`) no longer waits on an open stdin. To pipe a secret with `--no-input`, use the command's `--<flag>-stdin`.
- `ak import source list`, `import job list` and `import job items` work against 1.11 and 1.10. The server wraps these lists in `{"items": [...]}` while the spec declares an array (artifact-keeper-api#46), so the SDK could not parse them. In JSON and YAML they print the body as received.
- `ak artifact copy <repo>/<path> <repo>/<other-path>` works. It sent the whole destination as the target repository, which got a 404. A destination with a different path now goes through a download and an upload, keeping the content type, because the server's promotion keeps the path.
- `ak artifact copy` finds the source by its exact path, rather than by search, where `a.bin` could copy `dir/a.bin.old`. It reports a promotion a policy refused as a failure, which it used to report as copied. Cross-instance copies keep the content type and honour `--instance`.
- `ak artifact pull` and cross-instance `copy` no longer stop at 30 seconds on a large artifact.
- `ak artifact push` resumes a session only for the same repository and path, and starts again if the session was cancelled or is gone, rather than failing.
- On a server before 1.11, `ak repo create`, `repo update` and `repo upstream-auth` refuse the flags it would accept and silently drop, before changing anything: `--visibility`, `--allow-public-with-upstream-credentials`, `--repodata-depth`, `--npm-virtual-isolate-hosted-names`, `--oci-trusted-bearer-realms`, and for `update` also `--upstream-url`, `--virtual-metadata-partial` and `--clear-project`. `ak artifact push --skip-if-present` does the same. `repo capabilities`, `repo allowlist`, `repo upstream-filter`, `artifact missing` and `artifact package-analysis` say they need 1.11, rather than repeating that server's `Repository not found`.
- `ak repo create --repo-type proxy` and `ak repo list --repo-type proxy` work. The API's word is `remote` and it rejected `proxy`, so `ak` now sends `remote` (#154).
- `ak repo delete` accepts the `202 Accepted` and job that backend 1.12 answers with, where it used to report failure on a delete the server had accepted. It prints the job ID, and `--format quiet` prints only that (#182).
- `ak repo create` no longer sends `is_public: false` when `--public` isn't given.
- **`ak auth login --sso oidc:<id>` and `saml:<id>` can finish the sign-in against Artifact Keeper 1.12**, which binds an OIDC or SAML browser sign-in to the client that started it (artifact-keeper/artifact-keeper#5486). The browser's callback was refused, since the CLI and not the browser had started the sign-in. The CLI now asks for the server's command-line mode (`client=cli`): the browser ends on a page showing the code, and `ak auth login` or `ak auth sso-exchange` sends it with the cookie the login set. Between `ak auth login --no-input` and `ak auth sso-exchange`, that cookie is kept in `sso-pending.json` in the config directory (owner-only, for 10 minutes, removed once the exchange works). Servers before 1.12 set no cookie, and sign-in works there as before.

### Removed

- `ak auth switch`, which only printed that it wasn't implemented. Log in with `ak auth login` to change accounts.
- The Snap package. It never published: the store blocks classic confinement and the build got a bad version. Use the installer, Homebrew, the `.deb`/`.rpm` packages or the static binaries (#148)

### Release process

- `install.sh` takes `--version <tag>` and `--install-dir <dir>`.
- A tag now runs the tests, the SDK drift check and the E2E tests before anything builds, and it must match `Cargo.toml` and the changelog. Every release starts as a prerelease, and only becomes the latest after its published files pass: `install.sh`, the binary on Alpine, Ubuntu 22.04 and Debian 12, `cosign verify-blob`, the `.deb` on Ubuntu 22.04, the `.rpm` on Rocky Linux 9, and Homebrew on macOS. If any of those fails it stays a prerelease and an issue is opened.
- The Homebrew tap moves only after a release passes Linux verification, so one that fails it never reaches brew users. The macOS and brew check installs from the tap, so it still runs after the tap moves. If it fails, the release stays a prerelease, and the failure issue says to revert the formula if the release is broken. An rc tag never touches the tap.

### Security

- Updated `reqwest` to 0.13.5, which also drops `Authorization` when a redirect changes scheme on the same host and port. It still sends the header to another host once that host redirects to itself, so `ak` keeps its own redirect policy.
- `ak` no longer follows a redirect that could expose a credential. API requests stay on the instance's server, and don't go from https to plain http, whatever the redirect's status, because a redirect can resend the request body, which can be a password or a client secret. Before this, the token went unencrypted on a redirect from https to plain http on the same host and port, and went to another host once that host redirected to itself, and a PUT such as `repo upstream-auth` resent its secret on a 302. Only downloads (`artifact pull`, `migrate` reading its source) can follow a redirect to another host or to plain http, as presigned storage needs, and they don't send the token there. A refused redirect says why.
- Updated `quinn-proto` to 0.11.19 (RUSTSEC-2026-0338/0340, RUSTSEC-2026-0339/0341/0342). `ak` doesn't compile `quinn-proto`, so it was never affected: this only clears `cargo audit` on `Cargo.lock`
- Updated `rustls` to 0.23.46 (RUSTSEC-2026-0285 handshake messages accepted across encryption levels, RUSTSEC-2026-0346 TLS secrets in `Debug` output, RUSTSEC-2026-0348 pre-authentication allocation, RUSTSEC-2026-0349 ServerHello downgrade)
- Updated `rustls-webpki` to 0.103.16 (RUSTSEC-2026-0382, distrusted intermediates accepted) and `webpki-root-certs` to 1.0.11 (RUSTSEC-2026-0383, distrusted emSign intermediates)
- Updated `tokio` to 1.54.1 (RUSTSEC-2026-0386, `AsyncFd` I/O-safety unsoundness)
- The patched `rustls`/`rustls-webpki` require `aws-lc-rs` >= 1.18 (now 1.19.0, with `aws-lc-sys` 0.47.0) and the patched `quinn-proto` requires `rand` 0.10, so those move too (`rand` 0.10 is only in `Cargo.lock` as well)
- `ak setup pip` no longer prints the access token to stderr (#207). `setup` previews are now built from templates that never hold the token, `setup helm` passes it on stdin instead of the command line, and config files and their backups are 0600 from the moment they exist. If you ran `ak setup pip` in a shared terminal or a CI job, treat that token as exposed.
- Updated `zip` to 9.0.5 (GHSA-m665-v7pm-7grj / CVE-2026-115905, archives whose local and central-directory headers name different files), and `Cargo.toml` now requires at least 9.0.5. `ak` reads archives with `ZipArchive`, which uses the central directory, and never with the streaming reader the advisory is about. `zip` 9.0.5 needs `libc` 0.2.186 or later through its new `nix` dependency, so `libc` moves from 0.2.183 to 0.2.191. The MSRV stays at 1.88.
- Updated `quinn-udp` to 0.5.16 (RUSTSEC-2026-0538, receive loop can spin after a truncated datagram). `ak` doesn't compile `quinn-udp`, so it was never affected: this only clears `cargo audit` on `Cargo.lock`.

## [1.2.0] - 2026-07-13

### Added

- `ak age-gate` command group (`get`, `set`, `reviews`, `review`, `approve`, `reject`) for remote-proxy publish-age cooldown (#95)
- `ak quarantine` command group (`status`, `release`, `reject` with a `purge` alias) for inspecting and resolving artifact quarantine holds (#102)
- `ak group update <id> <name> [--description]` to rename/redescribe a group
- `ak permission show <id>` and `ak permission update <id>` for reading and replacing permission rules
- `ak label repo set <key> <labels...>` to replace all labels on a repository in one call
- `ak lifecycle update <id>` (change name/enabled/priority/description/config/cron) and `ak lifecycle execute-all` to run every enabled policy
- `ak admin telemetry crash <id>` and `ak admin telemetry delete-crash <id>` for single crash-report inspection and removal
- `ak email-subscriptions` (alias `email-subs`) command group: `list`, `subscribe`, and `unsubscribe` for repository email notifications
- Security Audit CI job (`cargo audit`) so vulnerable dependencies fail pull requests instead of accumulating silently

### Security

- Updated `quinn-proto` to 0.11.15 (RUSTSEC-2026-0185, unbounded out-of-order stream reassembly, high severity)
- Updated `rustls-webpki` to 0.103.13 (RUSTSEC-2026-0098/0099 name-constraint bypasses, RUSTSEC-2026-0104 CRL-parsing panic)
- Updated `time` to 0.3.47 (RUSTSEC-2026-0009, stack exhaustion)

### Changed

- Regenerated the bundled SDK from the OpenAPI **v1.4.0** spec (#92, #78) — adds age-gate, CI-OIDC, repository-tokens, quarantine, and user self-service operations; SDK version tracks the API at `1.4.0`
- Bumped MSRV from 1.86.0 to 1.88.0 (required by `time` 0.3.47)

## [1.0.0] - 2026-02-23

### Stable Release

First stable release of the Artifact Keeper CLI. The CLI is feature-complete with 29 top-level commands, 100+ subcommands, interactive TUI, multi-instance management, and multi-platform distribution.

### Security

- Bumped `SonarSource/sonarqube-scan-action` from v5 to v6 to fix argument injection vulnerability
- Updated `lru` transitive dependency to 0.16.3 to resolve `IterMut` unsoundness
- Added explicit `permissions` blocks to all CI workflow jobs (least-privilege)
- Added CodeQL workflow with exclusions for generated SDK code
- Removed URL paths from test helper error messages

### Changed

- Bumped MSRV from 1.85.0 to 1.86.0
- Bumped `ratatui` from 0.29 to 0.30, `crossterm` from 0.28 to 0.29

## [0.9.0] - 2026-02-21

### Added

- Snapshot tests using `insta` for JSON and table output regression detection across all command modules (~40 snapshot tests)
- E2E integration test suite running against a real backend via Docker Compose (20+ test files covering auth, repo, admin, governance, analytics, webhook, and more)
- Docker Compose stack (`tests/docker-compose.yml`) with backend, PostgreSQL, and Meilisearch for local E2E development
- Shared test helpers in `tests/common/` for E2E environment setup, auth, and API access
- CI pipeline job for automated E2E testing on push to main and PRs
- Start/stop scripts (`tests/start-backend.sh`, `tests/stop-backend.sh`) for local E2E test development

### Fixed

- Removed plain-text password from TOTP command examples in CLI help text

## [0.6.0] - 2026-02-21

### Added

- **Signing and key management** - `ak sign key list`, `show`, `create`, `delete`, `revoke`, `rotate`, `export` for managing signing keys; `ak sign config show/update/export-key` for repository signing configuration
- **SBOM operations** - `ak sbom generate`, `show`, `list`, `get`, `delete`, `components`, `export` for SBOM lifecycle; `ak sbom cve history/trends/update-status` for CVE tracking and triage
- **License compliance** - `ak license policy list`, `show`, `create`, `delete` for managing license policies; `ak license check` for CI-friendly compliance checking (exits non-zero on violations)
- **Dependency-Track integration** - `ak dt status`, `project list/show/components/findings/violations/metrics/metrics-history`, `metrics`, `policies`, `analyze` for vulnerability management (alias: `ak dependency-track`)
- **Enhanced scanning** - `ak scan dashboard` and `scores` for security overview; `ak scan finding ack/revoke` for finding triage; `ak scan policy list/show/create/update/delete` for scan policy management; `ak scan security show/update` for repository security config
- **TUI security panel** - new panel (press 4 or Tab) showing security dashboard, recent scans with drill-down into individual findings

## [0.5.0] - 2026-02-21

### Added

- **Group management** — `ak group list`, `show`, `create`, `delete`, `add-member`, `remove-member` for managing user groups and membership
- **Permission management** — `ak permission list`, `create`, `delete` with filtering by target type and principal type for fine-grained access control
- **Promotion workflows** — `ak promotion promote` to move artifacts between repositories, `ak promotion rule list/create/delete` for automated promotion rules, `ak promotion history` to view promotion audit trail
- **Approval workflows** — `ak approval list`, `show`, `approve`, `reject` for promotion approval gates with optional notes
- **Quality gates** — `ak quality-gate list`, `show`, `create`, `update`, `delete`, `check` (alias: `ak qg`) for defining and evaluating artifact quality thresholds; `check` exits non-zero on failure for CI integration
- **Lifecycle policies** — `ak lifecycle list`, `show`, `create`, `delete`, `preview`, `execute` for managing security-based lifecycle policies with dry-run preview support
- **Repository labels** — `ak label repo list`, `add`, `remove` for tagging repositories with key=value labels
- **Admin user management** — `ak admin users update` (email, display name, admin/active flags) and `ak admin users reset-password` subcommands

## [0.4.2] - 2026-02-16

### Changed

- **Code cleanup** — removed dead code (unused fields, empty modules, unreachable branches), simplified match/if-let patterns, used `saturating_sub` and `#[derive(Default)]` where appropriate (#49)
- **Unit tests** — added 251 unit tests across all 13 CLI modules covering parsing, config, credentials, instance management, diagnostics, scan helpers, setup detection, error types, and output rendering; introduced shared test mutex to prevent env var races (#50)

## [0.4.1] - 2026-02-16

### Fixed

- **Setup writes to home directory** — `ak setup npm` now writes `.npmrc` to `~/` and `ak setup nuget` writes `NuGet.Config` to `~/.nuget/NuGet/` instead of the project directory, preventing accidental token commits to git (#47)

## [0.4.0] - 2026-02-16

### Added

- **TUI global search** — press `s` to search across all repositories on the selected instance using the Meilisearch-powered `advanced_search` endpoint; results show artifact name, repository, format, version, and size with a faceted sidebar displaying format, repository, and content type distribution; Enter on a result navigates to that artifact in the 3-panel view (#45)

## [0.3.0] - 2026-02-16

### Fixed

- **TUI server status** — instances now show "online (N repos)" in green instead of incorrectly showing "offline"; health probe switched from broken `/health` endpoint to `list_repositories` (#43)
- **TUI keychain prompts** — credentials are cached in memory per instance, eliminating repeated macOS Keychain Access password dialogs on every navigation action (#43)

## [0.2.0] - 2026-02-16

### Added

- **Config commands** — `ak config list`, `get`, `set`, and `path` are now fully implemented with validation and table/json/yaml output (#41)

### Fixed

- **Release CI** — fixed nfpm version, download URL format, and redundant package rename step (#38, #39, #40)
- **DEB/RPM packages** — added Debian and RPM package builds (amd64, arm64/aarch64) via nfpm to release workflow
- **Homebrew tap** — automated formula generation and push to `artifact-keeper/homebrew-tap` on release

## [0.1.0] - 2026-02-16

Initial release of the Artifact Keeper CLI.

### Added

- **Multi-instance management** — add, remove, list, and switch between Artifact Keeper instances with `ak instance`
- **Authentication** — interactive login with username/password or token (similar to `gh auth login`), credential storage via OS keychain, logout, whoami, API token management
- **Repository operations** — list, show, create, delete, and browse repositories; public repos accessible without auth
- **Artifact operations** — push, pull, list, info, delete, search, and cross-instance copy with progress bars and streaming uploads/downloads
- **Setup wizards** — auto-detect and configure 11 package ecosystems (npm, pip, cargo, maven, gradle, nuget, go, docker, helm, cocoapods, swift)
- **Security scanning** — trigger and view vulnerability scans with `ak scan`
- **Admin commands** — backup management, storage cleanup, server metrics, user management, WASM plugin management
- **Doctor diagnostics** — check instance connectivity, authentication status, package manager configs, and CLI health
- **Interactive TUI** — full-screen dashboard with ratatui for browsing repos and artifacts
- **Output formats** — table (default for TTY), JSON, YAML, quiet mode; auto-detected via `--format` or `AK_FORMAT` env var
- **Shell completions** — bash, zsh, fish, PowerShell via `ak completion`
- **Man pages** — generate man pages for all commands via `ak man-pages`
- **Cross-instance copy** — bulk artifact migration between instances
- **Release CI** — GitHub Actions workflow builds binaries for Linux (x86_64, aarch64), macOS (x86_64, aarch64), and Windows (x86_64)
- **Distribution** — install script, Docker image, Snap package, Homebrew tap

### SDK

- Generated Rust SDK from the Artifact Keeper OpenAPI spec via Progenitor
- Covers 250+ API endpoints across all backend features
- OpenAPI 3.1 → 3.0 conversion handled automatically by the xtask

[Unreleased]: https://github.com/artifact-keeper/artifact-keeper-cli/compare/v1.12.0...HEAD
[1.12.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v1.12.0
[1.11.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v1.11.0
[1.2.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v1.2.0
[1.0.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v1.0.0
[0.5.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.5.0
[0.4.2]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.4.2
[0.4.1]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.4.1
[0.4.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.4.0
[0.3.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.3.0
[0.2.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.2.0
[0.1.0]: https://github.com/artifact-keeper/artifact-keeper-cli/releases/tag/v0.1.0
