# Changelog

All notable changes to this project will be documented in this file.

<!--
The format is roughly based on the output of `git-cliff` and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

- Types of changes
  - `⚠️ Breaking Changes`
  - `🚀 Features`
  - `🐛 Bug Fixes`
  - `📚 Documentation`
  - `⚡ Performance`
  - `🛡️ Security`

Since this is not a library, this changelog focuses on the changes that are relevant to the end-users. For a detailed list of changes, see the commit history, which adheres to [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/). New releases are created automatically when a new tag is pushed (Commit message: chore(release): vX.X.X).

This is a fork of explodingcamera/liwan. Fork releases are versioned `<upstream-base>-fork.<N>` (e.g. `1.6.0-fork.1`); `N` resets to 1 on each upstream sync. Each `-fork.N` entry lists only the fork's own changes on top of that upstream base; everything else comes from the corresponding upstream release, documented further below.
-->

## [v1.9.0-fork.1] - 2026-12-20

Synced the fork onto upstream's `v1.9.0` release. Read "Upgrading from 1.8.2-fork" in the README before upgrading.

### ⚠️ Breaking Changes

Everyone is signed out: the `V10` migration deletes every session.

`session_duration` no longer accepts months or years; use hours, days or weeks.

Unknown keys under `[rate_limit]` refuse to start.

### Features

- SSO display name taken from the provider's `name` claim
- Account page shows the SSO provider and its manage link
- SSO accounts can list and revoke their sessions and delete themselves

### Security

- Return paths that leave the origin are refused after SSO
- No session for an account deleted during login
- Failed Forseti deletions and back-channel logouts apply on retry

### Other

- After self-deletion on a `closed` provider, the next SSO login is refused
- The DuckDB storage upgrade (`liwan upgrade-duckdb`) is optional
- Everything else in this release comes from upstream `v1.9.0`, below

## [v1.8.2-fork.1] - 2026-10-30

Synced the fork onto upstream's `v1.8.2` release. Project access now runs through upstream's teams, and SSO group mapping assigns teams instead of projects. Read "Upgrading from 1.7.0-fork" below before upgrading.

### ⚠️ Breaking Changes

`groups.projects` is replaced by `groups.teams` (group to team ids) and `groups.default_team`. A config that still has `projects` in a `groups` table refuses to start. Teams are referenced by id: create them under Settings, Teams first and copy the Team ID from there.

Per-user project access is gone. The `V9` migration drops every per-user grant; admins keep access through their role, everyone else sees only public projects until they're in a team.

Unknown keys in a provider or `groups` table now refuse to start, as does an environment override that sets `groups.allowed` or `allowed_domains` to an empty list. Two providers with the same issuer refuse to start.

### Features

- `default_team`: everyone signing in through a provider joins it
- Team membership of SSO-only accounts is written on every sign-in
- Team ID on the team settings page
- `groups_incomplete` sign-in error when the provider marks the group list as incomplete (Entra overage)

### Security

- A login rejected by the group or domain rules ends the account's sessions, removes its team memberships and resets its role to user

### Bug Fixes

- SSO from the login page failed with "The sign-in took too long or was interrupted" because the page router requested the start URL twice

### Other

- The fork's own events card and event selector are replaced by upstream's custom events and properties; the entity selector stays
- Live visitor ids follow upstream's new hashing and don't continue across the upgrade; imported Matomo visitor ids are unchanged
- Everything else in this release comes from upstream `v1.8.0` to `v1.8.2`, below

### Upgrading from 1.7.0-fork

This release moves project access onto upstream's teams. Per-user project grants are gone, `groups.projects` is replaced by `groups.teams`, and a config that still has `projects` in a `groups` table refuses to start. In order:

1. **Back up the data directory.** The `V9` migration drops every per-user project grant. Admins keep access through their role; everyone else, SSO accounts included, sees only public projects until step 4 is done and they sign in again.
2. **Remove `groups.projects` from the config.** Leave `teams` and `default_team` out for now; `claim`, `allowed` and `admin` keep working.
3. **Start the new binary.** Teams only exist from here on.
4. **Create the teams** under Settings, Teams, and grant them projects. Copy each team's id from its settings page into `groups.teams` (and `default_team` if you want one), then restart. Membership is written at the next SSO login.

Once a provider has a `groups` table, the team membership of its SSO-only accounts is replaced at every login. So during the upgrade, set up teams and the mapping before adding anyone to a team by hand; a membership added in the UI to such an account is gone at their next sign-in.

## [v1.7.0-fork.1] - 2026-09-15

Synced the fork onto upstream's `v1.7.0` release and rebuilt single sign-on on top of upstream's own external auth. Several identity providers can now be configured at once, and Forseti is supported as a first-class provider. Configuration moved: see "Upgrading from 1.6.0-fork" below before upgrading.

### ⚠️ Breaking Changes

The `[oidc]` config table is gone, replaced by one `[oidc.providers.<name>]` table per provider. A config that still uses the old keys fails to start with a message naming the replacement, including the `LIWAN_OIDC_*` environment variables.

`registration = "domain_allowlist"` is gone. Use `registration = "open"` with `allowed_domains`, which now applies on every login rather than only at sign-up.

Client IP detection changed upstream: `use_forward_headers` was removed, and forwarded headers are trusted from loopback proxies only. Behind a reverse proxy, list it in `trusted_proxies`.

### Features

- Several identity providers at once, one login button each
- Google Workspace and Microsoft Entra presets
- Forseti provider: manage-account link and account-deletion webhook
- Map IdP groups to liwan roles and project access
- End liwan sessions on OIDC back-channel logout
- Redirect, logout and webhook URLs are logged at startup
- `liwan link-oidc` takes `--provider` for multi-provider setups
- Sign-in errors now say why, instead of one generic message

### Security

- Email-domain restrictions apply on every login, not just sign-up
- SSO accounts still refuse a local password
- Provider settings moved out of the admin UI into the config file

### Other

- Everything else in this release comes from upstream `v1.7.0`, below

### Upgrading from 1.6.0-fork

The `[oidc]` table of earlier fork releases is gone, and a config that still uses it fails to start with a message naming the replacement. In order:

1. **Add the new redirect URI** to your provider, alongside the old `/api/dashboard/auth/oidc/callback`. Both can coexist; remove the old one after the upgrade.
2. **Rewrite the config.** `[oidc]` becomes `[oidc.providers.<name>]`; `button_label` becomes `display_name`; `LIWAN_OIDC_CLIENT_SECRET` becomes `LIWAN_OIDC_PROVIDERS_<NAME>_CLIENT_SECRET`. `registration = "domain_allowlist"` becomes `registration = "open"` with the same `allowed_domains` - which now applies on every login, not only at sign-up. Keep `issuer` byte-identical to what you have today: existing links are keyed on it.
3. **Back up the data directory, then start the new binary.** The migration carries your existing links over to the new table. Sessions are untouched, so nobody is signed out.
4. **Don't configure a `groups` table yet** - not until the matching groups exist at your provider. An SSO-only account you promoted to admin by hand would be demoted at its next sign-in once group mapping is on.
5. Optionally register `backchannel_logout_uri`, and `account_deletion_url` for `kind = "forseti"`.

## [v1.6.0-fork.3] - 2026-09-09

### Bug Fixes

- Clicking the SSO button on the login page failed intermittently

## [v1.6.0-fork.2] - 2026-09-09

Security fixes from a review of the fork; no feature changes. If you run liwan behind a reverse proxy, set `trusted_proxies` — the rate limiter otherwise keys every visitor onto a single bucket.

### Security

- Rate limiting now applies to the login, setup and SSO routes
- Rate limiting now applies to event ingest
- Crafted dashboard date ranges could crash the server
- Deleting a user now revokes their sessions
- Setting a local password on an SSO account is refused
- The OIDC issuer must use https outside localhost
- Matomo import refuses to reuse an entity owned by another site

### Other

- New `[rate_limit]` config table for burst and refill tuning
- Updated anyhow, chacha20 and quinn-proto

## [v1.6.0-fork.1] - 2026-06-23

Synced the fork onto upstream's official `v1.6.0` release. The fork's own features — OIDC single sign-on (with sign-up restrictions and ASCII username handling), Matomo import, the custom-events dimension, and the entity dimension — all carry forward unchanged.

### Features

New in this release, inherited from upstream `v1.6.0`:

- Unlisted project visibility
- Per-entity allowed-hostname restrictions
- Tracking snippets now use the configured `base_url` instead of the current browser origin

### Other

- Updated to the latest version of DuckDB (1.5.4)
- Fixed crawler user-agent filtering and dimension-table ordering

## [v1.5.0-fork.6] - 2026-06-23

### Features

- Custom events on the project dashboard: an Events card lists tracked event names; click one to scope all reports to that event
- Event as a first-class dimension you can toggle from display settings
- Matomo import: retry on rate limits with configurable backoff

## [v1.5.0-fork.5] - 2026-06-18

### Features

- Import historical pageviews from Matomo with `liwan import matomo` (included in the official release and Docker builds)
- Matomo import: `--drop-local-urls` to skip pageviews tracked against `localhost` or private/reserved IPs (e.g. local development traffic)

## [v1.5.0-fork.4] - 2026-06-09

### Features

- Entity dimension and an entity scope selector to break down or filter a project's reports per tracked entity

## [v1.5.0-fork.3] - 2026-06-07

### Features

- Restrict OIDC sign-up: close registration or limit new accounts to an email-domain allowlist

## [v1.5.0-fork.2] - 2026-06-05

### Features

- OIDC usernames are transliterated to ASCII with a name fallback

## [v1.5.0-fork.1] - 2026-06-04

First release of the fork, based on upstream `main` (a few commits past the upstream `v1.5.0` tag).

### Features

- Added OpenID Connect (OIDC) single sign-on. Set `[oidc]` (issuer, client_id, client_secret) to show a "Sign in with SSO" button on the login page. First-time SSO users are created with no project access until an admin grants it; password login keeps working alongside it.

### CI

- Build the container image from the fork's own workflow and releases

### Inherited from upstream (not yet in an upstream release)

These come from upstream `main` past the `v1.5.0` tag and ship in this fork's builds. They are upstream's work, listed here only so it's clear what the fork binary contains:

- Global and per-entity collection settings for visitor grouping, geolocation detail, session metrics, UTM parameters, and data retention
- Ingest drop rules to discard matching events before they are stored
- Project display settings to show or hide metrics and dimensions per project
- A pruning tool to apply retention and collection settings to historical data
- Renamed the internal `visitor_id` event column to `visitor_group_id`; existing installs migrate automatically with defaults that preserve previous behavior
- Fixed bounce rate deltas so lower bounce rates show as an improvement
- Fixed the account settings form to avoid React form action runtime errors
- Documentation for collected data, collection settings, cookie banners, and projects/entities, plus general docs-site updates

> The `liwan-tracker` npm package is intended for current Liwan server releases. Its network protocol may change between Liwan versions. When it does, update the npm tracker alongside Liwan. If you use the tracker script served by Liwan itself, it already uses the matching internal tracker version.

## [v1.9.0] - 2026-12-01

### Features

- Added Display Name changes, session management and account deletion to the settings
- Dashboard date range can now be compared with the previous period, last week, last year, or a custom start date. See the comparison in graphs, summary metrics, and breakdowns.
- Added per-page live visitor counts breakdowns
- Added pagination to Dashboard report cards
- Improved the settings, dashboard layout and world map
- Switched the web interface to Google Sans Flex
- Switched to Font Awesome brand icons and added logos for Microsoft Edge and Windows
- Updated to DuckDB 2.0.1. Upgrading the event database's storage format is optional. To upgrade it, stop Liwan and run `liwan upgrade-duckdb`.
- Added DuckDB settings for periodic checkpoints (`checkpoint_interval`, off by default), automatic checkpoints based on write-ahead log size (`checkpoint_threshold`), and query spill storage (`temp_directory` and `max_temp_directory_size`).

### Bug Fixes

- Reduced loading flashes when opening settings and project dashboards.
- Improved session and visit duration calculations, including when pageviews share a timestamp.
- Fixed custom property presence filters for events with no properties.
- Improved handling of daylight saving transitions in dashboard graphs and daily visitor grouping.
- Kept GeoIP lookups available during MaxMind database updates and allowed failed updates to retry.

### Breaking Changes

- `session_duration` (`LIWAN_SESSION_DURATION`) no longer accepts months or years. Use a fixed duration such as `30d` instead.

## [v1.8.2] - 2026-10-29

### Bug Fixes

- Fixed automatic MaxMind database updates failing when metadata contains numeric timestamps.

## [v1.8.1] - 2026-10-23

### Security

- Updated TLS root certificates to remove distrusted eMudhra certificate authorities and updated `zip` following a reported CVE. Neither issue is known to affect Liwan directly.

### Other

- Updated other Rust and JavaScript dependencies.

## [v1.8.0] - 2026-10-17

### ⚠️ Breaking Changes

- Direct per-user project assignments no longer grant access. Reassign users to teams to restore private-project access.
- The tracker npm package is moving from `liwan-tracker` to `@liwan.dev/tracker`. Update package dependencies and imports. The old package remains available but will not receive new releases.

### Features

- Bounce-rate and average-time metrics now omit low-sample values from summary cards and breakdowns, with configurable minimum counts under `[limits]`.
- Added support for custom events
- Added support for custom properties
- Added tracker-wide custom properties and a hook to customize events before sending them
- Added authenticated batch event ingestion endpoint
- Added API key management UI
- Added a configurable maximum session duration
- Added drag-to-select custom date ranges on project graphs with automatic resolution and double-click undo
- Added selectable hourly, daily, weekly, and monthly dashboard graph intervals
- Added left and right arrow keyboard shortcuts for navigating dashboard date ranges
- Added teams for assigning project read access to groups of users
- Added internal project visibility for all signed-in users
- Added automatic team assignment for new SSO accounts
- Added support for hosting Liwan under a sub-path in `base_url`
- Added configurable dashboard footer links and custom HTML in the page head
- Various UI improvements and tweaks, no longer using PicoCSS

## [v1.7.0] - 2026-09-13

### ⚠️ Breaking Changes

Client IP detection now defaults to `X-Forwarded-For` from IPv4 and IPv6 loopback proxies only. Use `trusted_headers` (`LIWAN_TRUSTED_HEADERS`) to configure different headers and `trusted_proxies` (`LIWAN_TRUSTED_PROXIES`) to configure other proxy addresses or networks.

For Docker deployments where the reverse proxy connects to Liwan through a Docker bridge, add the bridge subnet to `trusted_proxies`, for example `trusted_proxies = ["172.17.0.0/16"]`. If only trusted systems can connect to Liwan over an isolated network, you can set `trusted_proxies = "*"` instead.

Without this configuration, forwarded client addresses from these proxies are ignored. This affects visitor grouping, GeoIP lookup, and rate limits for login and event requests. See the [configuration reference](https://liwan.dev/reference/configuration/) for details.

### Features

- Added external authentication with OpenID Connect, Google, and Microsoft Entra ID, including optional user creation and provider access restrictions
- Improved visit duration accuracy by tracking page exits
- Added client IP header presets for Akamai, Cloudflare, CloudFront, Fastly, and Fly
- Added GeoIP header mappings and presets for Akamai, Cloudflare, CloudFront, Netlify, and Vercel, with MaxMind results taking precedence when available
- Added `*` support for `trusted_proxies` to trust forwarding headers from any direct peer
- Tracker requests now avoid CORS preflight requests by sending JSON as `text/plain` and the event API accepts tracker JSON regardless of content type

### Security

- Added configurable resource limits for reports
- Rate limits now use configured client IP headers when requests come from a trusted reverse proxy
- Onboarding tokens are now validated in constant time and consumed atomically when creating the initial administrator

### Other

- Removed the redundant `use_forward_headers` option

## [v1.6.0] - 2026-06-20

### Features

- Added global and per-entity collection settings for visitor grouping, geolocation detail, session metrics, UTM parameters, and data retention
- Added ingest drop rules to discard matching events before they are stored
- Added project display settings to show or hide metrics and dimensions per project
- Added unlisted project visibility
- Added a pruning tool to apply retention and collection settings to historical data

### Bug Fixes

- Fixed bounce rate deltas so lower bounce rates show as an improvement
- Fixed the account settings form to avoid React form action runtime errors
- Fixed some crawler user-agents that were not being filtered out correctly
- Tracking snippets now use the configured `base_url` instead of the current browser origin

### Other

- Renamed the internal `visitor_id` event column to `visitor_group_id` to better describe how repeat visits are grouped
- Existing installs are migrated automatically with collection settings that preserve the previous default behavior
- Updated to the latest version of DuckDB (1.5.4)

## [v1.5.0] - 2026-06-15

### Features

- Added new `trusted_headers`, `trusted_proxies`, and `use_forward_headers` config options
- Added new entry page and exit page dimensions
- Added new screen width and orientation dimensions
- New timezone-aware graphs with improved accuracy

### Bug Fixes

- Fixed error when both `listen` and `port` config options are set
- Added retry logic when opening the DuckDB database to handle potential locking issues on startup (e.g. when the database is being updated by another process or when using a shared network drive)
- Fixed an issue where users with invalid session tokens would show up in the UI as logged in

### Other

- Events are now rate-limited to 2 per second (with a burst of up to 10)
- Added `?ref` / `?referrer` / `?source` as fallbacks for UTM source
- UTM parameters are now extracted on the server side
- Updated to the latest version of DuckDB (1.5.2)
- Improved filtering out invalid referrers
- Improved world map rendering & graph for bounce rate metric
- Improved UI error messages / loading states

## [v1.4.0] - 2026-03-14

- Updated to the latest version of DuckDB (1.5.0)
- GeoIP database now automatically reloads if it has been updated on disk / fixed an issue where the GeoIP database would not be updated on the first boot
- Switched to using `axum` as the web framework and `ua-parser` for user-agent parsing
- Added new `listen` configuration option to specify the address and port to listen on (can be a socket address or just a port number). The old `port` option is still supported for backwards compatibility.
- Some small UI improvements and optimizations
- Container image is now based on `distroless`

**⚠️ The container now runs as a non-root user (UID 1000)!**  
If you map a folder to `/data` and encounter permission issues, ensure it’s owned by UID `1000` (e.g. `chown 1000:1000 ./data`) or has appropriate permissions (e.g. `chmod 777 ./data`). You can also override the UID used by Liwan when starting the container by setting the `--user` flag (e.g. `docker run --user 0 ...` to keep the old behavior).

## [v1.3.0] - 2025-10-12

- Updated to the latest version of DuckDB (1.4)
- Graceful shutdown on SIGINT and SIGTERM
- `X86-64-v3` is now the default target architecture for `x86_64` Linux builds

## [v1.2.1] - 2025-06-21

- Full dimension values are now shown when hovering over the dimension in the table
- Updated dependencies & switched to the upstream of DuckDB
- Now using Jemalloc as the default memory allocator for improved performance and memory usage

## [v1.2.0] - 2025-05-19

- Liwan has been relicensed under the terms of the **Apache-2.0** license (this also applies to all previous versions)
- Updated to the latest version of DuckDB (1.2)
- Updated list of referrer spammers, user-agents and site icons
- Ellipsis for long URLs in the UI
- Overall performance improvements and memory usage optimizations

## [v1.1.1] - 2025-05-19

- Force duckdb to always checkpoint the database after shutting down. This is required for upgrading to the latest version of duckdb in liwan 1.2, which has issues loading the old checkpoint files when using musl libc.

## [v1.1.0] - 2024-12-28

- Improved query caching to prevent unnecessary database queries
- Added Country Code to Google Referrer URLs
- Improved Multi-User Support (Non-admin users can now be granted access to specific projects)

## [v1.0.0] - 2024-12-06

### Features

- **UTM parameters**: Added support for UTM parameters. You can filter and search by UTM source, medium, campaign, content, and term. ([#13](https://github.com/explodingcamera/liwan/pull/13))
- **New Date Ranges**: Fully reworked date ranges. Data is more accurate and consistent now, and you can move to the next or previous time range. Also includes some new time ranges like `Week to Date` and `All Time`. You can now also select a custom date range to view your data. ([97cdfce](https://github.com/explodingcamera/liwan/commit/97cdfce509ed2fd2fd74b23c73726a5e01b7b288), [391c580](https://github.com/explodingcamera/liwan/commit/391c580c926e2b4ca250e08bbe725210774d99b2))
- **UI Improvements**: A lot of small improvements to the UI for better polish and usability.
- **New Metrics**: Added new metrics: `Bounce Rate`, `Average Time on Page` ([97cdfce](https://github.com/explodingcamera/liwan/commit/97cdfce509ed2fd2fd74b23c73726a5e01b7b288))
- **Favicons can be disabled**: You can now disable fetching favicons from DuckDuckGo (`config.toml` setting: `disable_favicons`) ([2100bfe](https://github.com/explodingcamera/liwan/commit/2100bfe6ba868b59d2b383220f22b0dbf23a6712))
- **New Graphs**: Graphs are now custom-built using d3 directly to improve performance and flexibility. ([eb1415d](https://github.com/explodingcamera/liwan/commit/eb1415d6bdf6d3be9509b0b4fa743b6f112b2c0a))

### Bug Fixes

- Fixed a potential panic when entities are not found in the database ([`31405a7`](https://github.com/explodingcamera/liwan/commit/31405a721dc5c5493098e211927281cca7816fec))
- Fixed issues with the `Yesterday` Date Range ([`76278b57`](https://github.com/explodingcamera/liwan/commit/76278b579c5fe1557bf1c184542ed6ed2aba57cd))
- Fixed issue with NaN values in the bounce rate metric ([eb1415d](https://github.com/explodingcamera/liwan/commit/eb1415d6bdf6d3be9509b0b4fa743b6f112b2c0a))

### Other

- Removed Sessions and Average Views per Session metrics. They were not accurate and were removed to avoid confusion.
- Added more tests & improved API performance ([`95d95d0`](https://github.com/explodingcamera/liwan/commit/95d95d0f4670d20a6fa4fc6a7f4b17e4b1854391))

## [v0.1.1] - 2024-09-24

### ⚡ Performance

- **Database indexes**: Removed unnecessary indexes to improve performance and reduce disk usage ([`6191a72`](https://github.com/explodingcamera/liwan/commit/6191a72f08e8659237bc6c22139bde94432f66bb))

## [v0.1.0] - 2024-09-18

This is the first full release of the Liwan! 🎉
All essential features for web analytics are now available, including:

- Live tracking of page views
- Geolocation of visitors
- Automatic GeoIP database updates
- Basic user management
- Filtering and searching
- Multiple tracking dimensions: URL, referrer, browser, OS, device type, country, and city
- Multiple metrics: page views, unique visitors, sessions, and average views per session
- Multiple date ranges (custom date ranges are coming soon!)
- Documentation and a simple setup guide at [liwan.dev](https://liwan.dev)
- A simple and clean UI
