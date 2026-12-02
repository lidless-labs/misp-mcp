# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-02

### Upgrading from 1.3.6

- Existing write clients must explicitly allow the tool names they use in
  `MISP_ALLOWED_MUTATIONS`. Allow only the required tools. Retain any
  applicable per-call confirmations, including hard-delete confirmation.
- Check the configured URL and boolean settings before restarting. The
  server rejects invalid boolean values and requires HTTPS for remote MISP.
- Local Streamable HTTP is opt-in and uses a bearer separate from the
  upstream MISP credential. Stdio remains available without HTTP settings.

### Added
- Read and list event reports, list event sightings, and update attributes
  through the existing mutation gate. Adding an event report also uses that gate.
- Add opt-in Streamable HTTP for local MCP clients. HTTP mode requires a separate bearer token and caps serialized tool results at 90,000 bytes. Each HTTP POST uses the lesser of `MISP_TIMEOUT` and 55 seconds for parsing, upstream I/O, and reply preparation (#23).
- `misp_get_attribute` includes the owning event summary and up to 20 related attributes from MISP attribute restSearch responses, and reports when the correlation list is capped (#29).

### Fixed
- Both CLI aliases now start when npm invokes them through installed symlinks.
- `misp_create_event` and `misp_add_attribute` return the created ID and tag outcomes if optional tagging fails. Event creation also reports a warning if the refresh after tagging fails.
- `misp_get_related_events` excludes the source event from attribute matches and preloaded related events for both UUID and numeric lookups.
- Event and attribute searches suggest checking the next page after a short response because MISP can cap the requested limit (#30).

### Changed
- `misp_get_related_events` searches each distinct IOC once per call. Repeated source attributes still contribute to correlation counts.
- `misp_search_events` and `misp_search_attributes` validate `limit` (integer 1-500) and `page` (integer from 1). `misp_search_attributes` now sends `page` in the `restSearch` body. The `limit` on `misp_list_tags` and `misp_list_object_templates` and `distribution` (0-5, where 5 inherits the event setting) on attribute and object tools get the same integer bounds (#20).
- `MISP_VERIFY_SSL` and `MISP_ALLOW_DESTRUCTIVE` now use one boolean parser (`true`, `1`, `false`, `0`, case-insensitive, trimmed; unset or empty keeps the default). Any other value is rejected at startup with an error naming the variable, where previously `MISP_VERIFY_SSL=FALSE` or `0` silently kept verification on and `MISP_ALLOW_DESTRUCTIVE=1` enabled only the CLI path. The MCP guard and CLI gate now agree (#21).
- **Breaking:** the server is read-only by default. Every state-changing tool now refuses to run unless it is listed in the new `MISP_ALLOWED_MUTATIONS` environment variable (comma-separated tool names, or `*`). Existing setups that create events, add attributes, tag, sight, attach clusters, or manage feeds must set it. Unknown names fail at startup.
- All state-changing tools accept `dryRun: true`, which validates and previews the call without contacting MISP and works in read-only mode.
- `misp_toggle_feed` with `enable: false`, `misp_add_sighting` with type 1 or 2, and `misp_add_attributes_bulk` with more than 10 attributes now require `confirm: true` (or `MISP_ALLOW_DESTRUCTIVE=true`).
- `MISP_ALLOW_DESTRUCTIVE` no longer enables anything on its own; the tool must also be in `MISP_ALLOWED_MUTATIONS`.
- Tool results (including `dryRun` previews and error text, after secret redaction) are wrapped in `<untrusted_misp_data>` markers, and the JSON resources carry their payload under an `untrusted_misp_data` key beside a notice, with marker-like text escaped in both, tool descriptions and server instructions say the content is untrusted, and prompt arguments are delimited the same way.
- Every tool declares MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) from one table in `src/tool-specs.ts`.
- Upstream error bodies are no longer returned. Errors carry the HTTP status class, plus a short, redacted `message` for 4xx responses, and the API key is redacted from every error a tool returns.
- `misp_add_attributes_bulk` accepts 1 to 100 attributes, stops after five consecutive failures, and reports succeeded, failed, and skipped items with a partial-update warning. `misp_get_related_events` caps `maxAttributes` at 50 and `perAttributeLimit` at 500; tag lists are capped at 20 and object attribute lists at 100.
- `MISP_URL` must be `https://` (plain `http://` only for `localhost`, `127.0.0.1`, `[::1]`) and may not contain credentials, a query string, or a fragment. <!-- content-guard: allow infrastructure/localhost-bare --> <!-- content-guard: allow infrastructure/loopback-ipv4 -->
- Publish workflows pin third-party actions to commit SHAs and install an exact npm version instead of `npm@latest`.

### Added
- Event report tools: `misp_list_event_reports` (`GET /eventReports/index/event_id:{eventId}`, scoped to one event on the server and bounded by `limit`), `misp_get_event_report` (`GET /eventReports/view/{id}`), and `misp_add_event_report` (`POST /eventReports/add/{eventId}`, content capped at 1 MB, no `confirm` flag, runs only when enabled in `MISP_ALLOWED_MUTATIONS`) (#19).
- `misp_list_sightings` lists the sightings recorded on an event (`GET /sightings/index/{eventId}`) with type labels, source, date, and organisation name. `limit` (default 100, max 500) is applied client-side and the result notes when it truncated (#18).
- `misp_get_attribute` reads one attribute by ID (`GET /attributes/view/{id}`) with its tags, and `misp_update_attribute` edits selected fields in place (`PUT /attributes/edit/{id}`) without deleting and re-adding the IOC. The update requires at least one field, cannot move the attribute to another event, needs no `confirm` flag, and runs only when enabled in `MISP_ALLOWED_MUTATIONS` (#17).
- `MISP_MAX_RESPONSE_BYTES` (default 16 MiB) caps one response body. The request timeout now stays armed while the body is read, so a stalled response can no longer hang a call.

## [1.3.6] - 2026-07-17

### Fixed
- Restored Node 20 support. The undici 8 dependency requires Node 22.19+, so 1.3.4 and 1.3.5 crashed at startup (`webidl.util.markAsUncloneable is not a function`) on every Node 20 install despite the package declaring Node 20 support. undici is pinned back to ^7.28.0, which the fetch-dispatcher fix from 1.3.5 works with unchanged. `engines.node` is now an honest `>=20.18.1` (undici 7's floor). This was masked in CI because `npm test` ran with `continue-on-error`.

### Changed
- CI no longer carries a duplicate tag-triggered npm publish job; releases publish only through the `Publish npm` workflow (trusted publishing). The old job had no token and failed with `ENEEDAUTH` on every tag.
- `npm test` in CI is no longer `continue-on-error`, so test failures fail the build again.
- Repo memory owner switched from claude to codex; harness docs and Brigade config updated to match.

## [1.3.5] - 2026-07-16

### Fixed
- All MISP requests now go through undici's own `fetch` instead of the Node.js global fetch. Passing an npm-undici `Agent` to the runtime-bundled global fetch fails outright when the two undici versions disagree on the dispatcher interface (with undici 8 on Node 22 every request died with `fetch failed` before reaching the network), which surfaced as the server never contacting the MISP API (#2).
- Network errors now include the underlying cause chain and a targeted hint instead of a bare `fetch failed`: TLS certificate rejections point at `MISP_VERIFY_SSL`, DNS failures report the unresolvable hostname, and refused or unreachable connections call out the URL, port, and firewall path.

### Changed
- README now opens with a what / why / how-it-differs lead and a copy-paste `npx -y misp-mcp` MCP client config, surfaces the website link near the top, and adds "Why not the MISP web UI or raw API?" and "What misp-mcp is not" sections. The full tool list is re-verified against the server source (36 tools, 3 resources, 3 prompts).

### Added
- Maintainer-health files: `SECURITY.md` (private reporting, scope, and the API-key trust model), `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, a `CHANGELOG.md`, GitHub issue forms (`bug`, `feature`, plus a `config.yml` that disables blank issues and routes security and MISP-platform questions off-issue), and a pull request template with a no-PII / content-guard checklist.

## [1.3.4] - 2026-07-08

Released from the `fire/mispctrl-2026-07-06` branch; merged back to main as part of 1.3.5. Versions 1.3.0 through 1.3.3 were release-pipeline iterations and never reached npm.

### Added
- `mispctrl` CLI (alias `mispctl`) alongside the MCP server: `status` (connection/auth validation), `events list` with IOC/type/tag/org/time filters, `events get`, and an `mcp` subcommand that starts the stdio server, all sharing the same env-based configuration.
- Container image published to GHCR.

### Changed
- The `misp-mcp` bin now starts through a dedicated MCP entry point (`dist/mcp-bin.js`); server wiring moved to `src/mcp-server.ts`.

## [1.2.0]

### Added
- 36 MCP tools across events, attributes, correlations, tags, exports, sightings, warninglists, objects, galaxies, feeds, organisations, and server administration.
- 3 MCP resources (`misp://types`, `misp://statistics`, `misp://taxonomies`) and 3 MCP prompts (`investigate-ioc`, `create-incident-event`, `threat-report`).
- Destructive-action confirmation gate: `misp_delete_event`, `misp_delete_attribute`, `misp_delete_object`, `misp_publish_event`, and tag removal require `confirm: true`; permanent hard deletes additionally require `confirmHard: true`. `MISP_ALLOW_DESTRUCTIVE=true` pre-authorizes the per-call `confirm` flag for trusted automation but never bypasses `confirmHard`.
- Export formats: CSV, STIX, Suricata, Snort, text, RPZ, and hash lists. MITRE ATT&CK galaxy cluster search and attachment. Bulk attribute add.
- Configuration via `MISP_URL`, `MISP_API_KEY`, `MISP_VERIFY_SSL`, `MISP_TIMEOUT`, and `MISP_ALLOW_DESTRUCTIVE`.

[Unreleased]: https://github.com/lidless-labs/misp-mcp/compare/v2.0.0...HEAD
[2.0.0]: https://github.com/lidless-labs/misp-mcp/compare/v1.3.6...v2.0.0
[1.3.6]: https://github.com/lidless-labs/misp-mcp/compare/v1.3.5...v1.3.6
[1.3.5]: https://github.com/lidless-labs/misp-mcp/compare/v1.3.4...v1.3.5
[1.3.4]: https://github.com/lidless-labs/misp-mcp/compare/v1.2.0...v1.3.4
[1.2.0]: https://github.com/lidless-labs/misp-mcp/releases/tag/v1.2.0
