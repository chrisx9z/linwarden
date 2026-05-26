# Contributor Ideas

These are scoped issues that help Linwarden become more useful without changing its rootless, read-only model.

## Open Scoped Issues

Use the GitHub issues as the source of truth for active contributor work. Keep new candidates small, fixture-backed, and compatible with Linwarden's rootless, read-only model.

Use the [contributor issue curation checklist](contributor-issue-curation.md) when preparing new help wanted or good first issue work.

| Issue | Area | Scope | Acceptance focus |
| --- | --- | --- | --- |
| _None currently listed_ | - | Add new candidates after they have a small fixture-backed acceptance path. | Keep scope compatible with rootless, read-only collection. |

## Completed Or Retired Candidates

| Area | Original idea | Resolution |
| --- | --- | --- |
| Fixtures | Add one supported-distro package metadata freshness fixture. | Covered by `d8c4171`, which tightens DNF metadata freshness around explicit marker files. |
| Rules | Refactor `rules.py` as checks grow. | Covered by the registry-based rule evaluator, which keeps rule metadata stable while moving each rule into a small function. |
| Release | Add automated post-release install smoke guidance or workflow support. | Covered by `scripts/smoke_pypi_release.py`, `.github/workflows/pypi-smoke.yml`, and the release dry-run notes artifact flow. |
| Rules | Add a narrow firewall posture edge case only when local files prove the state. | Covered by `680bca4`, which prevents disabled UFW config from hiding enabled nftables/firewalld markers. |
| Docs | Add a short PyPI install smoke transcript. | Covered by `d073719` and refreshed for `v0.14.0` in `366285c`. |
| Containers | Expand static container runtime posture from reliable local evidence. | Covered by `708fa3b`, which flags explicitly disabled Docker user namespace remapping without inferring safety from missing files. |
| Services | Detect externally bound systemd socket units. | Covered by [#22](https://github.com/kingkyylian/linwarden/issues/22), which adds fixture-backed `ListenStream` exposure detection without live `systemctl` or socket inspection. |
| Schema | Tighten JSON report schema for externally consumed fields. | Covered by [#23](https://github.com/kingkyylian/linwarden/issues/23), which constrains known value sets and validates rendered fixture JSON with non-empty container runtime signals. |
| Docs | Add a terminal demo asset for launch materials. | Covered by [#24](https://github.com/kingkyylian/linwarden/issues/24), which adds a small synthetic fixture-root Markdown transcript under `docs/assets/`. |

## Rule Quality Bar

Every rule should include:

- stable rule ID
- severity
- clear evidence
- operational impact
- remediation
- fixture-backed test
- docs entry in [rules.md](rules.md)

Rules should avoid claiming a host is unsafe when Linwarden only has incomplete evidence. Unknown state is better than false confidence.
