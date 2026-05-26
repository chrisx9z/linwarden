# Repository Metadata Checklist

Use this checklist before a launch, adoption push, or release announcement so the public GitHub repository presents Linwarden clearly.

These items are public repository metadata and documentation settings. They do not require runtime code changes.

## GitHub Repository Settings

- Confirm the repository description explains the project in one sentence:
  `Rootless Linux host inventory and hardening audit CLI`.
- Review repository topics so they match current positioning, such as Linux hardening, security audit, SARIF, CI, and rootless scanning.
- Update the social preview image if launch materials or terminal demo screenshots changed.
- Confirm the repository website or homepage link points to the most useful public entry point.

## README First Screen

- Confirm the first screen explains what Linwarden does and what it avoids: no agent, daemon, database, network service, or privileged helper.
- Keep install and quick-start commands visible before deeper implementation details.
- Link the GitHub Actions guide when presenting SARIF or CI scanning.
- Make sure the contributor queue is easy to find through [contributor ideas](contributor-ideas.md).

## Release And Package Links

- Confirm the latest GitHub release is pinned or easy to find.
- Confirm release notes link to [release guidance](release.md), [GitHub Actions usage](github-actions.md), and [launch materials](launch.md).
- Confirm the PyPI project link is present where launch or release copy references installation.
- Confirm PyPI metadata matches the current repository description and project URLs.

## Contributor Queue

- Review open issues before launch announcements so first-time contributors see scoped work.
- Keep issue titles specific enough to communicate the expected artifact or verification step.
- Link contributor-facing docs from launch materials when inviting feedback or help.
