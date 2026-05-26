# Contributor Issue Curation Checklist

Use this checklist when preparing help wanted or good first issue work for contributors.

Issue curation helps make work reviewable, but it is not a replacement for tests, maintainer review, or verification evidence.

## Issue Shape

- Use a specific title that names the expected artifact or behavior.
- Explain the context in one short paragraph.
- Keep the scope limited to one docs page, rule, fixture, script, or workflow.
- Say what is out of scope when the task could otherwise expand.

## Acceptance Criteria

- List the observable result maintainers expect to review.
- Include docs links that explain the relevant workflow or design constraint.
- Mention any required labels, such as `documentation`, `help wanted`, or `good first issue`.
- Avoid product, UI, or launch wording unless the issue is specifically about those docs.

## Verification

- Provide at least one command contributors can run locally.
- Use targeted commands before broad checks when possible.
- Ask contributors to paste skipped verification and the reason when a command cannot be run.
- Keep runtime behavior changes tied to tests, not checklist text alone.

## Contributor Readiness

- Link [contributor ideas](contributor-ideas.md) when the issue belongs in the public contributor queue.
- Link rule, fixture, report, or release docs when the issue touches those areas.
- Keep examples synthetic and sanitized when host data or generated reports are involved.
- Prefer issues that can be completed and reviewed without privileged host access.
