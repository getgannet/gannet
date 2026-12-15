# Disabled inherited workflows

These workflow files are inherited from NetBird and were moved out of
`.github/workflows` when Gannet enabled its own PR checks. They contain release,
sync, publishing, integration, mobile, and platform jobs that assume NetBird's
secrets, services, and repository setup.

Do not move a workflow back into `.github/workflows` without a Gannet-specific
review. Active checks are in `.github/workflows/pr-checks.yml` and
`.github/workflows/pr-title-check.yml`.
