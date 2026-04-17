# Security policy

## Intended use

Eraser is a **defensive** repository hygiene tool. Only run it against repositories you are authorized to scan.

## Reporting vulnerabilities in Eraser

If you believe you have found a security vulnerability in Eraser itself (for example, a parsing bug that enables code execution, path traversal, or unsafe subprocess invocation), please report it privately to the repository maintainers with enough detail to reproduce.

Please do not file public issues for undisclosed security vulnerabilities.

## Secret handling

Eraser tries to default to **redacted** snippets. Features that can emit raw matched material (such as `--reveal` and parts of `rewrite --apply`) can leak secrets into your terminal session, shell history, CI logs, and crash dumps. Treat those flags as **highly sensitive**.

## `rewrite` safety

History rewriting is destructive for collaboration and can corrupt a repository if replace rules are wrong. Always:

- Rotate/revoke credentials first.
- Work from a fresh backup clone.
- Review generated replace lists carefully before running `git-filter-repo`.
