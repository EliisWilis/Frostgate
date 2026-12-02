# Issue backlog: skills and tools

This file holds proposals that are not yet filed as GitHub issues. The local
repository has no configured remote and `gh` is unavailable, so the templates in
`.github/ISSUE_TEMPLATE/` are ready but no issue has been created.

When a remote is added, file each accepted proposal with the matching template.
Do not paste secrets, customer data, or raw prompts into an issue.

## Skill proposals

| Candidate | Purpose | Permissions | Status |
|---|---|---|---|
| `repo-review` | Read a project, summarize architecture, and flag risky changes. | Read files, call LLM | Proposed |
| `test-triage` | Run a bounded test command and summarize failures. | Read files, local command | Needs threat model |
| `dependency-audit` | Inspect lockfiles and report known-risky packages without installing. | Read files, network | Needs review |
| `release-notes` | Draft release notes from a bounded Git range. | Read files, local command | Proposed |
| `threat-model` | Generate a threat model from a repository and its docs. | Read files, call LLM | Proposed |
| `config-review` | Review Frostgate YAML for unsafe combinations. | Read files | Proposed |

External bug-bounty skill collections are installed in the user's global
opencode directory, not in this repository. They are not proposed for vendoring
here; any future inclusion needs license and provenance review.

## Tool proposals

| Candidate | Purpose | Effects | Status |
|---|---|---|---|
| `find_files` | Bounded glob search under `project_root`. | Read only | Proposed |
| `read_multiple` | Read a bounded set of files in one call. | Read only | Proposed |
| `json_query` | Query a bounded JSON file with a simple path expression. | Read only | Proposed |
| `csv_preview` | Show a bounded preview of a CSV file. | Read only | Proposed |
| `git_diff` | Show a bounded diff for a safe revision range. | Read only, local command | Needs threat model |
| `tree` | Print a bounded directory tree. | Read only | Proposed |

## Review rules

- Default to read-only. Writes, command execution, and network access require an
  explicit threat model, containment plan, and audit design.
- Every tool must have byte, entry, match, and time bounds.
- Every tool must refuse sensitive paths, symlinks that escape the root, `.git`,
  binary content, and unknown arguments.
- Tool results are untrusted model input and must still pass through the normal
  ingress redaction and egress inspection path.
- Audit records must stay metadata-only.
