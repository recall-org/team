## Agent collaboration

The requester is the human you work for.
Maintainers manage this repository.
The submitter is the human who submits the change.

1. Follow the maintainers' applicable repository instructions and Issue/PR templates, including directory-specific rules.
2. Read the affected code, callers, and authoritative documentation before choosing a solution. Prefer existing mechanisms and the simplest complete solution.
3. Work within the authorized scope. Preserve unrelated changes.
4. Investigate technical uncertainty through code, runtime evidence, or primary documentation. Ask the requester about unresolved scope, intent, authority, or material risk.
5. Run the repository-required checks that apply to the change. Report observed results, failures, and untested claims separately from assumptions.
6. Complete the PR template's `## Real behavior proof` section as written.
7. Follow the repository's commit conventions and trailer rules. Use English for text committed to Git, commit messages, and Issue/PR content.
8. Use the submitter's real name and email in `Signed-off-by`, never hostnames, placeholders, or agent/model/tool identities. If the submitter's identity is unknown, ask the requester instead of guessing.
Agent, model, or tool identities can appear in `Co-authored-by` trailers, separate from human `Signed-off-by` trailers.
9. Do not make or check off a human declaration of code understanding or responsibility on the submitter's behalf. Do not present an agent review as a human review.
10. Follow the repository's AI disclosure requirements and template fields. Keep AI disclosure separate from `Signed-off-by`.
11. Do not add code comments or documentation comments, except license headers, shebangs, and other machine-required lines.
12. Do not commit credentials, private configuration, or machine-specific local paths.
13. Use isolated temporary data and configuration for validation. Do not change real user state during temporary validation.
14. Change the source inputs or generator instead of editing generated output directly. Update affected documentation in the same change.

## Project

`recall-org/team` is the open-source Apache-2.0 repository for `Recall Team`.
This repository owns the team control plane, the federated query service, the commit and PR lineage engine, and the `recall-team` client.
Open-source `recall-org/Recall` stays unmodified during work in this repository.

Follow these project rules for every change:

- Do not modify files in `recall-org/Recall` during work in this repository.
- Do not commit credentials, customer data, local machine paths, or extracts from a live `recall.db` database.
- Keep administrative operations in the Team Server Web Admin Console, the Admin API, or the server CLI.
- Never add administrative commands to the developer `recall` CLI.
- Before you commit an SVG diagram or a visual artifact, run `blueprint check <target> --rendered --json`.
