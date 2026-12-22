# AGENTS.md

Security tools and documents for the Nethesis and NethServer products.
The GitHub repository is still `NethServer/nh-sbom`; it will be renamed
`security`. Use the current name in code and links until that happens.

## What exists and what is planned

| Part | State |
|---|---|
| SBOM upload: `scripts/sbom-uploader.py`, its workflow | Exists |
| `sheets/`: product security sheets | In progress, drafts |
| `docs/superpowers/specs/`: designs | Exists |
| CVE list: `scripts/cve-report.py`, `data/cves.json`, its workflow | Exists |
| Security site: `ui/`, published by the workflow of the CVE list | Exists, not online yet |
| Pull request checks: `.github/workflows/checks.yml` | Exists |

Read `docs/superpowers/specs/2026-12-22-cve-report-design.md` before any work
on the CVE list or the site. When you change what this file describes, update
it in the same pull request.

## Safety rules

This repository is public, history included. These rules also apply to
commits, branch names, issues and pull requests.

- Never write in it: content or existence of draft advisories, names of
  private repositories, secrets, internal hosts, customer data, people's names.
- Your `gh` login may see private things. Use only what an anonymous visitor
  can see; if you are not sure, ask.
- Never describe how to exploit a flaw that is not fixed yet, and do not open
  an issue for it. Tell the user, who will use a private advisory.
- Code that publishes data reads only advisories with `state == "published"`,
  from public repositories. It skips repositories that are private or not found.
- Show text that comes from GitHub as plain text, never as HTML.
- Use made-up data in tests and examples (`example.org`, `192.0.2.0/24`).

If you find a breach of these rules already in the repository, report it to
the user privately. Do not point it out in a commit or an issue.

## SBOM upload

Python 3 and `requests`. **There is no dry run**: do not run it against the real
services unless the user asks. Run it from `scripts/`:

```bash
# Send the SBOMs of the latest releases to Dependency Track
GITHUB_TOKEN=$(gh auth token) DEPENDENCY_TRACK_TOKEN=... ./sbom-uploader.py \
  --dependency-track-api-url "$DEPENDENCY_TRACK_URL" \
  --repos-file sbom-repositories.json --log-level INFO
```

- `sbom-uploader.py` always needs `--dependency-track-api-url`, even if
  `--help` shows it as optional. It skips a repository when Dependency Track
  already has its latest release tag.
- In `sbom-repositories.json`, each group name is also the name of a top-level
  Dependency Track project: renaming a group creates a new project. The CVE list
  uses the groups too, see `groups` in `cve-products.json`.
- Other systems start the workflows by file name. Do not rename the workflow
  files without asking.
- GitHub turns off scheduled workflows after 60 days without activity. Run
  `gh workflow list --all` before saying that a check runs every night.

## CVE list

```bash
# From the root. Only reads from GitHub, and writes data/cves.json
GITHUB_TOKEN=$(gh auth token) ./scripts/cve-report.py
```

- Read the warnings: they tell which labelled issues are skipped or incomplete.
- Never edit `data/cves.json` by hand: the nightly job writes it again. To
  change an entry, change the advisory or the issue on GitHub, if the user asks.
- `scripts/cve-products.json` gives the product names. Add an advisory ID to it
  only after the advisory is published: the ID alone reveals a draft.
- The nightly job commits to `main`. It is the only exception to the rule below
  on pushes.

## Security site

Vue 3, TypeScript, Tailwind CSS 4 and `@nethesis/vue-components`, in `ui/`.
Node.js 22.13 or later.

```bash
cd ui
npm ci --ignore-scripts
npm run dev
```

- Every text goes in both `src/i18n/en/` and `src/i18n/it/translation.json`.
- Addresses are relative and the routes are in the hash, because the site is
  published under a sub-path. Keep them so.
- Sheets are read from `sheets/` at build time. Only the file names listed in
  `src/lib/documents.ts` are published; `TEMPLATE.md` must never be.
- `ToolbarMenu.vue` and `LanguageSwitcher.vue` replace library menus that do not
  work with the keyboard. Test with the keyboard before going back to them.
- Actions in the workflows are pinned to a commit, with the version in a comment.

## Security sheets

One file per product, from `sheets/TEMPLATE.md`: Italian in `sheets/it/`,
English in `sheets/en/` with the same file name.

- Italian is the official version, English is a translation. Once the English
  file exists, change both in the same pull request.
- No proof, no claim. Accept official product documentation, public source
  code, or a confirmation given by the user. The handbook
  (https://handbook.nethserver.org) says what should happen, not that it does.
- The proof list is private and stays outside this repository. Do not add it,
  link it or quote it. If you cannot see it, give the proof to the user.
- Leave unknown facts as placeholders in [square brackets]. Never invent dates,
  times, places, numbers or certifications.
- Keep the section numbers and titles of the template, and its common wording
  in sections 4, 5 and 8. If that wording is false for a product, change it in
  that sheet and tell the user.
- Say what is on by default, what must be turned on, and what needs a
  subscription. No absolute promises ("sempre", "garantito", "totale").
- Short, plain sentences for partners, no marketing. Two or three printed pages.
- Keep the draft notice until the user says that the sheet is approved.

## Commits and pull requests

- Commit, push or open a pull request only when the user asks. Never push to
  `main`: use a branch and a pull request.
- Conventional Commits, in English: subject up to 50 characters, body lines up
  to 72, and a body that says what changes and why.
- End the message with `Assisted-by: AGENT_NAME:MODEL_VERSION`. Agents never
  add `Signed-off-by`, nor `Co-Authored-By` for themselves.

Skills from https://github.com/NethServer/agents, to use when available:
`conventional-commit` before a commit, `nethserver-pr` for pull requests,
`nebula-frontend` for `ui/`.

## Before finishing

`checks.yml` runs the script tests and the site checks on every pull request. Run
what applies, from the root of the repository:

```bash
# Scripts parse, repository list is valid JSON
python3 -c 'import ast,glob; [ast.parse(open(f).read(), f) for f in glob.glob("scripts/*.py")]'
python3 -m json.tool scripts/sbom-repositories.json > /dev/null

# Script tests
python3 -m unittest discover -s scripts/tests

# Site: lint, tests, type-check and build
(cd ui && npm run lint && npm test && npm run build)

# Placeholders still open in the sheets
grep -rn '\[[^]]*\]' sheets/
```

Then read your whole diff again against the safety rules, and tell the user
what you could not check.
