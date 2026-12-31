# secret-scan

A SHA-pinnable GitHub composite action that scans a repository's working tree
and whole git history for secrets with gitleaks, with no file exempt by its
path alone.

## Usage

Pin the action to a reviewed full commit SHA from this repository. The
`# vX.Y.Z` comment after the pin names the release carrying that SHA; the
version comment is documentation, never the pin itself, so do not substitute a
mutable branch or tag.

```yaml
name: secrets

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  gitleaks:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: Nitjsefnie-Actions/secret-scan@8d54261ed1a257d5619fb1c9f42428daf32c22bd # v1.3.3
```

### First run

The scan reads the whole history, so its first run can fail on a secret that
left the tree long ago. Before making the check required:

1. Rotate the secret, and remove it from the tree if it is still there.
2. Copy the value of each finding's `Fingerprint:` line from the log into a
   `.gitleaksignore` at the repository root, one per line.
3. Merge the pull request that adds the file. It stays red by design, as does
   the push of its merge: the list is read from the commit a change is judged
   against, so that no change can exempt its own finding.

From the next change on the listed findings are ignored, and the check can be
made required. Where it already is, merging that one pull request takes a
bypass.

## What it checks

`Nitjsefnie-Actions/secret-scan` runs gitleaks 8.30.1 on a Linux x64 runner
over the whole git history, so it needs a full-history checkout, and over the
checked-out working tree, every top-level entry but `.git`. No rule matches the
raw bytes of UTF-16 text, so each scan runs again over the UTF-16 content it
finds, little- or big-endian, with or without a byte-order mark, decoded to
UTF-8: the history scan over the commits adding it, at their paths, and the tree
scan over decoded copies, at theirs, though not over a tracked file the checkout
converted, whose blob the history scan reads. A history scan git cannot read in
full, as in a blobless clone whose origin cannot serve a blob, fails, naming
git's error. Both scans use the same config and ignore list, the tree scan
reports even when the history scan has findings, and a finding in either fails
the action; either way it puts back what it moves aside in the checkout,
`.git` included, so later steps see the tree it found, and what it cannot put
back fails the step and stays under `$RUNNER_TEMP`. Each writes a
gitleaks JSON report, `[]` when clean and the findings when red:
`$RUNNER_TEMP/secret-scan-report/history.json` and `tree.json`, for an
`actions/upload-artifact` step with `if: ${{ !cancelled() }}`, so it runs
after a red scan, and `path: ${{ runner.temp }}/secret-scan-report`. Secrets
are redacted there, but a history finding names its commit's author, email and
message. It then scans a Slack bot token it assembles at run time under that
config and fails unless the scan exits 1 with a `RuleID:` finding line, so a
config whose rules miss that token fails too, as does one whose allowlisted
paths match `.`, the tree itself, which would skip all of it. It then commits
that token, after a NUL byte, to a throwaway repository under `$RUNNER_TEMP` in a file
its `.gitattributes` marks `binary`, scans that history with the history
scan's flags and attributes but no report, and fails the same way unless it
is flagged, so a history scan that skips content git calls binary fails
too. It writes that token as UTF-16 too, to a file and to a commit, and fails
the same way unless each decoded scan flags it, and scans a history missing a
blob, failing unless gitleaks logs git's error there, as the history scan
needs to tell an unread history. It downloads the binary and that release's
default rules, each checked against its digest, and reads
`.gitleaks.toml` and `.gitleaksignore` from the commit the change is judged
against: a pull request's base, a push's previous tip, otherwise the default
branch's tip. A push whose previous tip is not in the checkout, as after a
force-push or a push creating a branch, reads the default branch's tip instead;
to the default branch itself, whose tip is the pushed change, a force-push
fetches the missing commit from `origin` by SHA. When `origin` does not serve
it, every scan runs with the default rules and no ignore list, a warning names
the commit, and a finding fails the run with an error naming it; a push creating
the default branch reads no trusted commit. It
refuses a config there that sets `[extend] path`. With no
config there, or one setting `useDefault = true`, it runs the default rules
without the allowlists that exempt a file by its path alone.

## Inputs

The action takes no inputs.

## Development and community

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, exact checks and commit
attribution. Use the shipped issue and PR templates. Participation follows
[Contributor Covenant 2.1](CODE_OF_CONDUCT.md). Report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md). Code is
Licensed under [MITNC-1.1](LICENSE) (MIT + No Capture). It gives the MIT permissions to everyone except the AI labs its section 2 excludes, and is source-available, not OSI open source. Versions published under MIT stay under [MIT](LICENSES/MIT.txt).
