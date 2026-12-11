# Encrypted boundary builds

This public repository contains generic build automation, public tests, and an
age public recipient. Application source stays in the private
`perry-999-nice/douyin-redpacket-module` repository. Do not commit source, IPA
files, decrypted logs, account data, source credentials, or a private age identity
here.

Only the repository owner can start or rerun **Actions → Encrypted boundary
build → Run workflow**, from reviewed `main`. The workflow and driver check the
manual event, repository, branch, workflow ref, original actor and rerun actor.
There are no automatic triggers, caches, releases, or Apple signing credentials.
The public tests run before a private source credential is supplied.

## First use

1. Run `sample-success` on `main`, download its `encrypted-build` artifact, and
   confirm that the existing local age identity decrypts it.
2. Run `sample-failure`. This run deliberately fails but still provides an
   encrypted diagnostic artifact. Confirm that the public driver log contains
   only fixed stage/result lines and no `SYNTHETIC_PRIVATE_FAILURE` marker.
   Samples emit an unmasked marker on both streams and try GitHub file-command
   writes; they do not look up a source credential or fetch private source.
3. Set the Actions secret `XZR_SOURCE_READ_TOKEN` to a short-lived fine-grained
   token selecting **only** `perry-999-nice/douyin-redpacket-module`, with
   **Contents: read-only** and GitHub's required metadata access. Do not copy a
   credential from another project or post its value in issues or logs.
4. Select `private` and a reviewed, complete 40-character private source commit
   SHA. Run only trusted source and dependencies. Old workflow runs retain their
   old code; review current `main` rather than rerunning an obsolete revision.

The workflow uses a standard Intel `macos-15-intel` runner and checks the
architecture of the downloaded age tool. The private script is the only build
entry point:

```sh
bash scripts/cloud-build.sh /absolute/empty-output-directory
```

The build receives only an allowlisted environment, plus the noncredential
`XZR_SOURCE_SHA`, `XZR_WORKFLOW_SHA`, `XZR_RUN_ID`, `XZR_RUN_ATTEMPT`, and fixed
`XZR_SOURCE_TRANSPORT=github-archive` metadata. GitHub archives contain no `.git`;
the wrapper records the exact requested commit and archive hash without inventing
a Git working-tree check.
It does not inherit a source/GitHub token, GitHub file-command path, artifact
runtime token, or OIDC credential. Detailed stdout, stderr, and exceptions are
captured in the private log. The source credential is used only for the fixed
GitHub HTTPS archive request; redirect hosts are limited to GitHub API and
codeload, and Authorization is removed before a codeload redirect.
Source credentials must be nonempty printable ASCII strings with no whitespace
or control characters. Validation never echoes the value. Source-fetch failures
record only the fixed `source: failure` status, including inside the encrypted
log; raw HTTP/header exceptions and their chained tracebacks are never recorded.

## Download and verify

The only uploaded file is `payload.tar.age` in the `encrypted-build` artifact,
retained for **one day**. Download it from the run's Actions page using your
authorized account. Decrypt with age v1.4.0 and the existing local identity:

```sh
age --decrypt -i /path/to/local-identity.txt -o payload.tar payload.tar.age
tar -tf payload.tar
```

The archive contains `manifest.json`, `logs/build.log`, and only these allowed
private output files when present:

- `artifacts/XZRRedPacketBoundary.dylib` (successful build only)
- `artifacts/manifest.json`
- `artifacts/toolchain.json`
- `artifacts/validation.json`
- `artifacts/SHA256SUMS.txt`

A successful private command must produce all five files. The wrapper rejects
other output names, directories, links, hardlinks, oversized files, and malformed
JSON. It never collects the source tree, native test executable, arbitrary build
directories, IPA files, or signing material. A failed build can provide its
encrypted log and allowed JSON/hash diagnostics, but cannot provide a candidate
boundary dylib. Collection, integrity, cleanup, or encryption failure disables
upload altogether.

The outer manifest records source SHA and source archive SHA-256, actual public
workflow SHA, automation checkout SHA, run/attempt, actual wrapper step results,
and the size/hash of every collected file. The inner records report Python
tests, native Objective-C behavior tests, iPhoneOS compilation, SDK/toolchain,
architecture, and static binary validation. Check both manifests and every hash
before treating a result as a build candidate. A boundary-only dylib does not
confirm host injection, private API compatibility, automatic claiming, or device
acceptance.

## Integrity and limits

The public recipient is reused from
[`jinror-build` at `8e9cf7d7426fa01f0bdbc9a075c0e858c4d23375`](https://github.com/perry-999-nice/jinror-build/blob/8e9cf7d7426fa01f0bdbc9a075c0e858c4d23375/recipient.txt).
Its exact file SHA-256 is pinned in the driver:
`838994b25339451366c8a35f0950724f406b708f5d8e6af124b10d0e781bf364`.
No private identity is stored here. Legitimate recipient rotation requires a
reviewed fingerprint update and a successful local decryption sample.

The workflow pins action commits and verifies the age v1.4.0 darwin-amd64 archive
SHA-256. The driver checks age's version and fingerprints the executable and
recipient before building and again around encryption. Private scratch data must
be deleted successfully before an in-memory tar is sent to age's stdin; no
plaintext tar is written. Encryption or cleanup failure cannot set the upload
gate. Failed encryption leaves no publishable partial or final artifact.

Limits: 256 MiB compressed/expanded source file payload, 50,000 source members,
64 MiB per collected output, 32 MiB build log, and 128 MiB total collected tar.
Unsafe archive paths, links, special files, and duplicate members are rejected
before extraction, including negative member sizes and nonzero directory sizes.
These limits do not bound archive parser metadata, arbitrary
build disk usage, or background processes.

The wrapper is a privacy and integrity boundary, **not an OS sandbox**. Trusted
source scripts run under the same hosted-runner user and can use the network.
GitHub controls the runner; encryption protects uploaded results, not execution
from GitHub. Protect `main` against force pushes/deletion, keep credentials
restricted and expiring, review source/dependencies, and keep the local identity
backed up outside Git. Repository settings and secret configuration require
separate verification; the presence of this README does not configure them.

## Local public tests

```sh
python3 -B -m unittest discover -s .github/tests -v
```

Tests run real synthetic sample subprocesses but replace the unavailable age and
private build/network processes with explicit test doubles. They validate
packaging, provenance, command isolation, and failure handling; they do not prove
encryption, macOS compilation, or iPhone behavior. Real success/failure samples
and fixed-source cloud execution remain separate acceptance steps.

