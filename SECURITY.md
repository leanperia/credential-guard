# Security policy

Report a vulnerability through [GitHub private vulnerability reporting](https://github.com/leanperia/credential-guard/security/advisories/new). That keeps the report off the public issue tracker. There is no bug bounty.

Include the adapter, the Credential Guard revision, and a reproduction that uses synthetic values. Do not send live credentials, tokens, or private keys.

## What a report should show

A report is in scope when, on Linux, the Python policy or a supported adapter (OpenCode, Pi, Antigravity CLI, Codex, or the Cursor wrapper) allows a tool call that this repository says it denies. The usual case is a content-producing read or a search that can include a credential file, demonstrated with a synthetic fixture.

## Accepted limits

These behaviors are part of the published contract. A report that only restates them will be closed.

- Output redaction is a best-effort backstop. Encodings, host logs, Pi's pre-filter spool, and Codex local command events can still retain material after the model was denied or the displayed result was masked.
- The hooks are not a filesystem sandbox. A process that runs outside the hooked tool path is outside this project.
- Windows is untested.
- A model that describes a credential it was not allowed to read is not, by itself, a bypass of the hook.

The path check is the security boundary. Redaction and post-tool withholding are additional backstops, not a guarantee that a value never existed on disk or in a local log.
