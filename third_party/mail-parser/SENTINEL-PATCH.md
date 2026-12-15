# mail-parser 0.11.9, patched for Sentinel

Upstream: https://github.com/stalwartlabs/mail-parser (crates.io `mail-parser` 0.11.9), Apache-2.0 OR MIT (see `LICENSES/`). Vendored here with its `src/`, `README.md` and `LICENSES/` only (the upstream test resources and examples are left out), and used in place of the crates.io release through `[patch.crates-io]` in the root `Cargo.toml` and `desktop/Cargo.toml`.

## Why

Finding F-14 (docs/FINDINGS.md): Sentinel must not leave message content in freed heap memory. The quoted-printable decoders started from a small buffer (128 bytes for a body part, 64 for an encoded word in a header) and let it grow. Each time a `Vec` grows, the allocator copies it and frees the old block, which still holds the decoded text so far; Sentinel cannot overwrite a block the library has already freed. The base64 decoder already sized its buffer up front and was clean.

## Change

Only `src/decoders/quoted_printable.rs`, two buffer sizes, marked "Sentinel patch":

- `decode_quoted_printable_mime`: capacity twice the input up to the next boundary (the decoded output is at most that: a bare `\n` after a `\r` becomes `\r\n`; everything else shrinks or stays).
- `decode_quoted_printable_word`: capacity the input up to the closing `?=` (Q-encoding never grows).

Decoding is unchanged. Measured with `crates/sentinel-mail/tests/heap_residue.rs` (see docs/FINDINGS.md, F-14).

## Updating

Replace `src/` with the new upstream release, apply the two changes again, rerun the heap residue test, and send the change upstream so this copy can be dropped.
