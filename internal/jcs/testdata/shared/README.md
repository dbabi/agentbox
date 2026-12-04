# Shared JCS vectors

Every RFC 8785 encoder in agentbox must give these results byte for byte: `internal/jcs` here, and the phone page's
encoder in its own tests.

- `<name>.json` is an input, and `<name>.jcs` is its canonical form, with no trailing newline.
- `refuse-<name>.json` must be refused: a repeated name, invalid UTF-8, a lone surrogate, data after the value, a
  number past float64's range, or text that is not JSON. `JSON.parse` takes some of these (repeated names, lone
  surrogates, and an overflow it reads as `Infinity`), so an encoder that starts from it needs its own checks.
