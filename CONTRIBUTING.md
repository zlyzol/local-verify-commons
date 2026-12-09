# Contributing to `local-verify-commons`

Contributions are welcome under the MIT license.

## Engineering Rules

1. **Zero custody & zero telemetry:** Never require private spending or viewing keys to leave the local machine; never phone home to external analytics or web APIs.
2. **Deterministic verification:** Every address narrowing, memo check, receipt signature check, and recovery verdict must be deterministic and covered by unit tests.
3. **Clean checks:** Run `go vet ./...` and `go test -count=1 -race ./...` before submitting a PR.
