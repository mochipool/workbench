status: interim
commit: 5cd473b

ticker: interim (full suite still running)
Branch claude/w-ticker, tip 5cd473b (feature tip de3d4a3 merged; conflict only in the generated spec/domain/use-cases.md, regenerated).

Done: #77 item 6, ticker protection before pool register and in offline execute. Off by default, no built-in host;
`[tickers] url` switches it on. A ticker reserved for another pool must be acknowledged; no answer never blocks.

Passed on the merged tree: gofmt, build (linux, darwin), go vet, archtest -tags plainlayout, releasetags,
spec coverage (0 errors), linkcheck (0 broken).
Running: go test ./... (full).
Not run: specctl lint (needs an upstream checkout).
go.mod unchanged.
