status: final
commit: 4afb241

ticker: done
Branch claude/w-ticker. Tested code tip 4afb241 (contains 77a1ecce); the only later commit is this report.

Done: #77 item 6, ticker protection. `spo pool register` (first, or with a changed ticker) and `offline execute`
ask a ticker-protection list and show: free / registered to another pool / not confirmed / no answer.
A reservation for another pool is acknowledged separately (also with --yes); a list that is down never blocks.
Spec SPO-XHOSTS IF-540, IF-542, SEC-543, OUT-540, INV-541; register H6 updated, TIC-1 added.

Tests on 4afb241: go test ./... exit 0, 137 packages ok, 0 failures; gofmt clean; build linux + darwin/arm64;
go vet; archtest -tags plainlayout; releasetags; spec coverage 0 errors; linkcheck 0 broken.
Not run: specctl lint (needs an upstream checkout).

Decisions:
- Off by default, no built-in host: `[tickers] url` switches it on (no point of centralisation).
- "OK" (upstream) = free; {"ticker","pool":null|"pool1..."}; other single printable line = not confirmed free;
  pages, multi-line, oversize, non-200 = no answer.
- Re-registration is not asked when pool state shows the same ticker or metadata hash.
- Merge conflicts were only in generated spec/domain/use-cases.md (regenerated). go.mod unchanged.

Only a real service can confirm: that an operator's list answers in one of the accepted forms
(tested against test/tickerstand only).
Outside scope: nothing found.
Issue items settled: #77 item 6.
