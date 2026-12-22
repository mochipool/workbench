status: interim
commit: 3e6af72 (feature tip 572d438 and claude/w-collect 65929fc merged in)

# Worker review6: COL-4, a shared wallet pays over a session

The review is done and four findings are fixed (X15 to X18, see docs/development/security-review-2026-12.md, area R). The full checks are still running on this commit: do not merge COL-4 before the final report.

X15 changes the operator's command: `spo party scope PEER --key-role payment --shared-wallet NAME`, in place of `--unscoped`.
