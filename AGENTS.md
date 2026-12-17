# RS-Guard — Codex / ChatGPT

## Working in RS-Guard

Read [POLICY.md](POLICY.md) and the relevant section of [PORTING.md](PORTING.md). Treat historical handoff messages as context.

Replay allow and deny samples after moving to `rstd-regex`. Compare the matched rule and final decision.

Record any change in matching behavior before deployment.

`rstd-regex` への移行後に許可例と拒否例を再実行し、一致した規則と最終判定を比較します。

配備前に照合結果の変化を記録します。

Keep API changes backward compatible and versionless. Do not introduce REST. Report checks run and checks skipped. Keep existing translations aligned. Ask before adding README.japan.md.
