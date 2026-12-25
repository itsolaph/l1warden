# L1Warden

**Deterministic public safety report cards for Avalanche L1s.**

L1Warden is an open-source, zero-dependency CLI scanner and static observatory that audits Avalanche L1s directly against the P-Chain and each L1's EVM RPC. Unlike general throughput dashboards (TPS, TVL, validator counts), L1Warden focuses on **structural trust assumptions and failure modes unique to Avalanche**:

1. **ACP-77 Continuous P-Chain Fee Runway (`E01`)** — computes each validator's exact remaining P-Chain AVAX runway at the ACP-77 minimum floor (`512 nAVAX/sec`, ~1.327 AVAX/month) and calculates **Quorum Halt Runway**: the day cumulative depleted weight reaches ≥33.4%.
2. **DeactivationOwner Halt Concentration (`E02`)** — detects when a single `1-of-1` P-Chain address holds `deactivationOwner` authority over ≥33.4% of validator weight (allowing one compromised key to halt consensus).
3. **Validator Set & Warp Quorum Resistance (`V01`–`V03`)** — computes active validator count, liveness Nakamoto coefficient (≥33.4% halt), and Warp/ICM forgery Nakamoto coefficient (≥67% default Warp quorum).
4. **ValidatorManager Custody (`G01`)** — reads P-Chain `managerAddress` + `managerChainID`, inspects `owner()` and EIP-1967 proxy admin slots on the L1, and classifies governance as **EOA**, **Safe Multisig (`M-of-N`)**, **TimelockController**, or **Contract**.
5. **Subnet-EVM Stateful Precompiles & ICM (`I01`, `S01`)** — probes `0x0200…003` (`FeeManager`), `0x0200…004` (`RewardManager`), `0x0200…005` (`WarpMessenger`), and canonical `TeleporterMessenger` (`0x253b2784c75e510dD0fF1da844684a1aC0aa5fcf`).

Fields that are not exposed by public RPCs are explicitly labeled `UNKNOWN` and never guessed.

## Live Observatory

Browse the latest mainnet report cards at **[itsolaph.github.io/l1warden](https://itsolaph.github.io/l1warden/)**.

## Quickstart (Zero Dependencies)

Requires Python 3.10+ (stdlib only — no `pip install` needed):

```bash
# Scan all mainnet Avalanche L1s listed in Glacier and write a JSON report
python3 scanner/l1warden.py --out docs/data/mainnet-report.json --delay 6.5

# Resume an interrupted or rate-limited scan (reuses already-reachable RPCs)
python3 scanner/l1warden.py --out docs/data/mainnet-report.json --resume --delay 6.5

# Run unit tests
python3 -m unittest discover -s tests -v
```

## Neutral Disclosure Policy

Sovereign administration (such as a single operator EOA or mutable fee precompile) is a valid architectural choice during early L1 rollout. L1Warden documents verifiable on-chain trust assumptions using a transparent, reproducible methodology so users, builders, and bridge integrators can inspect the exact state of each L1. L1 teams can open an issue or PR to submit updated RPC endpoints or document off-chain multisig/timelock custody.

## License

[MIT](LICENSE)
