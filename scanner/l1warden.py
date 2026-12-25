#!/usr/bin/env python3
"""
L1Warden — Deterministic Security & Governance Scanner for Avalanche L1s.

Pure Python 3 stdlib (zero pip dependencies). Reproducibly audits every
Avalanche L1's P-Chain validator economics (ACP-77 continuous fee runway,
deactivation-owner halt concentration, Nakamoto-33/67), ValidatorManager
governance (EOA vs Safe Multisig vs Timelock), Subnet-EVM stateful precompiles
(0x0200...000-005), and ICM/Teleporter wiring.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

GLACIER_CHAINS_URL = "https://glacier-api.avax.network/v1/chains"
PCHAIN_RPC_URL = "https://api.avax.network/ext/bc/P"

# ACP-77 minimum continuous validator fee rate: 512 nAVAX/sec (~1.327 AVAX / 30d)
ACP77_MIN_FEE_NAVAX_PER_SEC = 512
NAVAX_PER_DAY = ACP77_MIN_FEE_NAVAX_PER_SEC * 86400  # 44,236,800 nAVAX/day
NAVAX_PER_AVAX = 1_000_000_000

# Canonical Avalanche Subnet-EVM Stateful Precompile & ICM addresses
PRECOMPILES = {
    "contractDeployerAllowList": "0x0200000000000000000000000000000000000000",
    "nativeMinter": "0x0200000000000000000000000000000000000001",
    "txAllowList": "0x0200000000000000000000000000000000000002",
    "feeManager": "0x0200000000000000000000000000000000000003",
    "rewardManager": "0x0200000000000000000000000000000000000004",
    "warpMessenger": "0x0200000000000000000000000000000000000005",
}
TELEPORTER_MESSENGER = "0x253b2784c75e510dD0fF1da844684a1aC0aa5fcf"

# Standard EVM function selectors & EIP-1967 slots
SEL_OWNER = "0x8da5cb5b"
SEL_ADMIN = "0xf851a440"
SEL_SAFE_THRESHOLD = "0xe75235b8"
SEL_SAFE_OWNERS = "0xa0e67e2b"
SEL_TIMELOCK_DELAY = "0xf27a0c92"
SEL_WARP_CHAIN_ID = "0x4213cf78"
SEL_FEE_CONFIG = "0x6280c8c8"
SEL_REWARD_ADDR = "0x0589b86c"
SEL_REWARD_ALLOWED = "0x97134e41"
SEL_READ_ALLOWLIST = "0xebfd5288"
EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"


def http_json(url: str, payload: Any = None, timeout: int = 12, retries: int = 4) -> Any:
    """HTTP GET/POST JSON with polite exponential backoff on 429/5xx."""
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Accept": "application/json",
    }
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data=data, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            last_err = e
            if e.code in (429, 502, 503, 504):
                time.sleep(1.2 * (2 ** attempt))
                continue
            raise
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(0.8 * (2 ** attempt))
                continue
            raise
    raise RuntimeError(f"HTTP failed after {retries} retries: {last_err}")


def pchain_rpc(method: str, params: dict[str, Any]) -> dict[str, Any]:
    res = http_json(PCHAIN_RPC_URL, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    if "error" in res:
        raise RuntimeError(f"P-Chain {method} error: {res['error']}")
    return res.get("result", {})


def evm_call_one(rpc_url: str, method: str, params: list[Any], timeout: int = 8) -> dict[str, Any]:
    """Single JSON-RPC call (Avalanche public subnet gateways reject or throttle batch arrays)."""
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    return http_json(rpc_url, payload, timeout=timeout, retries=2)


def evm_batch(rpc_url: str, calls: list[tuple[str, list[Any]]]) -> list[dict[str, Any]]:
    """Execute JSON-RPC calls sequentially with polite pacing so public L1 gateways don't 429."""
    out: list[dict[str, Any]] = []
    for idx, (method, params) in enumerate(calls):
        try:
            out.append(evm_call_one(rpc_url, method, params, timeout=8))
        except Exception as e:
            if idx == 0:
                raise
            out.append({"error": str(e)[:80]})
        time.sleep(0.25)
    return out


def decode_address(hex_word: str | None) -> str | None:
    if not hex_word or not isinstance(hex_word, str) or not hex_word.startswith("0x"):
        return None
    h = hex_word[2:].rjust(64, "0")
    if len(h) < 40:
        return None
    addr = "0x" + h[-40:].lower()
    return None if addr == ZERO_ADDR else addr


def decode_uint(hex_word: str | None) -> int | None:
    if not hex_word or not isinstance(hex_word, str) or not hex_word.startswith("0x") or len(hex_word) <= 2:
        return None
    try:
        return int(hex_word, 16)
    except ValueError:
        return None


def decode_address_array(hex_data: str | None) -> list[str]:
    if not hex_data or not hex_data.startswith("0x") or len(hex_data) < 2 + 128:
        return []
    raw = hex_data[2:]
    try:
        offset = int(raw[0:64], 16) * 2
        length = int(raw[offset : offset + 64], 16)
        addrs = []
        for i in range(min(length, 32)):
            word = raw[offset + 64 + i * 64 : offset + 128 + i * 64]
            if len(word) == 64:
                addrs.append("0x" + word[-40:].lower())
        return addrs
    except Exception:
        return []


def compute_nakamoto(weights: list[int], threshold_pct: float) -> int:
    """Minimum number of top-weighted entities strictly exceeding threshold_pct."""
    positive = sorted((w for w in weights if w > 0), reverse=True)
    total = sum(positive)
    if total == 0:
        return 0
    acc = 0
    for idx, w in enumerate(positive, start=1):
        acc += w
        if (acc * 100.0 / total) >= threshold_pct:
            return idx
    return len(positive)


def analyze_validators(validators: list[dict[str, Any]], is_l1: bool) -> dict[str, Any]:
    """Compute validator concentration, Nakamoto-33/67, ACP-77 runway, and deactivationOwner risk."""
    if not validators:
        return {
            "count": 0,
            "totalWeight": 0,
            "top1WeightPct": None,
            "nakamoto33": 0,
            "nakamoto67": 0,
            "minRunwayDays": None,
            "quorumHaltRunwayDays": None,
            "lowRunwayCount30d": 0,
            "deactivationMaxControlPct": None,
            "deactivationController": None,
            "deactivationSingleKeyHalt": False,
        }

    weights = [int(v.get("weight") or v.get("stakeAmount") or 0) for v in validators]
    total_weight = sum(weights)
    top1_pct = round(max(weights) * 100.0 / total_weight, 1) if total_weight > 0 else 0.0
    n33 = compute_nakamoto(weights, 33.4)
    n67 = compute_nakamoto(weights, 67.0)

    # ACP-77 continuous P-Chain balance runway (days)
    runway_pairs: list[tuple[float, int]] = []
    deact_weight: dict[str, int] = {}
    deact_threshold: dict[str, int] = {}

    for v, w in zip(validators, weights):
        bal_str = v.get("balance")
        if is_l1 and bal_str is not None:
            try:
                bal = int(bal_str)
                days = round(bal / NAVAX_PER_DAY, 1)
                runway_pairs.append((days, w))
            except ValueError:
                pass
        do = v.get("deactivationOwner")
        if isinstance(do, dict):
            addrs = sorted(do.get("addresses") or [])
            thr = int(do.get("threshold") or 1)
            if addrs:
                key = f"{thr}-of-{len(addrs)}:{addrs[0]}"
                deact_weight[key] = deact_weight.get(key, 0) + w
                deact_threshold[key] = thr

    min_runway = None
    quorum_halt_runway = None
    low_30d = 0
    if runway_pairs and total_weight > 0:
        runway_pairs.sort(key=lambda x: x[0])
        min_runway = runway_pairs[0][0]
        low_30d = sum(1 for d, _ in runway_pairs if d < 30.0)
        acc_w = 0
        for d, w in runway_pairs:
            acc_w += w
            if (acc_w * 100.0 / total_weight) >= 33.4:
                quorum_halt_runway = d
                break

    deact_max_pct = None
    deact_ctrl = None
    deact_single_halt = False
    if deact_weight and total_weight > 0:
        top_key, top_dw = max(deact_weight.items(), key=lambda kv: kv[1])
        deact_max_pct = round(top_dw * 100.0 / total_weight, 1)
        deact_ctrl = top_key
        if deact_max_pct >= 33.4 and deact_threshold.get(top_key, 1) == 1:
            deact_single_halt = True

    return {
        "count": len(validators),
        "totalWeight": total_weight,
        "top1WeightPct": top1_pct,
        "nakamoto33": n33,
        "nakamoto67": n67,
        "minRunwayDays": min_runway,
        "quorumHaltRunwayDays": quorum_halt_runway,
        "lowRunwayCount30d": low_30d,
        "deactivationMaxControlPct": deact_max_pct,
        "deactivationController": deact_ctrl,
        "deactivationSingleKeyHalt": deact_single_halt,
    }


def classify_address(rpc_url: str, addr: str | None) -> dict[str, Any]:
    """Classify an EVM governance address as EOA, Safe Multisig, Timelock, or Contract."""
    if not addr:
        return {"address": None, "kind": "UNKNOWN", "detail": "Not exposed on-chain"}
    try:
        res = evm_batch(
            rpc_url,
            [
                ("eth_getCode", [addr, "latest"]),
                ("eth_call", [{"to": addr, "data": SEL_SAFE_THRESHOLD}, "latest"]),
                ("eth_call", [{"to": addr, "data": SEL_SAFE_OWNERS}, "latest"]),
                ("eth_call", [{"to": addr, "data": SEL_TIMELOCK_DELAY}, "latest"]),
                ("eth_call", [{"to": addr, "data": SEL_OWNER}, "latest"]),
            ],
        )
        code = res[0].get("result", "0x") or "0x"
        if len(code) <= 2:
            return {"address": addr, "kind": "EOA", "detail": "Single Externally Owned Account"}

        safe_thr = decode_uint(res[1].get("result"))
        safe_owners = decode_address_array(res[2].get("result"))
        if safe_thr and safe_owners and 1 <= safe_thr <= len(safe_owners):
            return {
                "address": addr,
                "kind": "SAFE_MULTISIG",
                "threshold": safe_thr,
                "ownersCount": len(safe_owners),
                "detail": f"Safe Multisig ({safe_thr}-of-{len(safe_owners)})",
            }

        tl_delay = decode_uint(res[3].get("result"))
        if tl_delay is not None and tl_delay > 0 and tl_delay < 365 * 86400:
            hours = round(tl_delay / 3600.0, 1)
            return {
                "address": addr,
                "kind": "TIMELOCK",
                "minDelaySeconds": tl_delay,
                "detail": f"TimelockController ({hours}h delay)",
            }

        sub_owner = decode_address(res[4].get("result"))
        if sub_owner:
            return {
                "address": addr,
                "kind": "CONTRACT_OWNED",
                "subOwner": sub_owner,
                "detail": f"Contract (owner {sub_owner[:10]}...)",
            }
        return {"address": addr, "kind": "CONTRACT", "detail": "Smart contract (type unverified)"}
    except Exception as e:
        return {"address": addr, "kind": "UNKNOWN", "detail": f"Probe error: {str(e)[:60]}"}


def evaluate_checks(record: dict[str, Any]) -> tuple[list[dict[str, Any]], int, str]:
    """Run deterministic security & governance checks and compute a transparent 0-100 score."""
    checks: list[dict[str, Any]] = []
    val = record["validators"]
    pchain = record["pchain"]
    evm = record["evm"]
    gov = record["validatorManagerGov"]

    def add(cid: str, category: str, title: str, status: str, evidence: str, weight: int) -> None:
        checks.append(
            {
                "id": cid,
                "category": category,
                "title": title,
                "status": status,  # PASS | WARN | CRITICAL | UNKNOWN
                "evidence": evidence,
                "weight": weight,
            }
        )

    # 1. Sovereign ACP-77 Conversion
    if pchain["isL1"]:
        add("P01", "Architecture", "ACP-77 Sovereign L1 Conversion", "PASS", f"Converted L1 (conversionID {pchain['conversionID'][:12]}...)", 8)
    else:
        thr = pchain.get("threshold", "?")
        ck = len(pchain.get("controlKeys") or [])
        add("P01", "Architecture", "ACP-77 Sovereign L1 Conversion", "WARN", f"Legacy permissioned subnet (threshold {thr}-of-{ck} control keys)", 8)

    # 2. Validator Count
    vc = val["count"]
    if vc >= 10:
        add("V01", "Validators", "Active Validator Set Size", "PASS", f"{vc} active validators on P-Chain", 12)
    elif vc >= 5:
        add("V01", "Validators", "Active Validator Set Size", "WARN", f"{vc} active validators (small set; target >=10)", 12)
    elif vc > 0:
        add("V01", "Validators", "Active Validator Set Size", "CRITICAL", f"Only {vc} active validator(s) on P-Chain", 12)
    else:
        add("V01", "Validators", "Active Validator Set Size", "UNKNOWN", "No active validators returned by P-Chain", 12)

    # 3. Nakamoto-33 (Liveness / Halt Resistance)
    n33 = val["nakamoto33"]
    if n33 >= 4:
        add("V02", "Validators", "Liveness Nakamoto Coefficient (>33.4%)", "PASS", f"Requires >= {n33} validators to halt consensus", 12)
    elif n33 >= 2:
        add("V02", "Validators", "Liveness Nakamoto Coefficient (>33.4%)", "WARN", f"Only {n33} validators control >=33.4% weight", 12)
    elif n33 == 1:
        add("V02", "Validators", "Liveness Nakamoto Coefficient (>33.4%)", "CRITICAL", f"Single validator controls {val['top1WeightPct']}% weight (>=33.4% halt)", 12)
    else:
        add("V02", "Validators", "Liveness Nakamoto Coefficient (>33.4%)", "UNKNOWN", "Validator weights unavailable", 12)

    # 4. Nakamoto-67 (Warp/ICM Quorum Forgery Resistance)
    n67 = val["nakamoto67"]
    if n67 >= 7:
        add("V03", "ICM / Warp", "Warp Quorum Forgery Resistance (>=67%)", "PASS", f"Requires >= {n67} validators to forge a 67% Warp signature", 12)
    elif n67 >= 4:
        add("V03", "ICM / Warp", "Warp Quorum Forgery Resistance (>=67%)", "WARN", f"{n67} validators can meet 67% Warp quorum", 12)
    elif n67 > 0:
        add("V03", "ICM / Warp", "Warp Quorum Forgery Resistance (>=67%)", "CRITICAL", f"Only {n67} validator(s) can meet 67% Warp quorum", 12)
    else:
        add("V03", "ICM / Warp", "Warp Quorum Forgery Resistance (>=67%)", "UNKNOWN", "Validator weights unavailable", 12)

    # 5. ACP-77 Continuous P-Chain Fee Runway (Quorum Halt Risk)
    qhr = val["quorumHaltRunwayDays"]
    if not pchain["isL1"]:
        add("E01", "ACP-77 Runway", "P-Chain Fee Quorum-Halt Runway", "PASS", "Legacy subnet (no ACP-77 continuous P-Chain balance depletion)", 14)
    elif qhr is None:
        add("E01", "ACP-77 Runway", "P-Chain Fee Quorum-Halt Runway", "UNKNOWN", "Validator balances not returned by P-Chain", 14)
    elif qhr >= 90:
        add("E01", "ACP-77 Runway", "P-Chain Fee Quorum-Halt Runway", "PASS", f"{qhr:.0f} days until >=33.4% weight runs out of P-Chain AVAX (min val: {val['minRunwayDays']:.0f}d)", 14)
    elif qhr >= 30:
        add("E01", "ACP-77 Runway", "P-Chain Fee Quorum-Halt Runway", "WARN", f"{qhr:.0f} days until >=33.4% weight depletes P-Chain balance ({val['lowRunwayCount30d']} val <30d)", 14)
    else:
        add("E01", "ACP-77 Runway", "P-Chain Fee Quorum-Halt Runway", "CRITICAL", f"Only {qhr:.1f} days until >=33.4% weight runs out of P-Chain AVAX — imminent halt risk", 14)

    # 6. ACP-77 Deactivation Owner Single-Key Halt Concentration
    if not pchain["isL1"]:
        add("E02", "ACP-77 Runway", "DeactivationOwner Halt Concentration", "PASS", "Not applicable to legacy subnets", 12)
    elif val["deactivationMaxControlPct"] is None:
        add("E02", "ACP-77 Runway", "DeactivationOwner Halt Concentration", "UNKNOWN", "No deactivationOwner metadata on P-Chain", 12)
    elif val["deactivationSingleKeyHalt"]:
        add("E02", "ACP-77 Runway", "DeactivationOwner Halt Concentration", "CRITICAL", f"1-of-1 key ({val['deactivationController']}) can deactivate {val['deactivationMaxControlPct']}% weight (>=33.4% halt)", 12)
    elif val["deactivationMaxControlPct"] >= 33.4:
        add("E02", "ACP-77 Runway", "DeactivationOwner Halt Concentration", "WARN", f"Multi-key controller ({val['deactivationController']}) covers {val['deactivationMaxControlPct']}% weight", 12)
    else:
        add("E02", "ACP-77 Runway", "DeactivationOwner Halt Concentration", "PASS", f"Max deactivationOwner concentration is {val['deactivationMaxControlPct']}% (<33.4%)", 12)

    # 7. ValidatorManager Contract Governance (Owner / ProxyAdmin)
    owner_kind = gov.get("owner", {}).get("kind", "UNKNOWN")
    admin_kind = gov.get("proxyAdmin", {}).get("kind", "UNKNOWN")
    if not pchain["isL1"]:
        add("G01", "Governance", "ValidatorManager Owner / ProxyAdmin", "WARN", "Legacy P-Chain control keys govern validators (no EVM ValidatorManager)", 12)
    elif "EOA" in (owner_kind, admin_kind):
        who = gov["owner"]["address"] if owner_kind == "EOA" else gov["proxyAdmin"]["address"]
        add("G01", "Governance", "ValidatorManager Owner / ProxyAdmin", "CRITICAL", f"Single EOA ({who[:10]}...) controls ValidatorManager / ProxyAdmin", 12)
    elif "TIMELOCK" in (owner_kind, admin_kind) or "SAFE_MULTISIG" in (owner_kind, admin_kind):
        det = gov["owner"]["detail"] if owner_kind in ("TIMELOCK", "SAFE_MULTISIG") else gov["proxyAdmin"]["detail"]
        add("G01", "Governance", "ValidatorManager Owner / ProxyAdmin", "PASS", f"Governed by {det}", 12)
    elif "CONTRACT" in (owner_kind, admin_kind) or "CONTRACT_OWNED" in (owner_kind, admin_kind):
        det = gov["owner"]["detail"] if owner_kind.startswith("CONTRACT") else gov["proxyAdmin"]["detail"]
        add("G01", "Governance", "ValidatorManager Owner / ProxyAdmin", "WARN", f"Contract governance ({det}) — verify timelock/multisig", 12)
    else:
        add("G01", "Governance", "ValidatorManager Owner / ProxyAdmin", "UNKNOWN", f"Manager {pchain.get('managerAddress') or 'n/a'} on chain {pchain.get('managerChainID', '')[:10]}... not readable via this L1 RPC", 12)

    # 8. Stateful Precompiles — Warp Messenger & Teleporter ICM
    if not evm["rpcReachable"]:
        add("I01", "ICM / Warp", "Warp Precompile & TeleporterMessenger", "UNKNOWN", "L1 EVM RPC unreachable during scan", 8)
    elif evm["warpEnabled"] and evm["teleporterDeployed"]:
        add("I01", "ICM / Warp", "Warp Precompile & TeleporterMessenger", "PASS", "Warp precompile active + canonical TeleporterMessenger deployed", 8)
    elif evm["warpEnabled"]:
        add("I01", "ICM / Warp", "Warp Precompile & TeleporterMessenger", "WARN", "Warp precompile active; canonical TeleporterMessenger not detected", 8)
    else:
        add("I01", "ICM / Warp", "Warp Precompile & TeleporterMessenger", "WARN", "Warp precompile inactive (isolated L1)", 8)

    # 9. Stateful Precompile — Dynamic Fee / Reward Admin Surface
    if not evm["rpcReachable"]:
        add("S01", "Precompiles", "FeeManager & RewardManager Surface", "UNKNOWN", "L1 EVM RPC unreachable", 10)
    else:
        active_priv = []
        if evm["feeManagerActive"]:
            active_priv.append("FeeManager (0x0200...003)")
        if evm["rewardManagerActive"]:
            active_priv.append(f"RewardManager (0x0200...004 -> {evm['rewardAddress'] or 'fee-recipients'})")
        if not active_priv:
            add("S01", "Precompiles", "FeeManager & RewardManager Surface", "PASS", "Static fee/reward config (no mutable FeeManager/RewardManager active)", 10)
        else:
            add("S01", "Precompiles", "FeeManager & RewardManager Surface", "WARN", "Mutable precompiles active: " + ", ".join(active_priv), 10)

    # Score calculation: PASS=100%, WARN=55%, UNKNOWN=50% (transparent), CRITICAL=0%
    score_map = {"PASS": 1.0, "WARN": 0.55, "UNKNOWN": 0.5, "CRITICAL": 0.0}
    total_w = sum(c["weight"] for c in checks) or 1
    earned = sum(c["weight"] * score_map[c["status"]] for c in checks)
    score = round(earned * 100.0 / total_w)

    crit_count = sum(1 for c in checks if c["status"] == "CRITICAL")
    if score >= 80 and crit_count == 0:
        grade = "A"
    elif score >= 65 and crit_count <= 1:
        grade = "B"
    elif score >= 50:
        grade = "C"
    else:
        grade = "D"

    return checks, score, grade


def scan_chain(chain: dict[str, Any]) -> dict[str, Any]:
    name = chain.get("chainName", "Unknown L1")
    chain_id = str(chain.get("chainId", ""))
    subnet_id = chain.get("subnetId", "")
    platform_chain_id = chain.get("platformChainId", "")
    rpc_url = chain.get("rpcUrl", "")
    explorer_url = chain.get("explorerUrl", "")

    # 1. P-Chain metadata
    pchain_info: dict[str, Any] = {
        "subnetId": subnet_id,
        "platformChainId": platform_chain_id,
        "isL1": False,
        "conversionID": "",
        "managerChainID": "",
        "managerAddress": "",
        "controlKeys": [],
        "threshold": None,
    }
    validators_raw: list[dict[str, Any]] = []
    try:
        ps = pchain_rpc("platform.getSubnet", {"subnetID": subnet_id})
        conv_id = ps.get("conversionID", "")
        is_l1 = bool(conv_id and conv_id != "11111111111111111111111111111111LpoYY")
        pchain_info.update(
            {
                "isL1": is_l1,
                "conversionID": conv_id,
                "managerChainID": ps.get("managerChainID", ""),
                "managerAddress": ps.get("managerAddress", ""),
                "controlKeys": ps.get("controlKeys") or [],
                "threshold": ps.get("threshold"),
            }
        )
        pv = pchain_rpc("platform.getCurrentValidators", {"subnetID": subnet_id})
        validators_raw = pv.get("validators") or []
    except Exception as e:
        pchain_info["error"] = str(e)[:120]

    val_summary = analyze_validators(validators_raw, pchain_info["isL1"])

    # 2. L1 EVM RPC batched probe
    evm_info: dict[str, Any] = {
        "rpcUrl": rpc_url,
        "rpcReachable": False,
        "blockNumber": None,
        "warpEnabled": False,
        "warpBlockchainID": None,
        "feeManagerActive": False,
        "rewardManagerActive": False,
        "rewardAddress": None,
        "teleporterDeployed": False,
    }
    vm_gov: dict[str, Any] = {
        "managerAddress": pchain_info["managerAddress"] or None,
        "owner": {"address": None, "kind": "UNKNOWN", "detail": "Not probed"},
        "proxyAdmin": {"address": None, "kind": "UNKNOWN", "detail": "Not probed"},
        "implementation": None,
    }

    if rpc_url:
        try:
            mgr = pchain_info["managerAddress"]
            same_chain_mgr = bool(mgr and pchain_info["managerChainID"] == platform_chain_id)
            calls: list[tuple[str, list[Any]]] = [
                ("eth_blockNumber", []),
                ("eth_call", [{"to": PRECOMPILES["warpMessenger"], "data": SEL_WARP_CHAIN_ID}, "latest"]),
                ("eth_call", [{"to": PRECOMPILES["feeManager"], "data": SEL_FEE_CONFIG}, "latest"]),
                ("eth_call", [{"to": PRECOMPILES["rewardManager"], "data": SEL_REWARD_ADDR}, "latest"]),
                ("eth_call", [{"to": PRECOMPILES["rewardManager"], "data": SEL_REWARD_ALLOWED}, "latest"]),
                ("eth_getCode", [TELEPORTER_MESSENGER, "latest"]),
            ]
            if same_chain_mgr:
                calls.extend(
                    [
                        ("eth_call", [{"to": mgr, "data": SEL_OWNER}, "latest"]),
                        ("eth_getStorageAt", [mgr, EIP1967_ADMIN_SLOT, "latest"]),
                        ("eth_getStorageAt", [mgr, EIP1967_IMPL_SLOT, "latest"]),
                    ]
                )

            res = evm_batch(rpc_url, calls)
            bn = decode_uint(res[0].get("result"))
            if bn is not None:
                evm_info["rpcReachable"] = True
                evm_info["blockNumber"] = bn

            warp_res = res[1].get("result", "")
            if isinstance(warp_res, str) and len(warp_res) == 66:
                evm_info["warpEnabled"] = True
                evm_info["warpBlockchainID"] = warp_res

            fee_res = res[2].get("result", "")
            if isinstance(fee_res, str) and len(fee_res) > 66:
                evm_info["feeManagerActive"] = True

            rew_addr = decode_address(res[3].get("result"))
            rew_allow = decode_uint(res[4].get("result"))
            if rew_addr or rew_allow == 1:
                evm_info["rewardManagerActive"] = True
                evm_info["rewardAddress"] = rew_addr

            tp_code = res[5].get("result", "0x") or "0x"
            evm_info["teleporterDeployed"] = len(tp_code) > 2

            if same_chain_mgr and len(res) >= 9:
                owner_addr = decode_address(res[6].get("result"))
                admin_addr = decode_address(res[7].get("result"))
                impl_addr = decode_address(res[8].get("result"))
                vm_gov["implementation"] = impl_addr
                if owner_addr:
                    vm_gov["owner"] = classify_address(rpc_url, owner_addr)
                if admin_addr:
                    vm_gov["proxyAdmin"] = classify_address(rpc_url, admin_addr)
        except Exception as e:
            evm_info["error"] = str(e)[:120]

    record = {
        "chainName": name,
        "chainId": chain_id,
        "explorerUrl": explorer_url,
        "description": (chain.get("description") or "").strip().split("\n")[0][:200],
        "pchain": pchain_info,
        "validators": val_summary,
        "evm": evm_info,
        "validatorManagerGov": vm_gov,
    }
    checks, score, grade = evaluate_checks(record)
    record["checks"] = checks
    record["score"] = score
    record["grade"] = grade
    record["criticalCount"] = sum(1 for c in checks if c["status"] == "CRITICAL")
    record["warnCount"] = sum(1 for c in checks if c["status"] == "WARN")
    return record


def main() -> int:
    parser = argparse.ArgumentParser(description="L1Warden — Deterministic Avalanche L1 Security & Governance Scanner")
    parser.add_argument("--out", default="data/mainnet-report.json", help="Output JSON report path")
    parser.add_argument("--limit", type=int, default=0, help="Limit number of mainnet L1s scanned (0 = all)")
    parser.add_argument("--delay", type=float, default=1.5, help="Polite delay (seconds) between chains")
    parser.add_argument("--resume", action="store_true", help="Reuse existing --out file and only rescan chains where EVM RPC was unreachable")
    args = parser.parse_args()

    existing_by_id: dict[str, dict[str, Any]] = {}
    if args.resume and os.path.exists(args.out):
        try:
            prev = json.load(open(args.out, encoding="utf-8-sig"))
            for row in prev.get("chains", []):
                if row.get("evm", {}).get("rpcReachable"):
                    existing_by_id[str(row.get("chainId"))] = row
            print(f"[L1Warden] Resume mode: keeping {len(existing_by_id)} already-reachable chains.", flush=True)
        except Exception:
            pass

    print("[L1Warden] Fetching mainnet Avalanche L1 directory from Glacier API...", flush=True)
    glacier = http_json(GLACIER_CHAINS_URL, timeout=15)
    chains = [
        c
        for c in glacier.get("chains", [])
        if c.get("isTestnet") is False and c.get("rpcUrl") and str(c.get("chainId")) != "43114"
    ]
    if args.limit > 0:
        chains = chains[: args.limit]
    print(f"[L1Warden] Found {len(chains)} mainnet non-C-Chain Avalanche L1s. Scanning...", flush=True)

    results: list[dict[str, Any]] = []
    for idx, ch in enumerate(chains, start=1):
        cid = str(ch.get("chainId", ""))
        if cid in existing_by_id:
            rec = existing_by_id[cid]
            results.append(rec)
            print(f"  [{idx:02d}/{len(chains):02d}] {rec['chainName']:<28} | CACHED (Grade {rec['grade']} {rec['score']})", flush=True)
            continue
        rec = scan_chain(ch)
        results.append(rec)
        v = rec["validators"]
        qhr = f"{v['quorumHaltRunwayDays']:.0f}d" if v["quorumHaltRunwayDays"] is not None else "n/a"
        print(
            f"  [{idx:02d}/{len(chains):02d}] {rec['chainName']:<28} | Grade {rec['grade']} ({rec['score']:>3}) | "
            f"L1={str(rec['pchain']['isL1']):<5} | val={v['count']:<3} | N33={v['nakamoto33']} | "
            f"haltRunway={qhr:<6} | crit={rec['criticalCount']} | rpc={'OK' if rec['evm']['rpcReachable'] else 'ERR'}",
            flush=True,
        )
        if idx < len(chains):
            time.sleep(args.delay)

    # Sort by score descending, then validator count descending
    results.sort(key=lambda r: (r["score"], r["validators"]["count"]), reverse=True)

    report = {
        "schemaVersion": "1.0.0",
        "generatedAtUtc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "acp77MinFeeNavaxPerSec": ACP77_MIN_FEE_NAVAX_PER_SEC,
        "summary": {
            "totalChains": len(results),
            "acp77L1Count": sum(1 for r in results if r["pchain"]["isL1"]),
            "rpcReachableCount": sum(1 for r in results if r["evm"]["rpcReachable"]),
            "totalCriticalFindings": sum(r["criticalCount"] for r in results),
            "singleKeyDeactivationHaltCount": sum(1 for r in results if r["validators"]["deactivationSingleKeyHalt"]),
            "lowRunwayQuorumCount": sum(
                1 for r in results if r["validators"]["quorumHaltRunwayDays"] is not None and r["validators"]["quorumHaltRunwayDays"] < 30
            ),
            "eoaValidatorManagerCount": sum(
                1
                for r in results
                if "EOA" in (r["validatorManagerGov"]["owner"]["kind"], r["validatorManagerGov"]["proxyAdmin"]["kind"])
            ),
            "avgScore": round(sum(r["score"] for r in results) / max(len(results), 1), 1),
        },
        "chains": results,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"[L1Warden] Saved report -> {args.out}", flush=True)
    print(f"[L1Warden] Summary: {json.dumps(report['summary'])}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
