(() => {
  let reportData = null;
  let activeFilter = "all";
  let searchQuery = "";
  let sortBy = "score";

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function statusBadge(status, label) {
    const cls =
      status === "PASS" ? "badge-pass" :
      status === "WARN" ? "badge-warn" :
      status === "CRITICAL" ? "badge-crit" : "badge-unknown";
    return `<span class="badge ${cls}">${esc(label || status)}</span>`;
  }

  function formatRunway(chain) {
    const v = chain.validators;
    if (!chain.pchain.isL1) return `<span class="badge badge-unknown">Legacy</span>`;
    if (v.quorumHaltRunwayDays == null) return `<span class="badge badge-unknown">UNKNOWN</span>`;
    const d = Math.round(v.quorumHaltRunwayDays);
    const cls = d < 30 ? "badge-crit" : d < 90 ? "badge-warn" : "badge-pass";
    return `<span class="badge ${cls}">${d}d halt</span><div class="chain-meta">min ${Math.round(v.minRunwayDays)}d</div>`;
  }

  function formatDeact(chain) {
    const v = chain.validators;
    if (!chain.pchain.isL1) return `<span class="badge badge-unknown">N/A</span>`;
    if (v.deactivationMaxControlPct == null) return `<span class="badge badge-unknown">UNKNOWN</span>`;
    if (v.deactivationSingleKeyHalt) {
      return `<span class="badge badge-crit">1-of-1 (${v.deactivationMaxControlPct}%)</span>`;
    }
    if (v.deactivationMaxControlPct >= 33.4) {
      return `<span class="badge badge-warn">Multi (${v.deactivationMaxControlPct}%)</span>`;
    }
    return `<span class="badge badge-pass">Safe (${v.deactivationMaxControlPct}%)</span>`;
  }

  function formatGov(chain) {
    if (!chain.pchain.isL1) return `<span class="badge badge-warn">P-Chain Keys</span>`;
    const o = chain.validatorManagerGov.owner || {};
    const a = chain.validatorManagerGov.proxyAdmin || {};
    const primary = o.kind && o.kind !== "UNKNOWN" ? o : a;
    if (!primary.kind || primary.kind === "UNKNOWN") {
      return `<span class="badge badge-unknown">UNKNOWN</span>`;
    }
    if (primary.kind === "EOA") return `<span class="badge badge-crit">EOA</span>`;
    if (primary.kind === "SAFE_MULTISIG") return `<span class="badge badge-pass">Safe ${primary.threshold}/${primary.ownersCount}</span>`;
    if (primary.kind === "TIMELOCK") return `<span class="badge badge-pass">Timelock</span>`;
    return `<span class="badge badge-warn">Contract</span>`;
  }

  function formatPrecompiles(chain) {
    const e = chain.evm;
    if (!e.rpcReachable) return `<span class="badge badge-unknown">RPC Offline</span>`;
    const pills = [];
    if (e.warpEnabled) pills.push(`<span class="badge badge-pass">Warp</span>`);
    if (e.teleporterDeployed) pills.push(`<span class="badge badge-pass">ICM</span>`);
    if (e.feeManagerActive) pills.push(`<span class="badge badge-warn">FeeMgr</span>`);
    if (e.rewardManagerActive) pills.push(`<span class="badge badge-warn">RewardMgr</span>`);
    if (!pills.length) pills.push(`<span class="badge badge-unknown">Minimal</span>`);
    return `<div class="pill-list">${pills.join("")}</div>`;
  }

  function renderTable() {
    if (!reportData) return;
    let list = [...reportData.chains];

    if (activeFilter === "acp77") list = list.filter((c) => c.pchain.isL1);
    else if (activeFilter === "critical") list = list.filter((c) => c.criticalCount > 0);
    else if (activeFilter === "icm") list = list.filter((c) => c.evm.teleporterDeployed);

    if (searchQuery) {
      const q = searchQuery.toLowerCase();
      list = list.filter(
        (c) =>
          c.chainName.toLowerCase().includes(q) ||
          String(c.chainId).includes(q) ||
          (c.pchain.subnetId || "").toLowerCase().includes(q)
      );
    }

    if (sortBy === "score") list.sort((a, b) => b.score - a.score || b.validators.count - a.validators.count);
    else if (sortBy === "score_asc") list.sort((a, b) => b.criticalCount - a.criticalCount || a.score - b.score);
    else if (sortBy === "validators") list.sort((a, b) => b.validators.count - a.validators.count);
    else if (sortBy === "runway") {
      list.sort((a, b) => {
        const ra = a.validators.quorumHaltRunwayDays ?? 99999;
        const rb = b.validators.quorumHaltRunwayDays ?? 99999;
        return ra - rb;
      });
    }

    const tbody = $("table-body");
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-row">No Avalanche L1s match the current filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = list
      .map((c) => {
        const v = c.validators;
        return `
          <tr data-chain="${esc(c.chainId)}">
            <td>
              <span class="chain-name">${esc(c.chainName)}</span>
              <span class="chain-meta">
                <span>ID ${esc(c.chainId)}</span>
                <span>${c.pchain.isL1 ? "ACP-77 L1" : "Legacy Subnet"}</span>
              </span>
            </td>
            <td>
              <div class="grade-box">
                <span class="grade-letter grade-${esc(c.grade)}">${esc(c.grade)}</span>
                <span class="mono">${c.score}/100</span>
              </div>
            </td>
            <td class="mono">
              ${v.count} val
              <div class="chain-meta">N33=${v.nakamoto33} · N67=${v.nakamoto67}</div>
            </td>
            <td>${formatRunway(c)}</td>
            <td>${formatDeact(c)}</td>
            <td>${formatGov(c)}</td>
            <td>${formatPrecompiles(c)}</td>
          </tr>
        `;
      })
      .join("");

    tbody.querySelectorAll("tr[data-chain]").forEach((row) => {
      row.addEventListener("click", () => {
        const cid = row.getAttribute("data-chain");
        const found = reportData.chains.find((x) => String(x.chainId) === cid);
        if (found) openDrawer(found);
      });
    });
  }

  function openDrawer(c) {
    $("drawer-sub").textContent = `CHAIN ID ${c.chainId} · ${c.pchain.isL1 ? "ACP-77 SOVEREIGN L1" : "LEGACY SUBNET"}`;
    $("drawer-title").textContent = c.chainName;

    const explorerLink = c.explorerUrl
      ? `<a href="${esc(c.explorerUrl)}" target="_blank" rel="noopener noreferrer" style="text-decoration:underline">${esc(c.explorerUrl)}</a>`
      : "—";

    const checksHtml = c.checks
      .map(
        (chk) => `
        <div class="check-item">
          <div class="check-top">
            <span class="check-title"><span class="mono">[${esc(chk.id)}]</span> ${esc(chk.title)}</span>
            ${statusBadge(chk.status)}
          </div>
          <div class="check-ev">${esc(chk.evidence)}</div>
        </div>
      `
      )
      .join("");

    $("drawer-body").innerHTML = `
      <div class="kv-grid">
        <div class="kv-box"><span class="k">SAFETY SCORE</span><span class="v">Grade ${esc(c.grade)} (${c.score}/100) · ${c.criticalCount} critical</span></div>
        <div class="kv-box"><span class="k">SUBNET ID (P-CHAIN)</span><span class="v">${esc(c.pchain.subnetId)}</span></div>
        <div class="kv-box"><span class="k">VALIDATOR MANAGER</span><span class="v">${esc(c.pchain.managerAddress || "None / Legacy")}</span></div>
        <div class="kv-box"><span class="k">DEACTIVATION CONTROLLER</span><span class="v">${esc(c.validators.deactivationController || "None")}</span></div>
        <div class="kv-box"><span class="k">EXPLORER</span><span class="v">${explorerLink}</span></div>
        <div class="kv-box"><span class="k">LATEST BLOCK PROBED</span><span class="v">${c.evm.blockNumber != null ? "#" + c.evm.blockNumber.toLocaleString() : "RPC Offline"}</span></div>
      </div>
      <div>
        <p class="eyebrow" style="margin-bottom:8px">DETERMINISTIC AUDIT CHECKS (${c.checks.length})</p>
        <div class="check-list">${checksHtml}</div>
      </div>
    `;
    $("drawer-backdrop").hidden = false;
  }

  function closeDrawer() {
    $("drawer-backdrop").hidden = true;
  }

  async function init() {
    try {
      const res = await fetch("data/mainnet-report.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      reportData = await res.json();
      const s = reportData.summary;
      $("meta-timestamp").textContent = reportData.generatedAtUtc;
      $("kpi-total").textContent = s.totalChains;
      $("kpi-rpc").textContent = `${s.rpcReachableCount}/${s.totalChains} EVM RPC reachable`;
      $("kpi-l1s").textContent = s.acp77L1Count;
      $("kpi-deact").textContent = `${s.singleKeyDeactivationHaltCount}/${s.acp77L1Count}`;
      $("kpi-crit").textContent = `${s.eoaValidatorManagerCount} EOA · ${s.totalCriticalFindings} crit`;
      $("kpi-avg").textContent = `Avg safety score ${s.avgScore}/100`;
      renderTable();
    } catch (err) {
      $("table-body").innerHTML = `<tr><td colspan="7" class="empty-row">Failed to load snapshot: ${esc(err.message)}</td></tr>`;
    }
  }

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      activeFilter = btn.getAttribute("data-filter");
      renderTable();
    });
  });

  $("search-input").addEventListener("input", (e) => {
    searchQuery = e.target.value.trim();
    renderTable();
  });

  $("sort-select").addEventListener("change", (e) => {
    sortBy = e.target.value;
    renderTable();
  });

  $("drawer-close").addEventListener("click", closeDrawer);
  $("drawer-backdrop").addEventListener("click", (e) => {
    if (e.target === $("drawer-backdrop")) closeDrawer();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeDrawer();
  });

  init();
})();
