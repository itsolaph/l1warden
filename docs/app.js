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

  function statusTag(status, label) {
    const cls =
      status === "PASS" ? "tag-pass" :
      status === "WARN" ? "tag-warn" :
      status === "CRITICAL" ? "tag-crit" : "tag-unk";
    return `<span class="tag ${cls}">${esc(label || status)}</span>`;
  }

  function formatRunway(chain) {
    const v = chain.validators;
    if (!chain.pchain.isL1) return `<span class="tag tag-unk">Legacy</span>`;
    if (v.quorumHaltRunwayDays == null) return `<span class="tag tag-unk">UNKNOWN</span>`;
    const d = Math.round(v.quorumHaltRunwayDays);
    const cls = d < 30 ? "tag-crit" : d < 90 ? "tag-warn" : "tag-pass";
    return `<span class="tag ${cls}">${d}d halt</span><div class="chain-meta">min ${Math.round(v.minRunwayDays)}d</div>`;
  }

  function formatDeact(chain) {
    const v = chain.validators;
    if (!chain.pchain.isL1) return `<span class="tag tag-unk">N/A</span>`;
    if (v.deactivationMaxControlPct == null) return `<span class="tag tag-unk">UNKNOWN</span>`;
    if (v.deactivationSingleKeyHalt) {
      return `<span class="tag tag-crit">1-of-1 (${v.deactivationMaxControlPct}%)</span>`;
    }
    if (v.deactivationMaxControlPct >= 33.4) {
      return `<span class="tag tag-warn">Multi (${v.deactivationMaxControlPct}%)</span>`;
    }
    return `<span class="tag tag-pass">Safe (${v.deactivationMaxControlPct}%)</span>`;
  }

  function formatGov(chain) {
    if (!chain.pchain.isL1) return `<span class="tag tag-warn">P-Chain Keys</span>`;
    const o = chain.validatorManagerGov.owner || {};
    const a = chain.validatorManagerGov.proxyAdmin || {};
    const primary = o.kind && o.kind !== "UNKNOWN" ? o : a;
    if (!primary.kind || primary.kind === "UNKNOWN") {
      return `<span class="tag tag-unk">UNKNOWN</span>`;
    }
    if (primary.kind === "EOA") return `<span class="tag tag-crit">EOA</span>`;
    if (primary.kind === "SAFE_MULTISIG") return `<span class="tag tag-pass">Safe ${primary.threshold}/${primary.ownersCount}</span>`;
    if (primary.kind === "TIMELOCK") return `<span class="tag tag-pass">Timelock</span>`;
    return `<span class="tag tag-warn">Contract</span>`;
  }

  function formatPrecompiles(chain) {
    const e = chain.evm;
    if (!e.rpcReachable) return `<span class="tag tag-unk">RPC Offline</span>`;
    const pills = [];
    if (e.warpEnabled) pills.push(`<span class="tag tag-pass">Warp</span>`);
    if (e.teleporterDeployed) pills.push(`<span class="tag tag-pass">ICM</span>`);
    if (e.feeManagerActive) pills.push(`<span class="tag tag-warn">FeeMgr</span>`);
    if (e.rewardManagerActive) pills.push(`<span class="tag tag-warn">RewardMgr</span>`);
    if (!pills.length) pills.push(`<span class="tag tag-unk">Minimal</span>`);
    return `<div class="pill-list">${pills.join("")}</div>`;
  }

  function renderHeroSlabs() {
    const container = $("hero-slabs");
    const readout = $("viz-readout");
    if (!container || !reportData) return;

    const acp77 = reportData.chains
      .filter((c) => c.pchain.isL1)
      .sort((a, b) => (b.validators.deactivationMaxControlPct || 0) - (a.validators.deactivationMaxControlPct || 0) || b.validators.count - a.validators.count);

    container.style.gridTemplateColumns = `repeat(${acp77.length}, 1fr)`;
    container.innerHTML = acp77
      .map((c) => {
        const pct = Math.max(8, Math.min(100, c.validators.deactivationMaxControlPct ?? 0));
        const critCls = c.validators.deactivationSingleKeyHalt ? "is-crit" : "";
        return `<button type="button" class="slab-btn ${critCls}" style="height:${pct}%" data-slab="${esc(c.chainId)}" aria-label="${esc(c.chainName)}: ${pct}% single-key deactivation weight"></button>`;
      })
      .join("");

    const showChain = (c) => {
      const pct = c.validators.deactivationMaxControlPct;
      const run = c.validators.quorumHaltRunwayDays != null ? `${Math.round(c.validators.quorumHaltRunwayDays)}d halt runway` : "n/a";
      readout.innerHTML = `<strong>${esc(c.chainName)}</strong> · <span class="rd-crit">${pct}% 1-of-1 key</span> · ${c.validators.count} val · ${run}`;
    };

    if (acp77[0]) showChain(acp77[0]);

    container.querySelectorAll("[data-slab]").forEach((btn) => {
      const cid = btn.getAttribute("data-slab");
      const chain = acp77.find((x) => String(x.chainId) === cid);
      if (!chain) return;
      btn.addEventListener("mouseenter", () => showChain(chain));
      btn.addEventListener("focus", () => showChain(chain));
      btn.addEventListener("click", () => openDrawer(chain));
    });
  }

  function setFilterUI(filterName) {
    activeFilter = filterName;
    document.querySelectorAll(".filter-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-filter") === filterName);
    });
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
              <span class="chain-meta">ID ${esc(c.chainId)} · ${c.pchain.isL1 ? "ACP-77 L1" : "Legacy"}</span>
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
    const dlg = $("report-dialog");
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
            ${statusTag(chk.status)}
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
        <p class="drawer-section-label">DETERMINISTIC AUDIT CHECKS (${c.checks.length})</p>
        <div class="check-list">${checksHtml}</div>
      </div>
    `;
    dlg.showModal();
    $("drawer-body").scrollTop = 0;
  }

  async function init() {
    try {
      const res = await fetch("data/mainnet-report.json", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      reportData = await res.json();
      const s = reportData.summary;
      const icmCount = reportData.chains.filter((c) => c.evm.teleporterDeployed).length;

      $("rail-total").textContent = s.totalChains;
      $("rail-rpc").textContent = `/ ${s.rpcReachableCount} RPC`;
      $("rail-l1s").textContent = s.acp77L1Count;
      $("rail-crit").textContent = s.totalCriticalFindings;
      $("rail-ts").textContent = reportData.generatedAtUtc.replace("T", " ").replace("Z", "");

      $("f-deact").textContent = `${s.singleKeyDeactivationHaltCount}/${s.acp77L1Count}`;
      $("f-eoa").textContent = `${s.eoaValidatorManagerCount}/${s.rpcReachableCount}`;
      $("f-runway").textContent = `${s.lowRunwayQuorumCount} <30d`;
      $("f-icm").textContent = `${icmCount}/${s.rpcReachableCount} ICM`;

      renderHeroSlabs();
      renderTable();
    } catch (err) {
      $("table-body").innerHTML = `<tr><td colspan="7" class="empty-row">Failed to load snapshot: ${esc(err.message)}</td></tr>`;
    }
  }

  document.querySelectorAll(".filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      setFilterUI(btn.getAttribute("data-filter"));
      renderTable();
    });
  });

  document.querySelectorAll("[data-jump-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-jump-filter");
      if (target === "runway") {
        setFilterUI("all");
        sortBy = "runway";
        $("sort-select").value = "runway";
      } else {
        setFilterUI(target);
      }
      renderTable();
      $("leaderboard").scrollIntoView({ behavior: "smooth" });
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

  const dlg = $("report-dialog");
  $("drawer-close").addEventListener("click", () => dlg.close());
  dlg.addEventListener("click", (e) => {
    if (e.target === dlg) dlg.close();
  });

  init();
})();
