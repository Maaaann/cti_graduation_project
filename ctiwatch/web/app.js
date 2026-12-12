/* ==========================================================================
   CTI-Watch Dashboard — Vanilla JS (no build step, no frameworks)
   All API text is rendered via .textContent so untrusted input can never execute.
   ========================================================================== */
(() => {
  const KEY_STORAGE = "ctiwatch_api_key";

  const state = {
    sources: [],
    selectedSources: new Set(["local"]),
    threatsPage: 1,
    threatsPages: 1,
  };

  // ---- Safe DOM helpers --------------------------------------------------
  const $ = (id) => document.getElementById(id);

  function decodeEntities(value) {
    if (!value) return "";
    const doc = new DOMParser().parseFromString(String(value), "text/html");
    return doc.documentElement.textContent || "";
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = decodeEntities(text);
    return node;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 16);
    return d.toISOString().slice(0, 10);
  }

  function riskClass(level) {
    const upper = String(level || "").toUpperCase();
    if (["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(upper)) return `risk-${upper}`;
    return "chip-muted";
  }

  function safeHref(url) {
    const val = String(url || "").trim();
    return /^https?:\/\//i.test(val) ? val : "";
  }

  // ---- API client (X-API-Key stored in sessionStorage only) --------------
  function getApiKey() {
    return sessionStorage.getItem(KEY_STORAGE) || "";
  }

  async function apiFetch(path, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (!options.noAuth) {
      const key = getApiKey();
      if (!key) {
        openKeyModal();
        throw new Error("API key required");
      }
      headers["X-API-Key"] = key;
    }
    const resp = await fetch(path, { ...options, headers });
    if (resp.status === 401) {
      openKeyModal("Invalid or missing API key. Check API_KEY in your .env file.");
      throw new Error("Unauthorized");
    }
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.detail || `Request failed (HTTP ${resp.status})`);
    }
    return data;
  }

  // ---- Modals ------------------------------------------------------------
  function openKeyModal(errorMsg = "") {
    const err = $("key-error");
    if (errorMsg) {
      err.textContent = errorMsg;
      err.classList.remove("hidden");
    } else {
      err.classList.add("hidden");
    }
    $("key-input").value = getApiKey();
    $("key-modal").classList.remove("hidden");
    $("key-input").focus();
  }

  function closeKeyModal() {
    $("key-modal").classList.add("hidden");
  }

  function closeDetailModal() {
    $("detail-modal").classList.add("hidden");
  }

  async function openThreatDetail(threatId) {
    if (!threatId) return;
    $("detail-title").textContent = "Loading threat...";
    $("detail-meta").textContent = "";
    $("detail-body").replaceChildren(el("p", "empty-msg", "Fetching full record..."));
    $("detail-modal").classList.remove("hidden");

    try {
      const t = await apiFetch(`/threats/${encodeURIComponent(threatId)}`);
      $("detail-title").textContent = `${(t.category || "threat").replace(/_/g, " ")} · ${t.channel || "unknown"}`;
      $("detail-meta").textContent = `Risk: ${t.risk_level || "LOW"} (${t.risk_score ?? 0}/100) · Sightings: ${t.sightings ?? 1} · Collected: ${formatDate(t.collected_at)}`;

      const body = $("detail-body");
      body.replaceChildren();

      const msgBlock = el("div", "detail-block");
      msgBlock.append(el("h4", "", "Cleaned Message"), el("pre", "detail-pre", t.message_clean || "(empty)"));
      body.append(msgBlock);

      if (Array.isArray(t.risk_reasons) && t.risk_reasons.length) {
        const riskBlock = el("div", "detail-block");
        riskBlock.append(el("h4", "", "Risk Score Reasons"), el("pre", "detail-pre", t.risk_reasons.join("\n")));
        body.append(riskBlock);
      }

      if (Array.isArray(t.iocs) && t.iocs.length) {
        const iocBlock = el("div", "detail-block");
        iocBlock.append(el("h4", "", `Extracted IOCs (${t.iocs.length})`));
        const lines = t.iocs.map((i) => `[${i.type}] ${i.value} (${i.confidence || "med"})`).join("\n");
        iocBlock.append(el("pre", "detail-pre", lines));
        body.append(iocBlock);
      }

      if (Array.isArray(t.files) && t.files.length) {
        const fileBlock = el("div", "detail-block");
        fileBlock.append(el("h4", "", "Attached Files (metadata only)"));
        const lines = t.files.map((f) => `${f.filename || "file"} (${f.size_kb ?? 0} KB)`).join("\n");
        fileBlock.append(el("pre", "detail-pre", lines));
        body.append(fileBlock);
      }
    } catch (err) {
      $("detail-body").replaceChildren(el("div", "alert-error", err.message));
    }
  }

  // ---- Health & Sources --------------------------------------------------
  async function loadHealth() {
    const pill = $("health-pill");
    try {
      await apiFetch("/health", { noAuth: true });
      pill.textContent = "SYSTEM ONLINE";
      pill.className = "status-pill online";
    } catch {
      pill.textContent = "OFFLINE";
      pill.className = "status-pill offline";
    }
  }

  async function loadSources() {
    const sources = await apiFetch("/sources");
    state.sources = sources;
    const configuredCount = sources.filter((s) => s.configured).length;
    $("sources-summary").textContent = `${configuredCount} / ${sources.length} providers ready`;

    const wrap = $("source-toggles");
    wrap.replaceChildren();

    sources.forEach((src) => {
      const btn = el("button", "source-pill");
      btn.type = "button";
      btn.title = `${src.description} (accepts: ${src.accepts.join(", ")})`;
      btn.append(el("span", "source-dot"), el("span", "", src.name));

      if (!src.configured) {
        btn.classList.add("disabled");
        btn.disabled = true;
        btn.title += " — API key not configured in .env";
      } else {
        if (state.selectedSources.has(src.name)) btn.classList.add("active");
        btn.addEventListener("click", () => {
          if (state.selectedSources.has(src.name)) {
            if (state.selectedSources.size === 1) return; // keep at least 1 selected
            state.selectedSources.delete(src.name);
            btn.classList.remove("active");
          } else {
            state.selectedSources.add(src.name);
            btn.classList.add("active");
          }
        });
      }
      wrap.append(btn);
    });
  }

  // ---- Stats (KPI Cards) -------------------------------------------------
  async function loadStats() {
    const s = await apiFetch("/stats?days=7");
    const risk = s.by_risk_level || {};
    const crit = risk.CRITICAL || 0;
    const high = risk.HIGH || 0;

    $("kpi-threats").textContent = (s.total_threats ?? 0).toLocaleString();
    $("kpi-threats-sub").textContent = `Collected · ${(s.total_sightings ?? 0).toLocaleString()} sightings`;

    $("kpi-high-risk").textContent = (crit + high).toLocaleString();
    $("kpi-high-risk-sub").textContent = `${crit} critical · ${high} high · ${risk.MEDIUM || 0} medium`;

    $("kpi-24h").textContent = (s.last_24h ?? 0).toLocaleString();
    $("kpi-24h-sub").textContent = `Last 24h · ${(s.total_raw_messages ?? 0).toLocaleString()} raw messages`;
  }

  // ---- Intelligence Feeds (01, 02, 03 + News) ----------------------------
  async function loadFeeds(refreshNews = false) {
    const query = refreshNews ? "?limit=6&refresh_news=true" : "?limit=6";
    const [feeds, localLeaks] = await Promise.all([
      apiFetch(`/feeds/recent${query}`),
      apiFetch("/leaks/latest?limit=5").catch(() => ({ items: [] })),
    ]);

    renderRansomwareFeed(feeds.ransomware_leaks || [], localLeaks.items || []);
    renderCveFeed(feeds.latest_cves || []);
    renderIocFeed(feeds.c2_iocs || []);
    renderNewsFeed(feeds.news || []);
  }

  function renderRansomwareFeed(rwItems, localLeaks) {
    const container = $("feed-ransomware");
    container.replaceChildren();

    if (rwItems.length) {
      rwItems.forEach((item) => {
        const row = el("div", "feed-item");
        const top = el("div", "feed-row");
        top.append(
          el("span", "feed-headline", `${item.actor} → ${item.victim}`),
          el("span", "pill pill-danger", item.country || "VICTIM CLAIM")
        );
        row.append(top, el("span", "feed-meta", `ransomware_live · ${formatDate(item.date)}`));
        container.append(row);
      });
      return;
    }

    if (localLeaks.length) {
      localLeaks.forEach((t) => {
        const row = el("div", "feed-item clickable");
        const top = el("div", "feed-row");
        top.append(
          el("span", "feed-headline", `${(t.category || "leak").replace(/_/g, " ")} · ${t.channel || "telegram"}`),
          el("span", `pill ${riskClass(t.risk_level)}`, t.risk_level || "LOW")
        );
        row.append(
          top,
          el("p", "card-snippet", (t.message_clean || "").slice(0, 140)),
          el("span", "feed-meta", `local · ${formatDate(t.collected_at)}`)
        );
        row.addEventListener("click", () => openThreatDetail(t.id));
        container.append(row);
      });
      return;
    }

    container.append(el("p", "empty-msg", "No ransomware claims cached yet. Search with ransomware_live to populate this feed."));
  }

  function renderCveFeed(cves) {
    const container = $("feed-cves");
    container.replaceChildren();
    if (!cves.length) {
      container.append(el("p", "empty-msg", "No CVEs cached yet. Try searching CVE-2024-3094 with circl_cve."));
      return;
    }
    cves.forEach((c) => {
      const row = el("div", "feed-item clickable");
      const top = el("div", "feed-row");
      const sevUpper = (c.severity || "").toUpperCase();
      const sevLevel = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].find((l) => sevUpper.includes(l)) || "MEDIUM";
      top.append(
        el("span", "feed-mono", c.cve_id),
        el("span", `pill ${riskClass(sevLevel)}`, c.severity || "Unknown")
      );
      row.append(
        top,
        el("p", "card-snippet", c.summary || c.title),
        el("span", "feed-meta", `${c.cwe || "CVE"} · ${formatDate(c.published_date)}`)
      );
      row.addEventListener("click", () => runQuickSearch(c.cve_id, "cve", ["local", "circl_cve"]));
      container.append(row);
    });
  }

  function renderIocFeed(iocs) {
    const container = $("feed-iocs");
    container.replaceChildren();
    if (!iocs.length) {
      container.append(el("p", "empty-msg", "No C2 IOCs cached yet. Search an IP, domain, or malware family with threatfox."));
      return;
    }
    iocs.forEach((item) => {
      const row = el("div", "feed-item clickable");
      const top = el("div", "feed-row");
      top.append(
        el("span", "feed-mono", item.ioc),
        el("span", "pill pill-info", item.ioc_type || "IOC")
      );
      row.append(
        top,
        el("span", "feed-meta", `${item.malware} · ${item.threat_type || "malware"} · ${item.confidence ?? "?"}% · ${formatDate(item.date)}`)
      );
      row.addEventListener("click", () => {
        const cleanHost = String(item.ioc || "").split(":")[0];
        runQuickSearch(cleanHost, "auto", ["local", "threatfox"]);
      });
      container.append(row);
    });
  }

  function renderNewsFeed(articles) {
    const container = $("feed-news");
    container.replaceChildren();
    if (!articles.length) {
      container.append(el("p", "empty-msg", "No cybersecurity news loaded yet. Click Refresh News."));
      return;
    }
    articles.forEach((art) => {
      const row = el("div", "feed-item");
      const top = el("div", "feed-row");
      const url = safeHref(art.link);
      if (url) {
        const a = el("a", "feed-headline", art.title);
        a.href = url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        top.append(a);
      } else {
        top.append(el("span", "feed-headline", art.title));
      }
      top.append(el("span", "feed-meta", `${art.source} · ${formatDate(art.published)}`));
      row.append(top);
      if (art.summary) row.append(el("p", "card-snippet", art.summary));
      container.append(row);
    });
  }

  // ---- Unified Search ----------------------------------------------------
  async function executeSearch(query, type, sourcesList) {
    const submitBtn = $("search-submit");
    const wrap = $("search-results-wrap");
    const errBox = $("search-error");
    const grid = $("results-grid");
    const statuses = $("results-source-statuses");

    wrap.classList.remove("hidden");
    errBox.classList.add("hidden");
    statuses.replaceChildren();
    grid.replaceChildren(el("p", "empty-msg", "Searching selected sources..."));
    submitBtn.disabled = true;
    submitBtn.textContent = "SEARCHING...";

    try {
      const data = await apiFetch("/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, type, sources: sourcesList }),
      });

      $("results-title").textContent = `${data.total} result(s) for "${data.value}" (${data.type})`;

      // Per-source status badges
      (data.sources || []).forEach((s) => {
        const cls = s.status === "ok" ? "pill-ok" : "pill-danger";
        const label = s.status === "ok" ? `${s.name}: ${s.count}` : `${s.name}: ${s.status}`;
        const badge = el("span", `pill ${cls}`, label);
        if (s.error) badge.title = s.error;
        statuses.append(badge);
      });

      grid.replaceChildren();
      if (!data.results || !data.results.length) {
        grid.append(el("p", "empty-msg", "No matches found across the selected sources."));
      } else {
        data.results.forEach((card) => grid.append(renderResultCard(card)));
      }

      // Refresh feeds silently if external data was just cached
      loadFeeds(false).catch(() => {});
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
      grid.replaceChildren();
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = "SEARCH";
    }
  }

  function renderResultCard(card) {
    const box = el("article", "result-card");

    const top = el("div", "card-top");
    top.append(
      el("span", "pill pill-accent", card.source),
      el("span", `pill ${riskClass(card.risk_level)}`, card.risk_level || "INFO")
    );
    box.append(top, el("div", "card-title", card.title));

    if (card.snippet) {
      box.append(el("p", "card-snippet", card.snippet));
    }

    if (Array.isArray(card.data_types) && card.data_types.length) {
      const tags = el("div", "card-tags");
      card.data_types.slice(0, 6).forEach((t) => tags.append(el("span", "chip chip-muted", t)));
      box.append(tags);
    }

    const footer = el("div", "card-footer");
    footer.append(el("span", "", `${card.category || "intel"} · ${formatDate(card.date)}`));
    if (card.source === "local" && card.ref) {
      const btn = el("button", "btn-ghost", "Inspect");
      btn.type = "button";
      btn.addEventListener("click", () => openThreatDetail(card.ref));
      footer.append(btn);
    }
    box.append(footer);
    return box;
  }

  function runQuickSearch(query, type, preferredSources) {
    $("search-input").value = query;
    $("search-type").value = type;
    const available = new Set(state.sources.filter((s) => s.configured).map((s) => s.name));
    const chosen = preferredSources.filter((s) => available.has(s));
    const finalSources = chosen.length ? chosen : ["local"];
    window.scrollTo({ top: 0, behavior: "smooth" });
    executeSearch(query, type, finalSources);
  }

  // ---- Collected Threats Tab ---------------------------------------------
  async function loadThreats(page = 1) {
    const params = new URLSearchParams({ page: String(page), page_size: "12" });
    const cat = $("filter-category").value;
    const risk = $("filter-risk").value;
    const sort = $("filter-sort").value;
    if (cat) params.set("category", cat);
    if (risk) params.set("risk_level", risk);
    if (sort) params.set("sort", sort);

    const list = $("threats-list");
    list.replaceChildren(el("p", "empty-msg", "Loading threats..."));

    try {
      const data = await apiFetch(`/threats?${params.toString()}`);
      state.threatsPage = data.page;
      state.threatsPages = Math.max(1, data.pages || 1);

      list.replaceChildren();
      if (!data.items.length) {
        list.append(el("p", "empty-msg", "No threats match the selected filters."));
      } else {
        data.items.forEach((t) => {
          const row = el("div", "feed-item clickable");
          const top = el("div", "feed-row");
          top.append(
            el("span", "feed-headline", `${(t.category || "unclassified").replace(/_/g, " ")} · ${t.channel || "unknown"}`),
            el("span", `pill ${riskClass(t.risk_level)}`, `${t.risk_level || "LOW"} (${t.risk_score ?? 0})`)
          );
          row.append(
            top,
            el("p", "card-snippet", (t.message_clean || "").slice(0, 180)),
            el("span", "feed-meta", `sightings: ${t.sightings ?? 1} · collected: ${formatDate(t.collected_at)}`)
          );
          row.addEventListener("click", () => openThreatDetail(t.id));
          list.append(row);
        });
      }

      $("page-info").textContent = `Page ${state.threatsPage} of ${state.threatsPages} (${data.total} total)`;
      $("prev-page-btn").disabled = state.threatsPage <= 1;
      $("next-page-btn").disabled = state.threatsPage >= state.threatsPages;
    } catch (err) {
      list.replaceChildren(el("div", "alert-error", err.message));
    }
  }

  // ---- Boot & Event Wiring -----------------------------------------------
  async function loadAllData() {
    await Promise.all([loadSources(), loadStats(), loadFeeds(false)]);
  }

  function wireEvents() {
    document.querySelectorAll(".nav-tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        document.querySelectorAll(".nav-tab").forEach((t) => t.classList.remove("active"));
        document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
        tab.classList.add("active");
        const target = tab.dataset.view;
        $(`view-${target}`).classList.add("active");
        if (target === "threats") loadThreats(1);
      });
    });

    $("search-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const q = $("search-input").value.trim();
      if (!q) return;
      executeSearch(q, $("search-type").value, Array.from(state.selectedSources));
    });

    $("clear-results-btn").addEventListener("click", () => {
      $("search-results-wrap").classList.add("hidden");
    });

    $("refresh-news-btn").addEventListener("click", async () => {
      const btn = $("refresh-news-btn");
      btn.disabled = true;
      btn.textContent = "Refreshing...";
      try {
        await loadFeeds(true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Refresh News";
      }
    });

    ["filter-category", "filter-risk", "filter-sort"].forEach((id) => {
      $(id).addEventListener("change", () => loadThreats(1));
    });
    $("prev-page-btn").addEventListener("click", () => loadThreats(state.threatsPage - 1));
    $("next-page-btn").addEventListener("click", () => loadThreats(state.threatsPage + 1));

    $("open-key-btn").addEventListener("click", () => openKeyModal());
    $("cancel-key-btn").addEventListener("click", closeKeyModal);
    $("key-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const key = $("key-input").value.trim();
      if (!key) return;
      sessionStorage.setItem(KEY_STORAGE, key);
      closeKeyModal();
      try {
        await loadAllData();
      } catch {
        // 401 handler re-opens modal with message
      }
    });

    $("close-detail-btn").addEventListener("click", closeDetailModal);
    $("detail-modal").addEventListener("click", (e) => {
      if (e.target === $("detail-modal")) closeDetailModal();
    });
  }

  async function init() {
    wireEvents();
    await loadHealth();
    if (!getApiKey()) {
      openKeyModal();
      return;
    }
    try {
      await loadAllData();
    } catch {
      // handled cleanly by apiFetch
    }
  }

  init();
})();
