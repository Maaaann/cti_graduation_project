/* ==========================================================================
   CTI-Watch Console — Vanilla JS (no build step, no frameworks)
   All API text is rendered via .textContent so untrusted input never executes.
   ========================================================================== */
(() => {
  const KEY_STORAGE = "ctiwatch_api_key";

  const SOURCE_LABELS = {
    local: "Local DB",
    ransomware_live: "Ransomware.live",
    fireintel: "FireIntel",
    xposedornot: "XposedOrNot",
    threatfox: "ThreatFox",
    circl_cve: "CIRCL CVE",
  };

  const state = {
    sources: [],
    stats: null,
    openKpi: null,
    selectedSources: new Set(["local"]),
    wsSources: {
      breaches: new Set(["local", "xposedornot", "fireintel"]),
      iocs: new Set(["local", "threatfox"]),
    },
    rwMode: "victims",
    threatsSource: "",
    threatsPage: 1,
    threatsPages: 1,
  };

  const RW_SYNTAX = {
    victims: {
      hint: "Keyword or group name (e.g. lockbit, hospital) or select Victim domain (e.g. targetcorp.com)",
      examples: [
        { label: "lockbit", type: "text", q: "lockbit" },
        { label: "akira", type: "text", q: "akira" },
        { label: "hospital", type: "text", q: "hospital" },
      ],
    },
    recent: {
      hint: "Browse the latest active victims enriched with leak-site screenshots, HudsonRock infostealer stats, press coverage, and permalinks",
      examples: [
        { label: "Newest discovered", order: "discovered" },
        { label: "Newest attacked", order: "attacked" },
      ],
    },
    negotiations: {
      hint: "Leave both blank to list groups with chats, enter a group (e.g. lockbit) to list chat IDs, or click any item to read the transcript",
      examples: [
        { label: "List all groups", group: "", chat: "" },
        { label: "lockbit", group: "lockbit", chat: "" },
        { label: "akira", group: "akira", chat: "" },
      ],
    },
    notes: {
      hint: "Leave both blank to list groups with ransom notes, enter a group to list filenames, or click any note to inspect its text",
      examples: [
        { label: "List all groups", group: "", note: "" },
        { label: "lockbit", group: "lockbit", note: "" },
        { label: "blackbasta", group: "blackbasta", note: "" },
      ],
    },
    iocs: {
      hint: "Enter a ransomware group name (e.g. lockbit, akira, blackbasta) to retrieve and cache its known IOCs",
      examples: [
        { label: "lockbit", group: "lockbit" },
        { label: "akira", group: "akira" },
        { label: "blackbasta", group: "blackbasta" },
      ],
    },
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

  function externalLinkIcon() {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", "14");
    svg.setAttribute("height", "14");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.5");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    [
      "M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6",
      "M15 3h6v6",
      "M10 14 21 3",
    ].forEach((d) => {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      svg.append(p);
    });
    return svg;
  }

  function formatDate(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 16);
    return d.toISOString().slice(0, 10);
  }

  function titleCaseWord(text) {
    const s = String(text || "").trim().toLowerCase();
    return s ? s[0].toUpperCase() + s.slice(1) : "Info";
  }

  function formatCategory(cat) {
    return titleCaseWord(String(cat || "unclassified").replace(/_/g, " "));
  }

  function sevClass(level) {
    const upper = String(level || "").toUpperCase();
    if (["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(upper)) return `sev-${upper}`;
    return "";
  }

  function safeHref(url) {
    const val = String(url || "").trim();
    if (!/^https?:\/\//i.test(val) || val.toLowerCase().includes(".onion")) return "";
    return val;
  }

  function makeClickable(node, handler) {
    node.classList.add("clickable");
    node.tabIndex = 0;
    node.setAttribute("role", "button");
    node.addEventListener("click", handler);
    node.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        handler();
      }
    });
  }

  function configuredSet() {
    return new Set(state.sources.filter((s) => s.configured).map((s) => s.name));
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

  function openAiTestModal() {
    $("ai-test-error").classList.add("hidden");
    $("ai-test-modal").classList.remove("hidden");
    $("ai-test-input").focus();
  }

  function closeAiTestModal() {
    $("ai-test-modal").classList.add("hidden");
  }

  function renderAiExplanationBlock(xai) {
    if (!xai) return null;
    const probs = xai.probabilities && typeof xai.probabilities === "object" ? Object.entries(xai.probabilities) : [];
    const feats = Array.isArray(xai.top_features) ? xai.top_features : [];
    if (!probs.length && !feats.length) return null;

    const block = el("div", "detail-block");
    block.append(el("h4", "", "Explainable AI (why this category was chosen)"));

    if (feats.length) {
      const lbl = el("p", "meta-text", "Top contributing words / phrases from this message:");
      lbl.style.margin = "0 0 8px";
      const tags = el("div", "card-tags");
      feats.forEach((f) => {
        tags.append(el("span", "tag", `${f.term} (+${Number(f.weight).toFixed(2)})`));
      });
      block.append(lbl, tags);
    }

    if (probs.length) {
      const list = el("div", "drawer-list");
      list.style.marginTop = feats.length ? "12px" : "0";
      probs
        .sort((a, b) => Number(b[1]) - Number(a[1]))
        .forEach(([cat, p]) => {
          const pct = Math.round(Number(p) * 100);
          list.append(makeBarRow(formatCategory(cat), `${pct}%`, pct));
        });
      block.append(list);
    }
    return block;
  }

  async function runAiSandbox() {
    const text = $("ai-test-input").value.trim();
    if (!text) return;
    const errEl = $("ai-test-error");
    const out = $("ai-test-output");
    const btn = $("ai-test-submit");

    errEl.classList.add("hidden");
    out.replaceChildren(el("p", "empty-msg", "Running live AI classification"));
    btn.disabled = true;

    try {
      const res = await apiFetch("/ai/classify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });

      out.replaceChildren();

      const summary = el("div", "victim-meta-grid");
      const methodLabel = res.method === "tfidf_logreg" ? "TF-IDF + LogReg AI" : "Keyword fallback";
      [
        ["Predicted category", formatCategory(res.category)],
        ["Confidence", `${Math.round((res.confidence || 0) * 100)}%`],
        ["Method", methodLabel],
        ["Risk score", `${titleCaseWord(res.risk_level)} (${res.risk_score ?? 0}/100)`],
      ].forEach(([k, v]) => {
        const box = el("div", "victim-stat");
        box.append(el("span", "victim-stat-label", k), el("span", "victim-stat-value", v));
        summary.append(box);
      });
      out.append(summary);

      const xaiBlock = renderAiExplanationBlock(res);
      if (xaiBlock) out.append(xaiBlock);

      const prepBlock = el("div", "detail-block");
      prepBlock.append(
        el("h4", "", `Preprocessed text (cleaner.py · language: ${res.language || "unknown"})`),
        el("pre", "detail-pre", res.cleaned_text || "(empty)")
      );
      out.append(prepBlock);

      if (Array.isArray(res.iocs) && res.iocs.length) {
        const iocBlock = el("div", "detail-block");
        iocBlock.append(el("h4", "", `Extracted IOCs (${res.iocs.length})`));
        const tags = el("div", "card-tags");
        res.iocs.forEach((i) => tags.append(el("span", "tag", `${i.type}: ${i.value}`)));
        iocBlock.append(tags);
        out.append(iocBlock);
      }

      if (Array.isArray(res.risk_reasons) && res.risk_reasons.length) {
        const riskBlock = el("div", "detail-block");
        riskBlock.append(el("h4", "", "Risk score breakdown"));
        const ul = el("ul", "detail-list");
        res.risk_reasons.forEach((r) => ul.append(el("li", "", r)));
        riskBlock.append(ul);
        out.append(riskBlock);
      }
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
      out.replaceChildren();
    } finally {
      btn.disabled = false;
    }
  }

  function formatReadableText(text) {
    if (!text) return "";
    return String(text)
      .replace(/(?:\b\d{1,3}\s+){4,}\d{1,3}\s*([dhms])\b/gi, (m, unit) => `${m.trim().split(/\s+/)[0]}${unit.toLowerCase()}`)
      .replace(/(?:\b\d{1,3}\s+){6,}\d{1,3}\s*$/g, "…")
      .trim();
  }

  async function openThreatDetail(threatId) {
    if (!threatId) return;
    $("detail-title").textContent = "Loading threat";
    $("detail-meta").textContent = "";
    $("detail-body").replaceChildren(el("p", "empty-msg", "Fetching full record"));
    $("detail-modal").classList.remove("hidden");

    try {
      const t = await apiFetch(`/threats/${encodeURIComponent(threatId)}`);
      const srcLabel = t.source === "darkweb" ? "Dark web (.onion)" : titleCaseWord(t.source || "telegram");
      const clfLabel = t.classifier_method === "tfidf_logreg" ? "TF-IDF AI" : "Keyword rules";
      const confPct = typeof t.confidence === "number" ? `${Math.round(t.confidence * 100)}%` : "—";

      $("detail-title").textContent = `${formatCategory(t.category)} · ${formatChannelName(t.channel)}`;
      $("detail-meta").textContent = `${srcLabel} · ${t.sightings ?? 1} sighting(s) · ${formatDate(t.collected_at)}`;

      const body = $("detail-body");
      body.replaceChildren();

      // 1. Clean 4-box summary grid
      const summaryGrid = el("div", "victim-meta-grid");
      [
        ["Source", srcLabel],
        ["Site / Channel", t.channel || "unknown"],
        ["Risk score", `${titleCaseWord(t.risk_level || "low")} (${t.risk_score ?? 0}/100)`],
        ["Classifier", `${clfLabel} (${confPct})`],
      ].forEach(([k, v]) => {
        const box = el("div", "victim-stat");
        box.append(el("span", "victim-stat-label", k), el("span", "victim-stat-value", v));
        summaryGrid.append(box);
      });
      body.append(summaryGrid);

      // 2. Human-readable original message + optional toggle for preprocessed text
      const msgBlock = el("div", "detail-block");
      const msgHead = el("div", "detail-block-head");
      msgHead.append(el("h4", "", "Message"));
      const rawReadable = formatReadableText(t.message_raw || t.message_clean || "(empty)");
      const cleanReadable = formatReadableText(t.message_clean || "(empty)");

      if (t.message_clean) {
        const toggleBtn = el("button", "provider-link-btn", "Show preprocessed text");
        toggleBtn.type = "button";
        const cleanWrap = el("div", "hidden");
        cleanWrap.style.marginTop = "12px";
        cleanWrap.append(
          el("h4", "", "Preprocessed text (cleaner.py)"),
          el("pre", "detail-pre", cleanReadable)
        );
        toggleBtn.addEventListener("click", () => {
          const isHidden = cleanWrap.classList.toggle("hidden");
          toggleBtn.textContent = isHidden ? "Show preprocessed text" : "Hide preprocessed text";
        });
        msgHead.append(toggleBtn);
        msgBlock.append(msgHead, el("p", "readable-message", rawReadable), cleanWrap);
      } else {
        msgBlock.append(msgHead, el("p", "readable-message", rawReadable));
      }
      body.append(msgBlock);

      // 3. Explainable AI breakdown (top driving words + 5-class probabilities)
      const xaiBlock = renderAiExplanationBlock(t.ai_explanation);
      if (xaiBlock) body.append(xaiBlock);

      // 4. Detected threat signals
      if (Array.isArray(t.signals) && t.signals.length) {
        const sigBlock = el("div", "detail-block");
        sigBlock.append(el("h4", "", "Detected threat signals"));
        const tags = el("div", "card-tags");
        t.signals.forEach((sig) => tags.append(el("span", "tag", sig.replace(/_/g, " "))));
        sigBlock.append(tags);
        body.append(sigBlock);
      }

      // 4. Risk score reasons (clean bullet list)
      if (Array.isArray(t.risk_reasons) && t.risk_reasons.length) {
        const riskBlock = el("div", "detail-block");
        riskBlock.append(el("h4", "", "Risk score breakdown"));
        const ul = el("ul", "detail-list");
        t.risk_reasons.forEach((r) => ul.append(el("li", "", r)));
        riskBlock.append(ul);
        body.append(riskBlock);
      }

      // 5. Extracted IOCs (clean pill tags)
      if (Array.isArray(t.iocs) && t.iocs.length) {
        const iocBlock = el("div", "detail-block");
        iocBlock.append(el("h4", "", `Extracted IOCs (${t.iocs.length})`));
        const tags = el("div", "card-tags");
        t.iocs.forEach((i) => tags.append(el("span", "tag", `${i.type}: ${i.value}`)));
        iocBlock.append(tags);
        body.append(iocBlock);
      }

      // 6. Attached files (metadata only)
      if (Array.isArray(t.files) && t.files.length) {
        const fileBlock = el("div", "detail-block");
        fileBlock.append(el("h4", "", "Attached files (metadata only)"));
        const tags = el("div", "card-tags");
        t.files.forEach((f) => {
          const size = f.size_kb ? ` (${f.size_kb} KB)` : "";
          tags.append(el("span", "tag", `${f.filename || "file"}${size}`));
        });
        fileBlock.append(tags);
        body.append(fileBlock);
      }
    } catch (err) {
      $("detail-body").replaceChildren(el("div", "alert-error", err.message));
    }
  }

  // ---- Sources -----------------------------------------------------------
  function sourceDisplayName(name) {
    return SOURCE_LABELS[name] || name;
  }

  function updateProviderBadge() {
    const badge = $("provider-count-badge");
    if (!badge) return;
    const configured = state.sources.filter((s) => s.configured).length;
    const chosen = state.selectedSources.size;
    if (chosen === 1 && state.selectedSources.has("local")) {
      badge.textContent = "Local DB";
    } else if (configured > 0 && chosen === configured) {
      badge.textContent = `All (${chosen})`;
    } else {
      badge.textContent = `${chosen} selected`;
    }
  }

  function renderSourceToggles(container, allowedNames, activeSet, onChange) {
    container.replaceChildren();
    const list = allowedNames
      ? state.sources.filter((s) => allowedNames.includes(s.name))
      : state.sources;

    list.forEach((src) => {
      if (!src.configured) activeSet.delete(src.name);
      const btn = el("button", "source-toggle");
      btn.type = "button";
      btn.setAttribute("aria-pressed", activeSet.has(src.name) ? "true" : "false");
      btn.title = `${src.description} (accepts: ${src.accepts.join(", ")})`;
      btn.append(el("span", "source-dot"), el("span", "", sourceDisplayName(src.name)));

      if (!src.configured) {
        btn.classList.add("disabled");
        btn.disabled = true;
        btn.title += " — configure API key in .env";
      } else {
        if (activeSet.has(src.name)) btn.classList.add("active");
        btn.addEventListener("click", () => {
          if (activeSet.has(src.name)) {
            if (activeSet.size === 1) return;
            activeSet.delete(src.name);
            btn.classList.remove("active");
            btn.setAttribute("aria-pressed", "false");
          } else {
            activeSet.add(src.name);
            btn.classList.add("active");
            btn.setAttribute("aria-pressed", "true");
          }
          if (onChange) onChange();
        });
      }
      container.append(btn);
    });
  }

  async function loadSources() {
    const sources = await apiFetch("/sources");
    state.sources = sources;
    const configuredCount = sources.filter((s) => s.configured).length;
    $("sources-summary").textContent = `${configuredCount} of ${sources.length} providers configured`;

    renderSourceToggles($("source-toggles"), null, state.selectedSources, updateProviderBadge);
    renderSourceToggles($("ws-breaches-sources"), ["local", "xposedornot", "fireintel"], state.wsSources.breaches);
    renderSourceToggles($("ws-iocs-sources"), ["local", "threatfox"], state.wsSources.iocs);
    updateProviderBadge();
  }

  // ---- KPIs & Inline Detail Drawer ---------------------------------------
  function makeBarRow(label, valueText, pct, fillClass = "", titleAttr = "") {
    const row = el("div", "drawer-row");
    const head = el("div", "drawer-row-head");
    const lbl = el("span", "", label);
    if (titleAttr) lbl.title = titleAttr;
    head.append(lbl, el("span", "drawer-row-val", valueText));

    const track = el("div", "drawer-track");
    const fill = el("div", fillClass ? `drawer-fill ${fillClass}` : "drawer-fill");
    fill.style.width = `${Math.max(0, Math.min(100, Math.round(pct)))}%`;
    track.append(fill);

    row.append(head, track);
    return row;
  }

  function makeDrawerSection(title, rows) {
    const sec = el("div", "drawer-section");
    sec.append(el("h4", "drawer-section-title", title));
    const list = el("div", "drawer-list");
    if (!rows.length) {
      list.append(el("span", "meta-text", "No data recorded yet"));
    } else {
      rows.forEach((r) => list.append(r));
    }
    sec.append(list);
    return sec;
  }

  function setThreatsSource(source) {
    state.threatsSource = source || "";
    document.querySelectorAll("#view-threats .sub-tab").forEach((b) => {
      b.classList.toggle("active", (b.dataset.threatSource || "") === state.threatsSource);
    });
  }

  function jumpToThreatsFilter(riskLevel = "", source = "") {
    setThreatsSource(source);
    $("filter-search").value = "";
    $("filter-category").value = "";
    $("filter-risk").value = riskLevel;
    $("filter-sort").value = "newest";
    switchView("threats");
  }

  function closeKpiDrawer() {
    state.openKpi = null;
    const drawer = $("kpi-drawer");
    if (drawer) drawer.classList.add("hidden");
    document.querySelectorAll(".kpi-interactive").forEach((card) => {
      card.setAttribute("aria-expanded", "false");
    });
  }

  function renderKpiDrawer(kpiKey) {
    const drawer = $("kpi-drawer");
    const s = state.stats;
    if (!drawer) return;

    drawer.replaceChildren();
    if (!s) {
      drawer.append(el("p", "empty-msg", "Loading statistics"));
      drawer.classList.remove("hidden");
      return;
    }

    const total = s.total_threats || 0;
    const header = el("div", "drawer-header");
    const actions = el("div", "drawer-actions");
    const grid = el("div", "drawer-grid");

    const closeBtn = el("button", "btn-secondary", "Close");
    closeBtn.type = "button";
    closeBtn.addEventListener("click", closeKpiDrawer);

    if (kpiKey === "threats") {
      header.append(el("h3", "drawer-title", "Collected threats breakdown"));
      const browseBtn = el("button", "btn-secondary", "Browse all threats");
      browseBtn.type = "button";
      browseBtn.addEventListener("click", () => jumpToThreatsFilter(""));
      actions.append(browseBtn, closeBtn);

      const srcMap = s.by_source || {};
      const telegramCount = srcMap.telegram || 0;
      const darkwebCount = srcMap.darkweb || 0;
      const sourceRows = [
        makeBarRow("Telegram channels", `${telegramCount.toLocaleString()}`, total ? (telegramCount / total) * 100 : 0),
        makeBarRow("Dark web (.onion sites)", `${darkwebCount.toLocaleString()}`, total ? (darkwebCount / total) * 100 : 0),
      ];
      Object.entries(srcMap).forEach(([k, v]) => {
        if (k !== "telegram" && k !== "darkweb") {
          sourceRows.push(makeBarRow(titleCaseWord(k), `${v.toLocaleString()}`, total ? (v / total) * 100 : 0));
        }
      });

      const catEntries = Object.entries(s.by_category || {}).sort((a, b) => b[1] - a[1]);
      const catRows = catEntries.map(([cat, cnt]) =>
        makeBarRow(formatCategory(cat), `${cnt.toLocaleString()}`, total ? (cnt / total) * 100 : 0)
      );

      const clfMap = s.by_classifier || {};
      const aiCount = clfMap.tfidf_logreg || 0;
      const kwCount = clfMap.keyword_rules || 0;
      const clfRows = [
        makeBarRow("TF-IDF + LogReg AI", `${aiCount.toLocaleString()}`, total ? (aiCount / total) * 100 : 0),
        makeBarRow("Keyword fallback", `${kwCount.toLocaleString()}`, total ? (kwCount / total) * 100 : 0),
        makeBarRow("Total sightings", `${(s.total_sightings ?? 0).toLocaleString()}`, 100),
      ];

      grid.append(
        makeDrawerSection("By collection source", sourceRows),
        makeDrawerSection("By threat category", catRows),
        makeDrawerSection("AI classification", clfRows)
      );
    } else if (kpiKey === "risk") {
      header.append(el("h3", "drawer-title", "Risk severity breakdown"));
      const critBtn = el("button", "btn-secondary", "View Critical");
      critBtn.type = "button";
      critBtn.addEventListener("click", () => jumpToThreatsFilter("CRITICAL"));
      const highBtn = el("button", "btn-secondary", "View High");
      highBtn.type = "button";
      highBtn.addEventListener("click", () => jumpToThreatsFilter("HIGH"));
      actions.append(critBtn, highBtn, closeBtn);

      const risk = s.by_risk_level || {};
      const levels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
      const riskRows = levels.map((lvl) => {
        const cnt = risk[lvl] || 0;
        const pct = total ? Math.round((cnt / total) * 100) : 0;
        return makeBarRow(titleCaseWord(lvl), `${cnt.toLocaleString()} (${pct}%)`, pct, `fill-${lvl}`);
      });

      const elevated = (risk.CRITICAL || 0) + (risk.HIGH || 0);
      const elevatedPct = total ? Math.round((elevated / total) * 100) : 0;
      const summaryRows = [
        makeBarRow("Critical + High share", `${elevated.toLocaleString()} of ${total.toLocaleString()} (${elevatedPct}%)`, elevatedPct, "fill-HIGH"),
        makeBarRow("Medium + Low share", `${Math.max(0, total - elevated).toLocaleString()} (${Math.max(0, 100 - elevatedPct)}%)`, 100 - elevatedPct, "fill-LOW"),
      ];

      grid.append(
        makeDrawerSection("Severity distribution", riskRows),
        makeDrawerSection("Elevated risk ratio", summaryRows)
      );
    } else if (kpiKey === "activity") {
      header.append(el("h3", "drawer-title", "Collection activity (last 7 days)"));
      actions.append(closeBtn);

      const perDay = Array.isArray(s.per_day) ? s.per_day : [];
      const maxDay = Math.max(1, ...perDay.map((d) => d.count || 0));
      const dayRows = perDay.map((d) =>
        makeBarRow(d.date, `${(d.count || 0).toLocaleString()}`, ((d.count || 0) / maxDay) * 100)
      );

      const rawTotal = s.total_raw_messages || 0;
      const pipeRows = [
        makeBarRow("Last 24 hours", `${(s.last_24h ?? 0).toLocaleString()}`, total ? ((s.last_24h || 0) / total) * 100 : 0),
        makeBarRow("Unique threats stored", `${total.toLocaleString()}`, rawTotal ? (total / rawTotal) * 100 : 100),
        makeBarRow("Raw messages collected", `${rawTotal.toLocaleString()}`, 100),
      ];

      const chEntries = Object.entries(s.by_channel || {})
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5);
      const maxCh = Math.max(1, ...chEntries.map(([, c]) => c));
      const chRows = chEntries.map(([ch, cnt]) => {
        const shortName = ch.length > 26 ? `${ch.slice(0, 14)}…${ch.slice(-8)}` : ch;
        return makeBarRow(shortName, `${cnt.toLocaleString()}`, (cnt / maxCh) * 100, "", ch);
      });

      grid.append(
        makeDrawerSection("Daily intake", dayRows),
        makeDrawerSection("Pipeline volume", pipeRows),
        makeDrawerSection("Top monitored sources", chRows)
      );
    }

    header.append(actions);
    drawer.append(header, grid);
    drawer.classList.remove("hidden");
  }

  function toggleKpiDrawer(kpiKey) {
    if (state.openKpi === kpiKey) {
      closeKpiDrawer();
      return;
    }
    state.openKpi = kpiKey;
    document.querySelectorAll(".kpi-interactive").forEach((card) => {
      card.setAttribute("aria-expanded", card.dataset.kpi === kpiKey ? "true" : "false");
    });
    renderKpiDrawer(kpiKey);
  }

  async function loadStats() {
    const s = await apiFetch("/stats?days=7");
    state.stats = s;
    const risk = s.by_risk_level || {};
    const crit = risk.CRITICAL || 0;
    const high = risk.HIGH || 0;
    const srcMap = s.by_source || {};

    $("kpi-threats").textContent = (s.total_threats ?? 0).toLocaleString();
    $("kpi-threats-sub").textContent = `${(srcMap.telegram ?? 0).toLocaleString()} Telegram · ${(srcMap.darkweb ?? 0).toLocaleString()} dark web`;

    $("kpi-high-risk").textContent = (crit + high).toLocaleString();
    $("kpi-high-risk-sub").textContent = `${crit} critical · ${high} high`;

    $("kpi-24h").textContent = (s.last_24h ?? 0).toLocaleString();
    $("kpi-24h-sub").textContent = `${(s.total_raw_messages ?? 0).toLocaleString()} raw messages stored`;

    if (state.openKpi) renderKpiDrawer(state.openKpi);
  }

  // ---- Shared ResultCard & Status Rendering ------------------------------
  function renderSourceStatuses(container, sources) {
    container.replaceChildren();
    (sources || []).forEach((s) => {
      const isErr = s.status !== "ok";
      const chip = el("span", isErr ? "status-chip is-error" : "status-chip");
      chip.append(
        el("span", "telemetry-dot"),
        el("span", "", isErr ? `${s.name}: ${s.status}` : `${s.name}: ${s.count}`)
      );
      if (s.error) chip.title = s.error;
      container.append(chip);
    });
  }

  function renderResultCard(card) {
    const box = el("article", "result-card");

    const top = el("div", "card-top");
    top.append(
      el("span", "card-source", card.source),
      el("span", `sev-badge ${sevClass(card.risk_level)}`, titleCaseWord(card.risk_level || "info"))
    );
    box.append(top, el("div", "card-title", card.title));

    if (card.snippet) {
      box.append(el("p", "card-snippet", card.snippet));
    }

    if (Array.isArray(card.data_types) && card.data_types.length) {
      const tags = el("div", "card-tags");
      card.data_types.slice(0, 6).forEach((t) => tags.append(el("span", "tag", t)));
      box.append(tags);
    }

    const footer = el("div", "card-footer");
    footer.append(el("span", "", `${formatCategory(card.category || "intel")} · ${formatDate(card.date)}`));

    const actions = el("div", "card-actions");
    const link = safeHref(card.url);
    if (link) {
      const a = el("a", "card-link", "Explore source");
      a.href = link;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.append(externalLinkIcon());
      actions.append(a);
    }
    if (card.source === "local" && card.ref) {
      const btn = el("button", "btn-secondary", "Inspect");
      btn.type = "button";
      btn.addEventListener("click", () => openThreatDetail(card.ref));
      actions.append(btn);
    }
    if (actions.childNodes.length) footer.append(actions);

    box.append(footer);
    return box;
  }

  async function runUnifiedSearch({ query, type, sources, submitBtn, defaultBtnLabel, errorEl, statusEl, gridEl, titleEl, wrapEl }) {
    if (wrapEl) wrapEl.classList.remove("hidden");
    errorEl.classList.add("hidden");
    statusEl.replaceChildren();
    gridEl.replaceChildren(el("p", "empty-msg", "Querying selected sources"));
    submitBtn.disabled = true;
    submitBtn.textContent = "Searching";

    try {
      const data = await apiFetch("/search", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ query, type, sources }),
      });

      if (titleEl) titleEl.textContent = `${data.total} result(s) for "${data.value}" (${data.type})`;
      renderSourceStatuses(statusEl, data.sources);

      gridEl.replaceChildren();
      if (!data.results || !data.results.length) {
        gridEl.append(el("p", "empty-msg", "No matches found across the selected sources"));
      } else {
        data.results.forEach((card) => gridEl.append(renderResultCard(card)));
      }
    } catch (err) {
      errorEl.textContent = err.message;
      errorEl.classList.remove("hidden");
      gridEl.replaceChildren();
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = defaultBtnLabel;
    }
  }

  // ---- Ransomware Dedicated Workspace (5 modes) --------------------------
  function safeScreenshotUrl(url) {
    const val = String(url || "").trim();
    return val.startsWith("https://images.ransomware.live/") ? val : "";
  }

  function openVictimDetail(doc) {
    const raw = doc.raw_payload || {};
    const title = raw.post_title || raw.victim || doc.target_name || "Unnamed victim";
    const group = raw.group_name || raw.group || doc.threat_actor || "unknown";
    const country = raw.country || doc.country_code || "—";
    const sector = raw.activity || "—";
    const discovered = formatDate(raw.discovered || doc.discovered_at);
    const attacked = formatDate(raw.published || raw.attackdate);

    $("detail-title").textContent = `${title} (${group})`;
    $("detail-meta").textContent = `${country} · ${sector} · Discovered ${discovered}`;

    const body = $("detail-body");
    body.replaceChildren();

    // 1. Key metadata grid + permanent permalink
    const metaBlock = el("div", "detail-block");
    metaBlock.append(el("h4", "", "Victim claim & timeline"));
    const metaGrid = el("div", "victim-meta-grid");
    const pairs = [
      ["Ransomware group", group],
      ["Website", raw.website || "—"],
      ["Country", country],
      ["Sector", sector],
      ["Discovered", discovered],
      ["Attack / published", attacked],
    ];
    if (raw.ransom) pairs.push(["Ransom demand", String(raw.ransom)]);
    if (raw.data_size) pairs.push(["Data size", String(raw.data_size)]);
    pairs.forEach(([k, v]) => {
      const box = el("div", "victim-stat");
      box.append(el("span", "victim-stat-label", k), el("span", "victim-stat-value", v));
      metaGrid.append(box);
    });
    metaBlock.append(metaGrid);

    const permalink = safeHref(raw.permalink);
    if (permalink) {
      const linkWrap = el("div", "card-actions");
      linkWrap.style.marginTop = "10px";
      const a = el("a", "card-link", "Open permanent permalink on Ransomware.live");
      a.href = permalink;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.append(externalLinkIcon());
      linkWrap.append(a);
      metaBlock.append(linkWrap);
    }
    body.append(metaBlock);

    // 2. Description
    if (raw.description && String(raw.description).trim()) {
      const descBlock = el("div", "detail-block");
      descBlock.append(el("h4", "", "What the group says"), el("p", "card-snippet", raw.description));
      body.append(descBlock);
    }

    // 3. Leak site screenshot (strictly allowlisted to images.ransomware.live)
    const shot = safeScreenshotUrl(raw.screenshot);
    if (shot) {
      const shotBlock = el("div", "detail-block");
      shotBlock.append(el("h4", "", "Leak site screenshot"));
      const a = document.createElement("a");
      a.href = shot;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      const img = document.createElement("img");
      img.className = "victim-screenshot";
      img.src = shot;
      img.alt = `Leak site screenshot for ${title}`;
      img.loading = "lazy";
      a.append(img);
      shotBlock.append(a);
      body.append(shotBlock);
    }

    // 4. Infostealer exposure (aggregate counts only — never credentials)
    if (raw.infostealer && typeof raw.infostealer === "object") {
      const info = raw.infostealer;
      const stealerBlock = el("div", "detail-block");
      stealerBlock.append(el("h4", "", "Infostealer exposure (HudsonRock counts)"));

      const countsGrid = el("div", "victim-meta-grid");
      [
        ["Employees", (info.employees ?? 0).toLocaleString()],
        ["Users", (info.users ?? 0).toLocaleString()],
        ["Third-party", (info.thirdparties ?? 0).toLocaleString()],
        ["Last employee hit", formatDate(info.last_employee_compromised)],
        ["Last user hit", formatDate(info.last_user_compromised)],
      ].forEach(([k, v]) => {
        const box = el("div", "victim-stat");
        box.append(el("span", "victim-stat-label", k), el("span", "victim-stat-value", v));
        countsGrid.append(box);
      });
      stealerBlock.append(countsGrid);

      const families = info.infostealer_stats && typeof info.infostealer_stats === "object"
        ? Object.entries(info.infostealer_stats).sort((a, b) => Number(b[1]) - Number(a[1])).slice(0, 8)
        : [];
      if (families.length) {
        const maxFam = Math.max(1, ...families.map(([, c]) => Number(c) || 0));
        const list = el("div", "drawer-list");
        list.style.marginTop = "12px";
        families.forEach(([fam, cnt]) => {
          list.append(makeBarRow(fam, `${Number(cnt).toLocaleString()}`, (Number(cnt) / maxFam) * 100));
        });
        stealerBlock.append(list);
      }
      body.append(stealerBlock);
    }

    // 5. Press coverage (clearnet URLs only)
    const pressItems = Array.isArray(raw.press) ? raw.press : (raw.press && typeof raw.press === "object" ? [raw.press] : []);
    const validPress = pressItems
      .map((p) => (typeof p === "string" ? { title: p, url: p } : { title: p.title || p.summary || p.url, url: p.url || p.link }))
      .filter((p) => safeHref(p.url));
    if (validPress.length) {
      const pressBlock = el("div", "detail-block");
      pressBlock.append(el("h4", "", "Press coverage"));
      const list = el("div", "press-list");
      validPress.forEach((p) => {
        const a = el("a", "card-link", p.title || p.url);
        a.href = safeHref(p.url);
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.append(externalLinkIcon());
        list.append(a);
      });
      pressBlock.append(list);
      body.append(pressBlock);
    }

    $("detail-modal").classList.remove("hidden");
  }

  async function runRansomwareRecent() {
    const order = $("rw-recent-order").value || "discovered";
    const errEl = $("rw-error");
    const out = $("rw-results");
    const btn = $("rw-recent-submit");

    errEl.classList.add("hidden");
    out.replaceChildren(el("p", "empty-msg", "Loading recent enriched victims"));
    btn.disabled = true;

    try {
      const res = await apiFetch(`/ransomware/recent?order=${encodeURIComponent(order)}&limit=30`);
      out.replaceChildren();

      if (res.cached && res.notice) {
        out.append(el("div", "notice-banner", res.notice));
      }

      const items = Array.isArray(res.items) ? res.items : [];
      out.append(el("p", "meta-mono", `${items.length} recent victim(s) · sorted by ${res.order || order} — click Inspect for screenshot & infostealer details`));

      if (!items.length) {
        out.append(el("p", "empty-msg", "No recent victims available"));
        return;
      }

      const grid = el("div", "results-grid workspace-results");
      items.forEach((doc) => {
        const raw = doc.raw_payload || {};
        const name = raw.post_title || raw.victim || doc.target_name || "Unnamed victim";
        const group = raw.group_name || raw.group || doc.threat_actor || "unknown";
        const box = el("article", "result-card");

        const top = el("div", "card-top");
        top.append(
          el("span", "card-source", group),
          el("span", "sev-badge sev-HIGH", raw.country || doc.country_code || "Global")
        );
        box.append(top, el("div", "card-title", name));

        const subBits = [raw.activity, raw.website].filter(Boolean).join(" · ");
        if (raw.description || subBits) {
          box.append(el("p", "card-snippet", (raw.description || subBits).slice(0, 180)));
        }

        const tags = el("div", "card-tags");
        if (safeScreenshotUrl(raw.screenshot)) tags.append(el("span", "tag", "Screenshot"));
        if (raw.infostealer && typeof raw.infostealer === "object") {
          const hits = (raw.infostealer.employees || 0) + (raw.infostealer.users || 0);
          tags.append(el("span", "tag", hits ? `Infostealer: ${hits.toLocaleString()}` : "Infostealer"));
        }
        if (raw.press) tags.append(el("span", "tag", "Press"));
        if (raw.ransom) tags.append(el("span", "tag", `Ransom: ${raw.ransom}`));
        if (tags.childNodes.length) box.append(tags);

        const footer = el("div", "card-footer");
        footer.append(el("span", "", `Discovered ${formatDate(raw.discovered || doc.discovered_at)}`));

        const actions = el("div", "card-actions");
        const permalink = safeHref(raw.permalink);
        if (permalink) {
          const a = el("a", "card-link", "Permalink");
          a.href = permalink;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.append(externalLinkIcon());
          actions.append(a);
        }
        const inspectBtn = el("button", "btn-secondary", "Inspect");
        inspectBtn.type = "button";
        inspectBtn.addEventListener("click", () => openVictimDetail(doc));
        actions.append(inspectBtn);

        footer.append(actions);
        box.append(footer);
        grid.append(box);
      });
      out.append(grid);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
      out.replaceChildren();
    } finally {
      btn.disabled = false;
    }
  }

  function setRansomwareMode(mode) {
    state.rwMode = mode;
    document.querySelectorAll("#view-ransomware .sub-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.rwMode === mode);
    });
    $("rw-victims-form").classList.toggle("hidden", mode !== "victims");
    $("rw-recent-form").classList.toggle("hidden", mode !== "recent");
    $("rw-neg-form").classList.toggle("hidden", mode !== "negotiations");
    $("rw-notes-form").classList.toggle("hidden", mode !== "notes");
    $("rw-iocs-form").classList.toggle("hidden", mode !== "iocs");
    $("rw-error").classList.add("hidden");
    $("rw-results").replaceChildren();

    const spec = RW_SYNTAX[mode];
    const box = $("rw-syntax");
    box.replaceChildren();
    const row1 = el("div", "syntax-row");
    row1.append(el("span", "syntax-label", "Syntax"), el("span", "meta-text", spec.hint));
    const row2 = el("div", "syntax-examples");
    row2.append(el("span", "syntax-label", "Try"));
    spec.examples.forEach((ex) => {
      const chip = el("button", "example-chip", ex.label);
      chip.type = "button";
      chip.addEventListener("click", () => {
        if (mode === "victims") {
          $("rw-victims-type").value = ex.type;
          $("rw-victims-input").value = ex.q;
          runRansomwareVictims();
        } else if (mode === "recent") {
          $("rw-recent-order").value = ex.order;
          runRansomwareRecent();
        } else if (mode === "negotiations") {
          $("rw-neg-group").value = ex.group;
          $("rw-neg-chat").value = ex.chat;
          runRansomwareNegotiations();
        } else if (mode === "notes") {
          $("rw-notes-group").value = ex.group;
          $("rw-notes-name").value = ex.note;
          runRansomwareNotes();
        } else if (mode === "iocs") {
          $("rw-iocs-group").value = ex.group;
          runRansomwareIocs();
        }
      });
      row2.append(chip);
    });
    box.append(row1, row2);

    if (mode === "recent" && getApiKey()) {
      runRansomwareRecent();
    }
  }

  async function runRansomwareVictims() {
    const q = $("rw-victims-input").value.trim();
    if (!q) return;
    const type = $("rw-victims-type").value;
    const avail = configuredSet();
    const sources = ["local", "ransomware_live"].filter((s) => avail.has(s));
    const wrap = $("rw-results");
    const statuses = el("div", "source-statuses");
    const grid = el("div", "results-grid workspace-results");
    wrap.replaceChildren(statuses, grid);

    await runUnifiedSearch({
      query: q,
      type,
      sources: sources.length ? sources : ["local"],
      submitBtn: $("rw-victims-submit"),
      defaultBtnLabel: "Search claims",
      errorEl: $("rw-error"),
      statusEl: statuses,
      gridEl: grid,
    });
  }

  function extractNameList(raw, keys) {
    if (Array.isArray(raw)) {
      return raw.map((item) => {
        if (typeof item === "string") return item;
        if (item && typeof item === "object") {
          for (const k of keys) {
            if (item[k]) return String(item[k]);
          }
        }
        return "";
      }).filter(Boolean);
    }
    if (raw && typeof raw === "object") {
      for (const k of ["chats", "notes", "groups", "data", "ransomnotes", "negotiations"]) {
        if (Array.isArray(raw[k])) return extractNameList(raw[k], keys);
      }
    }
    return [];
  }

  async function runRansomwareNegotiations() {
    const group = $("rw-neg-group").value.trim();
    const chatId = $("rw-neg-chat").value.trim();
    const errEl = $("rw-error");
    const out = $("rw-results");
    const btn = $("rw-neg-submit");

    errEl.classList.add("hidden");
    out.replaceChildren(el("p", "empty-msg", "Fetching negotiation data"));
    btn.disabled = true;

    try {
      const params = new URLSearchParams();
      if (group) params.set("group", group);
      if (chatId) params.set("chat_id", chatId);
      const qs = params.toString() ? `?${params.toString()}` : "";
      const res = await apiFetch(`/ransomware/negotiations${qs}`);
      out.replaceChildren();

      if (res.mode === "groups") {
        const groups = extractNameList(res.data, ["group", "name", "group_name"]);
        out.append(el("p", "meta-mono", `${groups.length} group(s) with recorded negotiation chats — click a group to list its chats`));
        const chips = el("div", "chip-grid");
        groups.forEach((g) => {
          const b = el("button", "example-chip", g);
          b.type = "button";
          b.addEventListener("click", () => {
            $("rw-neg-group").value = g;
            $("rw-neg-chat").value = "";
            runRansomwareNegotiations();
          });
          chips.append(b);
        });
        out.append(chips);
      } else if (res.mode === "chats") {
        const chats = extractNameList(res.data, ["chat_id", "id", "name"]);
        out.append(el("p", "meta-mono", `${chats.length} chat(s) for ${res.group} — click a chat ID to read the transcript`));
        const chips = el("div", "chip-grid");
        chats.forEach((cid) => {
          const b = el("button", "example-chip", cid);
          b.type = "button";
          b.addEventListener("click", () => {
            $("rw-neg-group").value = res.group;
            $("rw-neg-chat").value = cid;
            runRansomwareNegotiations();
          });
          chips.append(b);
        });
        out.append(chips);
      } else if (res.mode === "detail") {
        const doc = res.data || {};
        const raw = doc.raw_payload || {};
        const info = raw.ransom_info || {};
        const header = el("div", "detail-block");
        const top = el("div", "feed-row");
        top.append(
          el("strong", "card-title", `${doc.threat_actor || group} · ${chatId}`),
          el("span", "meta-mono", `Cached in MongoDB · ${formatDate(doc.fetched_at)}`)
        );
        header.append(top);
        const demandBits = [];
        if (info.initial_demand) demandBits.push(`Initial demand: ${info.initial_demand}`);
        if (info.negotiated_price) demandBits.push(`Negotiated: ${info.negotiated_price}`);
        if (typeof info.paid === "boolean") demandBits.push(`Paid: ${info.paid ? "Yes" : "No"}`);
        if (demandBits.length) header.append(el("p", "meta-mono", demandBits.join(" · ")));
        const explore = el("a", "card-link", "Explore group on Ransomware.live");
        explore.href = `https://www.ransomware.live/group/${encodeURIComponent((doc.threat_actor || group).toLowerCase())}`;
        explore.target = "_blank";
        explore.rel = "noopener noreferrer";
        explore.append(externalLinkIcon());
        header.append(explore);
        out.append(header);

        const messages = Array.isArray(raw.messages) ? raw.messages : [];
        if (messages.length) {
          const transcript = el("div", "chat-transcript");
          messages.forEach((m) => {
            const party = String(m.party || "unknown").toLowerCase();
            const card = el("div", party === "attacker" ? "chat-msg is-attacker" : "chat-msg");
            const head = el("div", "chat-msg-head");
            head.append(el("span", "", titleCaseWord(party)), el("span", "", m.timestamp || ""));
            card.append(head, el("p", "chat-msg-body", m.content || ""));
            transcript.append(card);
          });
          out.append(transcript);
        } else {
          const pre = el("div", "detail-block");
          pre.append(el("pre", "detail-pre", JSON.stringify(raw, null, 2)));
          out.append(pre);
        }
      }
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
      out.replaceChildren();
    } finally {
      btn.disabled = false;
    }
  }

  async function runRansomwareNotes() {
    const group = $("rw-notes-group").value.trim();
    const noteName = $("rw-notes-name").value.trim();
    const errEl = $("rw-error");
    const out = $("rw-results");
    const btn = $("rw-notes-submit");

    errEl.classList.add("hidden");
    out.replaceChildren(el("p", "empty-msg", "Fetching ransom notes"));
    btn.disabled = true;

    try {
      const params = new URLSearchParams();
      if (group) params.set("group", group);
      if (noteName) params.set("note_name", noteName);
      const qs = params.toString() ? `?${params.toString()}` : "";
      const res = await apiFetch(`/ransomware/ransomnotes${qs}`);
      out.replaceChildren();

      if (res.mode === "groups") {
        const groups = extractNameList(res.data, ["group", "name", "group_name"]);
        out.append(el("p", "meta-mono", `${groups.length} group(s) with ransom notes — click a group to list its note files`));
        const chips = el("div", "chip-grid");
        groups.forEach((g) => {
          const b = el("button", "example-chip", g);
          b.type = "button";
          b.addEventListener("click", () => {
            $("rw-notes-group").value = g;
            $("rw-notes-name").value = "";
            runRansomwareNotes();
          });
          chips.append(b);
        });
        out.append(chips);
      } else if (res.mode === "notes") {
        const notes = extractNameList(res.data, ["note_name", "name", "filename"]);
        out.append(el("p", "meta-mono", `${notes.length} note(s) for ${res.group} — click any filename to read it`));
        const chips = el("div", "chip-grid");
        notes.forEach((n) => {
          const b = el("button", "example-chip", n);
          b.type = "button";
          b.addEventListener("click", () => {
            $("rw-notes-group").value = res.group;
            $("rw-notes-name").value = n;
            runRansomwareNotes();
          });
          chips.append(b);
        });
        out.append(chips);
      } else if (res.mode === "detail") {
        const doc = res.data || {};
        const raw = doc.raw_payload || {};
        const block = el("div", "detail-block");
        const head = el("div", "feed-row");
        head.append(
          el("strong", "card-title", `${doc.threat_actor || group} · ${raw.note_name || noteName}`),
          el("span", "meta-mono", `Cached in MongoDB · ${formatDate(doc.fetched_at)}`)
        );
        block.append(head, el("pre", "detail-pre", raw.content || JSON.stringify(raw, null, 2)));
        out.append(block);
      }
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
      out.replaceChildren();
    } finally {
      btn.disabled = false;
    }
  }

  async function runRansomwareIocs() {
    const group = $("rw-iocs-group").value.trim();
    if (!group) return;
    const errEl = $("rw-error");
    const out = $("rw-results");
    const btn = $("rw-iocs-submit");

    errEl.classList.add("hidden");
    out.replaceChildren(el("p", "empty-msg", "Fetching group IOCs"));
    btn.disabled = true;

    try {
      const res = await apiFetch(`/ransomware/iocs/${encodeURIComponent(group)}`);
      out.replaceChildren();
      const doc = res.data || {};
      const raw = doc.raw_payload || {};
      const block = el("div", "detail-block");
      const head = el("div", "feed-row");
      head.append(
        el("strong", "card-title", `${doc.threat_actor || group} IOCs`),
        el("span", "meta-mono", `Cached in MongoDB · ${formatDate(doc.fetched_at)}`)
      );
      block.append(head);

      const explore = el("a", "card-link", "Explore group on Ransomware.live");
      explore.href = `https://www.ransomware.live/group/${encodeURIComponent((doc.threat_actor || group).toLowerCase())}`;
      explore.target = "_blank";
      explore.rel = "noopener noreferrer";
      explore.append(externalLinkIcon());
      block.append(explore);

      const iocsObj = (raw && typeof raw === "object" && raw.iocs && typeof raw.iocs === "object") ? raw.iocs : raw;
      block.append(el("pre", "detail-pre", JSON.stringify(iocsObj, null, 2)));
      out.append(block);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.classList.remove("hidden");
      out.replaceChildren();
    } finally {
      btn.disabled = false;
    }
  }

  // ---- Collected Threats Tab ---------------------------------------------
  function formatChannelName(name) {
    const val = String(name || "unknown");
    return val.length > 34 ? `${val.slice(0, 18)}…${val.slice(-10)}` : val;
  }

  async function loadThreats(page = 1) {
    const params = new URLSearchParams({ page: String(page), page_size: "12" });
    const q = $("filter-search").value.trim();
    const cat = $("filter-category").value;
    const risk = $("filter-risk").value;
    const sort = $("filter-sort").value;
    if (state.threatsSource) params.set("source", state.threatsSource);
    if (q) params.set("q", q);
    if (cat) params.set("category", cat);
    if (risk) params.set("risk_level", risk);
    if (sort) params.set("sort", sort);

    const list = $("threats-list");
    list.replaceChildren(el("p", "empty-msg", "Loading threats"));

    try {
      const data = await apiFetch(`/threats?${params.toString()}`);
      state.threatsPage = data.page;
      state.threatsPages = Math.max(1, data.pages || 1);

      list.replaceChildren();
      if (!data.items.length) {
        list.append(el("p", "empty-msg", "No threats match the selected filters"));
      } else {
        data.items.forEach((t) => {
          const row = el("div", "feed-item");
          const top = el("div", "feed-row");
          const leftHead = el("div", "card-actions");
          const srcTag = el("span", "tag", t.source === "darkweb" ? "Dark web" : "Telegram");
          const headline = el("span", "feed-headline", `${formatCategory(t.category)} · ${formatChannelName(t.channel)}`);
          headline.title = t.channel || "";
          leftHead.append(srcTag, headline);
          top.append(
            leftHead,
            el("span", `sev-badge ${sevClass(t.risk_level)}`, `${titleCaseWord(t.risk_level || "low")} · ${t.risk_score ?? 0}`)
          );
          const clfTag = t.classifier_method === "tfidf_logreg" ? "TF-IDF AI" : "Keyword rules";
          row.append(
            top,
            el("p", "card-snippet", formatReadableText(t.message_clean || "").slice(0, 180)),
            el("span", "feed-meta", `${clfTag} · ${t.sightings ?? 1} sightings · ${formatDate(t.collected_at)}`)
          );
          makeClickable(row, () => openThreatDetail(t.id));
          list.append(row);
        });
      }

      $("page-info").textContent = `Page ${state.threatsPage} of ${state.threatsPages} (${data.total.toLocaleString()} total)`;
      $("prev-page-btn").disabled = state.threatsPage <= 1;
      $("next-page-btn").disabled = state.threatsPage >= state.threatsPages;
    } catch (err) {
      list.replaceChildren(el("div", "alert-error", err.message));
    }
  }

  // ---- Navigation & Event Wiring -----------------------------------------
  function switchView(target) {
    document.querySelectorAll(".nav-tab").forEach((t) => t.classList.toggle("active", t.dataset.view === target));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${target}`));
    if (target === "threats") loadThreats(1);
  }

  async function loadAllData() {
    const results = await Promise.allSettled([loadSources(), loadStats()]);
    if (results[0].status === "rejected") {
      $("sources-summary").textContent = results[0].reason?.message || "Failed to load providers";
    }
    if (results[1].status === "rejected") {
      $("kpi-threats-sub").textContent = results[1].reason?.message || "Failed to load stats";
    }
  }

  function wireEvents() {
    document.querySelectorAll(".nav-tab").forEach((tab) => {
      tab.addEventListener("click", () => switchView(tab.dataset.view));
    });

    // Overview general search
    $("search-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const q = $("search-input").value.trim();
      if (!q) return;
      runUnifiedSearch({
        query: q,
        type: $("search-type").value,
        sources: Array.from(state.selectedSources),
        submitBtn: $("search-submit"),
        defaultBtnLabel: "Search",
        errorEl: $("search-error"),
        statusEl: $("results-source-statuses"),
        gridEl: $("results-grid"),
        titleEl: $("results-title"),
        wrapEl: $("search-results-wrap"),
      });
    });

    $("clear-results-btn").addEventListener("click", () => {
      $("search-results-wrap").classList.add("hidden");
    });

    // Collapsible "Search with providers" panel
    $("toggle-providers-btn").addEventListener("click", () => {
      const panel = $("provider-panel");
      const btn = $("toggle-providers-btn");
      const isOpen = !panel.classList.toggle("hidden");
      btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });

    $("providers-local-btn").addEventListener("click", () => {
      state.selectedSources = new Set(["local"]);
      renderSourceToggles($("source-toggles"), null, state.selectedSources, updateProviderBadge);
      updateProviderBadge();
    });

    $("providers-all-btn").addEventListener("click", () => {
      const configured = state.sources.filter((s) => s.configured).map((s) => s.name);
      state.selectedSources = new Set(configured.length ? configured : ["local"]);
      renderSourceToggles($("source-toggles"), null, state.selectedSources, updateProviderBadge);
      updateProviderBadge();
    });

    // Clickable KPI cards -> inline breakdown drawer
    document.querySelectorAll(".kpi-interactive").forEach((card) => {
      const handler = () => toggleKpiDrawer(card.dataset.kpi);
      card.addEventListener("click", handler);
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          handler();
        }
      });
    });

    // Ransomware sub-tabs & forms
    document.querySelectorAll("#view-ransomware .sub-tab").forEach((b) => {
      b.addEventListener("click", () => setRansomwareMode(b.dataset.rwMode));
    });
    $("rw-victims-form").addEventListener("submit", (e) => { e.preventDefault(); runRansomwareVictims(); });
    $("rw-recent-form").addEventListener("submit", (e) => { e.preventDefault(); runRansomwareRecent(); });
    $("rw-recent-order").addEventListener("change", () => runRansomwareRecent());
    $("rw-neg-form").addEventListener("submit", (e) => { e.preventDefault(); runRansomwareNegotiations(); });
    $("rw-notes-form").addEventListener("submit", (e) => { e.preventDefault(); runRansomwareNotes(); });
    $("rw-iocs-form").addEventListener("submit", (e) => { e.preventDefault(); runRansomwareIocs(); });

    // Breaches workspace
    $("ws-breaches-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const q = $("ws-breaches-input").value.trim();
      if (!q) return;
      const chosen = Array.from(state.wsSources.breaches);
      runUnifiedSearch({
        query: q,
        type: $("ws-breaches-type").value,
        sources: chosen.length ? chosen : ["local"],
        submitBtn: $("ws-breaches-submit"),
        defaultBtnLabel: "Check exposure",
        errorEl: $("ws-breaches-error"),
        statusEl: $("ws-breaches-statuses"),
        gridEl: $("ws-breaches-results"),
      });
    });

    // IOCs workspace
    $("ws-iocs-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const q = $("ws-iocs-input").value.trim();
      if (!q) return;
      const chosen = Array.from(state.wsSources.iocs);
      runUnifiedSearch({
        query: q,
        type: $("ws-iocs-type").value,
        sources: chosen.length ? chosen : ["local"],
        submitBtn: $("ws-iocs-submit"),
        defaultBtnLabel: "Lookup IOC",
        errorEl: $("ws-iocs-error"),
        statusEl: $("ws-iocs-statuses"),
        gridEl: $("ws-iocs-results"),
      });
    });

    // CVEs workspace
    $("ws-cves-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const q = $("ws-cves-input").value.trim();
      if (!q) return;
      const avail = configuredSet();
      const sources = ["local", "circl_cve"].filter((s) => avail.has(s));
      runUnifiedSearch({
        query: q,
        type: "cve",
        sources: sources.length ? sources : ["local"],
        submitBtn: $("ws-cves-submit"),
        defaultBtnLabel: "Lookup CVE",
        errorEl: $("ws-cves-error"),
        statusEl: $("ws-cves-statuses"),
        gridEl: $("ws-cves-results"),
      });
    });

    // Example chips for Breaches, IOCs, CVEs
    document.querySelectorAll(".example-chip[data-fill-ws]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const ws = chip.dataset.fillWs;
        const type = chip.dataset.fillType;
        const q = chip.dataset.fillQ;
        const typeSel = $(`ws-${ws}-type`);
        if (typeSel && type) typeSel.value = type;
        const input = $(`ws-${ws}-input`);
        if (input) {
          input.value = q;
          input.focus();
        }
      });
    });

    // Threats search, source sub-tabs, filters & pagination
    $("threats-search-form").addEventListener("submit", (e) => {
      e.preventDefault();
      loadThreats(1);
    });
    $("filter-search").addEventListener("search", () => loadThreats(1));
    document.querySelectorAll("#view-threats .sub-tab").forEach((b) => {
      b.addEventListener("click", () => {
        setThreatsSource(b.dataset.threatSource || "");
        loadThreats(1);
      });
    });
    ["filter-category", "filter-risk", "filter-sort"].forEach((id) => {
      $(id).addEventListener("change", () => loadThreats(1));
    });
    $("prev-page-btn").addEventListener("click", () => loadThreats(state.threatsPage - 1));
    $("next-page-btn").addEventListener("click", () => loadThreats(state.threatsPage + 1));

    // Modals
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
    $("key-modal").addEventListener("click", (e) => {
      if (e.target === $("key-modal")) closeKeyModal();
    });

    // Live Explainable AI test modal
    $("open-ai-test-btn").addEventListener("click", openAiTestModal);
    $("close-ai-test-btn").addEventListener("click", closeAiTestModal);
    $("ai-test-modal").addEventListener("click", (e) => {
      if (e.target === $("ai-test-modal")) closeAiTestModal();
    });
    $("ai-test-form").addEventListener("submit", (e) => {
      e.preventDefault();
      runAiSandbox();
    });
    $("ai-test-clear").addEventListener("click", () => {
      $("ai-test-input").value = "";
      $("ai-test-output").replaceChildren();
      $("ai-test-error").classList.add("hidden");
      $("ai-test-input").focus();
    });
    document.querySelectorAll(".example-chip[data-ai-sample]").forEach((chip) => {
      chip.addEventListener("click", () => {
        $("ai-test-input").value = chip.dataset.aiSample;
        runAiSandbox();
      });
    });

    // Escape closes modals and open KPI drawer
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeDetailModal();
        closeKeyModal();
        closeAiTestModal();
        closeKpiDrawer();
      }
    });
  }

  async function init() {
    wireEvents();
    setRansomwareMode("victims");
    if (!getApiKey()) {
      openKeyModal();
      return;
    }
    await loadAllData();
  }

  init();
})();
