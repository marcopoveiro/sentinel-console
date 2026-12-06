// Copyright (C) 2026 Marco Mata and Sentinel console contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Sentinel console page logic.
// Everything that comes from a scan is written with textContent, never as HTML.
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const token = document.querySelector('meta[name="console-token"]').content;

  const SEV = {
    CRITICAL: { cls: "critical", word: "Dangerous" },
    HIGH: { cls: "high", word: "Weak" },
    MEDIUM: { cls: "medium", word: "Ageing" },
    LOW: { cls: "low", word: "Could be better" },
    INFO: { cls: "info", word: "Note" },
    CLEAR: { cls: "clear", word: "Nothing found" },
    NONE: { cls: "none", word: "Could not check" },
  };
  const ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  const sev = (name) => SEV[name] || SEV.INFO;

  let help = { lights: [], findings: [], words: [], about: [] };
  let helpById = new Map();
  let source = null;
  let ticker = null;
  let lastMode = "";

  // ---- small DOM helper ---------------------------------------------------

  function el(tag, props, ...kids) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key === "text") node.textContent = value;
      else node.setAttribute(key, value === true ? "" : value);
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid);
    }
    return node;
  }

  const light = (name, tag = "span", props = {}) =>
    el(tag, { ...props, class: `led lit ${sev(name).cls}` });

  // ---- views --------------------------------------------------------------

  function showView(name) {
    for (const view of ["scan", "help"]) {
      $(`view-${view}`).hidden = view !== name;
      $(`tab-${view}`).setAttribute("aria-selected", String(view === name));
    }
  }
  $("tab-scan").addEventListener("click", () => showView("scan"));
  $("tab-help").addEventListener("click", () => showView("help"));

  // ---- session pane -------------------------------------------------------

  const term = $("term");

  function addLine(kind, text) {
    const atEnd = term.scrollHeight - term.scrollTop - term.clientHeight < 40;
    term.append(el("div", { class: `ln ${kind}`, text }));
    if (atEnd) term.scrollTop = term.scrollHeight;
  }

  function clock(ms) {
    const total = ms / 1000;
    const mins = String(Math.floor(total / 60)).padStart(2, "0");
    const secs = (total % 60).toFixed(1).padStart(4, "0");
    return `${mins}:${secs}`;
  }

  function setRunning(running, label) {
    $("run").disabled = running;
    $("run").textContent = running ? "Scanning" : "Run scan";
    term.classList.toggle("live", running);
    $("st-state").textContent = label;
    clearInterval(ticker);
    if (running) {
      const began = performance.now();
      ticker = setInterval(() => { $("st-time").textContent = clock(performance.now() - began); }, 100);
    }
  }

  $("copy").addEventListener("click", async () => {
    const text = [...term.children].map((line) => line.textContent).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      $("copy").textContent = "Copied";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(term);
      getSelection().removeAllRanges();
      getSelection().addRange(range);
      $("copy").textContent = "Selected, press Ctrl+C";
    }
    setTimeout(() => { $("copy").textContent = "Copy output"; }, 2000);
  });

  // ---- starting and following a scan --------------------------------------

  function follow(id, fresh) {
    if (source) source.close();
    if (fresh) {
      term.replaceChildren();
      clearResults("Scanning. Lights appear when the scanner reports back.");
    }
    let finished = false;
    source = new EventSource(`/api/scans/${encodeURIComponent(id)}/events`);
    source.addEventListener("line", (event) => {
      const data = JSON.parse(event.data);
      addLine(data.k, data.t);
    });
    source.addEventListener("result", (event) => renderResults(JSON.parse(event.data)));
    source.addEventListener("done", (event) => {
      finished = true;
      source.close();
      const data = JSON.parse(event.data);
      setRunning(false, lastMode ? `finished, depth ${lastMode}` : "finished");
      $("st-time").textContent = `${data.seconds.toFixed(1)} s`;
    });
    source.onerror = () => {
      if (finished) return;
      source.close();
      addLine("fail", "The connection to the console was lost. Reload the page to pick the scan up again.");
      setRunning(false, "disconnected");
    };
  }

  async function runScan() {
    $("form-msg").textContent = "";
    const targets = $("targets").value.split(/[\s,]+/).filter(Boolean);
    const mode = document.querySelector('input[name="mode"]:checked').value;
    if (!targets.length) {
      $("form-msg").textContent = "Enter at least one address.";
      $("targets").focus();
      return;
    }
    lastMode = mode;
    remember(targets, mode);
    setRunning(true, `scanning, depth ${mode}`);
    $("st-time").textContent = "00:00.0";
    let response;
    try {
      response = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Console-Token": token },
        body: JSON.stringify({ targets, mode, allow_private: $("allow-private").checked }),
      });
    } catch {
      setRunning(false, "idle");
      $("form-msg").textContent = "The console is not answering. Check that it is still running.";
      return;
    }
    const body = await response.json().catch(() => ({}));
    if (response.status !== 201) {
      setRunning(false, "idle");
      $("form-msg").textContent = body.error || `The scan was not started (status ${response.status}).`;
      return;
    }
    follow(body.id, true);
  }

  $("scan-form").addEventListener("submit", (event) => { event.preventDefault(); runScan(); });
  $("targets").addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) { event.preventDefault(); runScan(); }
  });

  // ---- results ------------------------------------------------------------

  function clearResults(message) {
    $("plate").replaceChildren();
    $("detail").replaceChildren();
    $("summary").textContent = message;
  }

  function plural(n, one, many) { return `${n} ${n === 1 ? one : many}`; }

  function renderResults(data) {
    lastMode = data.mode || lastMode;
    const rows = data.targets || [];
    const counts = Object.fromEntries(ORDER.map((name) => [name, 0]));
    let unchecked = 0;
    let clear = 0;
    const leds = [];
    let first = null;

    const items = rows.map((row) => {
      const strip = el("div", { class: "leds" });
      const pick = (name, label, render) => {
        const button = el("button", {
          type: "button", class: `led ${sev(name).cls}`, "aria-pressed": "false",
          "aria-label": label, title: label,
        });
        button.addEventListener("click", () => {
          for (const other of leds) other.setAttribute("aria-pressed", String(other === button));
          $("detail").replaceChildren(...render());
        });
        strip.append(button);
        leds.push(button);
        return button;
      };

      let factsText;
      let factsClass = "port-facts";
      if (row.state !== "checked") {
        unchecked += 1;
        factsText = `Not checked: ${row.error || "no answer"}`;
        factsClass += " unchecked";
        pick("NONE", `Could not check ${row.target}`, () => renderUnchecked(row));
      } else if (!row.findings.length) {
        clear += 1;
        factsText = row.facts.join("; ");
        pick("CLEAR", `Nothing found on ${row.target}`, () => renderClear(row, data.mode));
      } else {
        factsText = row.facts.join("; ");
        for (const finding of row.findings) {
          if (finding.severity in counts) counts[finding.severity] += 1;
          const title = (helpById.get(finding.id) || {}).title || finding.id;
          const button = pick(finding.severity, `${sev(finding.severity).word}: ${title}`, () => renderFinding(row, finding));
          const rank = ORDER.indexOf(finding.severity);
          if (rank >= 0 && (!first || rank < first.rank)) first = { rank, button };
        }
      }

      const used = row.used !== null && row.budget !== null
        ? el("small", { text: `${row.used} of ${row.budget} connections` }) : null;
      return el("li", { class: "port" },
        strip,
        el("div", {},
          el("div", { class: "port-name" }, row.target, used),
          el("div", { class: factsClass, text: factsText })));
    });

    $("plate").replaceChildren(...items);

    const parts = ORDER.filter((name) => counts[name]).map((name) => `${counts[name]} ${sev(name).word.toLowerCase()}`);
    if (clear) parts.push(`${clear} with nothing found`);
    if (unchecked) parts.push(`${unchecked} not checked`);
    $("summary").textContent = `${plural(rows.length, "address", "addresses")}: ${parts.join(", ") || "no results"}.`;

    // The lights come on one after another, left to right, once.
    const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
    leds.forEach((button, index) => {
      if (still) button.classList.add("lit");
      else setTimeout(() => button.classList.add("lit"), 60 + index * 45);
    });

    if (first) first.button.click();
    else if (leds.length) leds[0].click();
  }

  function sevLine(name) {
    return el("p", { class: "sevline" }, light(name), sev(name).word);
  }

  function explain(entry) {
    if (!entry) return [];
    return [
      entry.means && el("h4", { text: "What it means" }),
      entry.means && el("p", { class: "prose", text: entry.means }),
      entry.why && el("h4", { text: "Why it matters" }),
      entry.why && el("p", { class: "prose", text: entry.why }),
      entry.replace && el("h4", { text: "What to do" }),
      entry.replace && el("p", { class: "prose", text: entry.replace }),
      entry.note && el("p", { class: "prose note", text: entry.note }),
    ];
  }

  function scannerDetails(summaryText, steps, standards) {
    const hasSteps = steps && steps.length;
    const hasStandards = standards && standards.length;
    if (!summaryText && !hasSteps && !hasStandards) return null;
    return el("details", {},
      el("summary", { text: "Details from the scanner" }),
      summaryText && el("p", { class: "prose", text: summaryText }),
      hasSteps && el("h4", { text: "Steps it suggests" }),
      hasSteps && el("ol", { class: "steps" }, steps.map((step) => el("li", {},
        el("span", { text: step.action || "" }),
        step.os && el("span", { class: "os", text: ` (${step.os})` }),
        step.command && el("pre", { class: "cmd", text: step.command }),
        step.verification && el("p", { class: "verify", text: `Check afterwards: ${step.verification}` })))),
      hasStandards && el("h4", { text: "Standards it cites" }),
      hasStandards && el("ul", { class: "standards" }, standards.map((item) => el("li", {},
        `${item.framework || ""}: ${item.status || ""}`,
        item.deadline && el("span", { text: `, since ${item.deadline}` }),
        item.citation && el("div", {}, el("span", { text: item.citation }))))));
  }

  function renderFinding(row, finding) {
    const entry = helpById.get(finding.id);
    const openHelp = el("button", { type: "button", class: "linkish", text: "Open this in Help" });
    openHelp.addEventListener("click", () => jumpToHelp(finding.id));
    return [
      sevLine(finding.severity),
      el("h3", { text: entry ? entry.title : finding.id }),
      el("p", { class: "where" }, el("code", { text: finding.id }), ` on ${row.target}`,
        finding.asset ? `, ${finding.asset}` : ""),
      ...explain(entry),
      scannerDetails(finding.summary, finding.steps, finding.standards),
      entry && openHelp,
    ].filter(Boolean);
  }

  function renderClear(row, mode) {
    return [
      sevLine("CLEAR"),
      el("h3", { text: "Nothing found" }),
      el("p", { class: "where", text: `${row.target}, depth ${mode}` }),
      el("h4", { text: "What it means" }),
      el("p", { class: "prose", text: "The scanner reached this address and reported no problem at this depth." }),
      row.facts.length ? el("h4", { text: "What it saw" }) : null,
      ...row.facts.map((fact) => el("p", { class: "prose", text: fact })),
      mode !== "extensive" && el("h4", { text: "To be more sure" }),
      mode !== "extensive" && el("p", { class: "prose", text: "Run the extensive depth. It also tries old protocols and weak ciphers." }),
    ].filter(Boolean);
  }

  function reasonHint(reason) {
    const text = String(reason || "").toLowerCase();
    if (text.includes("refused")) return "Nothing is listening on that port, or a firewall rejected the connection.";
    if (text.includes("dns")) return "The name could not be found. Check the spelling, or use the IP address.";
    if (text.includes("safety policy")) return "The scanner refuses this address. It never scans this machine itself or link-local addresses, and it scans private networks only when that box is ticked.";
    if (text.includes("tls alert")) return "The server answered but refused the handshake. One known cause: servers that accept only the newer post-quantum settings, which scanner 0.1.0-beta.1 does not offer.";
    if (text.includes("timed out") || text.includes("temporarily unavailable")) return "The address did not answer in time.";
    if (text.includes("malformed") || text.includes("deframing")) return "Something answered, but it does not speak TLS on that port.";
    return "The scanner got no usable answer from this address.";
  }

  function renderUnchecked(row) {
    return [
      sevLine("NONE"),
      el("h3", { text: "Could not check" }),
      el("p", { class: "where", text: row.target }),
      el("h4", { text: "What it means" }),
      el("p", { class: "prose", text: `${reasonHint(row.error)} This is not a pass: nothing is known about this address.` }),
      el("h4", { text: "What the scanner said" }),
      el("p", { class: "prose", text: row.error || "No reason given." }),
    ];
  }

  // ---- help ---------------------------------------------------------------

  function helpEntry(entry) {
    return el("article", { class: "entry", id: `help-${entry.id}`, "data-text": [entry.id, entry.title, entry.means, entry.why, entry.replace].join(" ").toLowerCase() },
      entry.severity ? sevLine(entry.severity) : null,
      el("h3", { text: entry.title }),
      el("p", { class: "where" }, el("code", { text: entry.id })),
      ...explain(entry).filter(Boolean),
      scannerDetails(entry.scanner_summary, entry.steps, entry.standards));
  }

  function renderHelp() {
    $("help-lights").replaceChildren(...help.lights.map((item) => el("li", {},
      light(item.sev), el("b", { text: item.word }), el("span", { text: item.act }))));
    $("legend").replaceChildren(...help.lights.map((item) => el("li", {}, light(item.sev), item.word)));
    $("help-findings").replaceChildren(...help.findings.map(helpEntry));
    $("help-words").replaceChildren(...help.words.flatMap((item) => [
      el("dt", { text: item.term }), el("dd", { text: item.meaning })]));
    $("help-about").replaceChildren(...help.about.map((text) => el("p", { text })));
  }

  $("help-filter").addEventListener("input", () => {
    const words = $("help-filter").value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const entry of $("help-findings").children) {
      const match = words.every((word) => entry.dataset.text.includes(word));
      entry.hidden = !match;
      if (match) shown += 1;
    }
    $("help-empty").hidden = shown > 0;
  });

  function jumpToHelp(id) {
    $("help-filter").value = "";
    $("help-filter").dispatchEvent(new Event("input"));
    showView("help");
    const entry = $(`help-${id}`);
    if (!entry) return;
    entry.scrollIntoView({ block: "start" });
    entry.classList.add("flash");
    setTimeout(() => entry.classList.remove("flash"), 1800);
  }

  // ---- the box remembers what was typed last, in this browser only ----------

  function remember(targets, mode) {
    try { localStorage.setItem("sentinel-console.last", JSON.stringify({ targets, mode })); } catch { /* storage off */ }
  }

  function recall() {
    try {
      const last = JSON.parse(localStorage.getItem("sentinel-console.last") || "null");
      if (!last) return;
      if (Array.isArray(last.targets)) $("targets").value = last.targets.join("\n");
      const radio = document.querySelector(`input[name="mode"][value="${CSS.escape(String(last.mode))}"]`);
      if (radio) radio.checked = true;
    } catch { /* nothing remembered */ }
  }

  // ---- start --------------------------------------------------------------

  async function start() {
    recall();
    try {
      help = await (await fetch("/api/help")).json();
      helpById = new Map(help.findings.map((entry) => [entry.id, entry]));
      renderHelp();
    } catch {
      $("summary").textContent = "The help text could not be loaded. Scans still work.";
    }
    try {
      const state = await (await fetch("/api/state")).json();
      if (state.running) {
        setRunning(true, "scanning");
        follow(state.running, true);
      } else if (state.last) {
        follow(state.last, true);
      }
    } catch { /* first visit with nothing to show */ }
  }
  start();
})();
