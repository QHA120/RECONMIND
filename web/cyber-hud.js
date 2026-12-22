(() => {
  "use strict";

  const isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || "");
  const shortcutLabel = isMac ? "⌘K" : "Ctrl+K";

  /* ========================================================================
     TACTICAL TOAST NOTIFICATIONS
     ======================================================================== */
  let toastStack = null;
  function showToast(title, message) {
    if (!toastStack) {
      toastStack = document.createElement("div");
      toastStack.className = "cyber-toast-stack";
      toastStack.setAttribute("role", "status");
      toastStack.setAttribute("aria-live", "polite");
      document.body.appendChild(toastStack);
    }
    const toast = document.createElement("div");
    toast.className = "cyber-toast";
    const strong = document.createElement("span");
    strong.className = "cyber-toast-title";
    strong.textContent = title;
    const body = document.createElement("span");
    body.textContent = message;
    toast.appendChild(strong);
    toast.appendChild(body);
    toastStack.appendChild(toast);

    setTimeout(() => {
      toast.remove();
    }, 2600);
  }

  /* ========================================================================
     TOPBAR QUICK COMMAND TRIGGER
     ======================================================================== */
  function injectTopbarTrigger(openPalette) {
    const topbarRight = document.querySelector(".topbar-right");
    if (!topbarRight || topbarRight.querySelector(".cyber-cmd-trigger")) return;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "cyber-cmd-trigger";
    btn.setAttribute("aria-label", "Open Command Palette");

    const text = document.createElement("span");
    text.textContent = "Command";
    const kbd = document.createElement("span");
    kbd.className = "cyber-kbd";
    kbd.textContent = shortcutLabel;

    btn.appendChild(text);
    btn.appendChild(kbd);
    btn.addEventListener("click", openPalette);

    topbarRight.insertBefore(btn, topbarRight.firstChild);
  }

  /* ========================================================================
     BOTTOM CYBER-OPS TELEMETRY HUD BAR
     ======================================================================== */
  function buildHudBar(openPalette, toggleScanlines) {
    if (document.querySelector(".cyber-hud-bar")) return;

    const bar = document.createElement("footer");
    bar.className = "cyber-hud-bar";
    bar.setAttribute("aria-label", "Tactical telemetry status bar");

    // Left group: status + active view + boundary
    const left = document.createElement("div");
    left.className = "cyber-hud-group";

    const statusPill = document.createElement("span");
    statusPill.className = "cyber-hud-pill";
    const dot = document.createElement("span");
    dot.className = "cyber-pulse-dot";
    const statusText = document.createElement("span");
    statusText.textContent = "OPS ONLINE";
    statusPill.appendChild(dot);
    statusPill.appendChild(statusText);

    const sep1 = document.createElement("span");
    sep1.className = "cyber-hud-sep cyber-hud-hide-mobile";

    const viewPill = document.createElement("span");
    viewPill.className = "cyber-hud-pill cyber-hud-hide-mobile";
    const viewLabel = document.createElement("span");
    viewLabel.textContent = "VIEW:";
    const viewVal = document.createElement("span");
    viewVal.className = "cyber-hud-val";
    viewVal.textContent = "OVERVIEW";
    viewPill.appendChild(viewLabel);
    viewPill.appendChild(viewVal);

    const sep2 = document.createElement("span");
    sep2.className = "cyber-hud-sep cyber-hud-hide-mobile";

    const cspPill = document.createElement("span");
    cspPill.className = "cyber-hud-pill cyber-hud-hide-mobile";
    cspPill.textContent = "CSP: SELF-ONLY";

    left.appendChild(statusPill);
    left.appendChild(sep1);
    left.appendChild(viewPill);
    left.appendChild(sep2);
    left.appendChild(cspPill);

    // Center group: live counters synced with dashboard metrics
    const center = document.createElement("div");
    center.className = "cyber-hud-group cyber-hud-hide-mobile";

    function makeCounter(label, valClass) {
      const wrap = document.createElement("span");
      wrap.className = "cyber-hud-pill";
      const lbl = document.createElement("span");
      lbl.textContent = label;
      const val = document.createElement("span");
      val.className = `cyber-hud-val ${valClass || ""}`.trim();
      val.textContent = "0";
      wrap.appendChild(lbl);
      wrap.appendChild(val);
      return { wrap, val };
    }

    const cHosts = makeCounter("HOSTS", "cyber-hud-val--lime");
    const cSvcs = makeCounter("SVCS", "cyber-hud-val--violet");
    const cPorts = makeCounter("PORTS", "");
    center.appendChild(cHosts.wrap);
    center.appendChild(cSvcs.wrap);
    center.appendChild(cPorts.wrap);

    // Right group: 3D shortcut + FX toggle + Command Palette + UTC Clock
    const right = document.createElement("div");
    right.className = "cyber-hud-group";

    const btn3D = document.createElement("button");
    btn3D.type = "button";
    btn3D.className = "cyber-hud-btn";
    btn3D.textContent = "3D GRAPH";
    btn3D.addEventListener("click", () => {
      document.querySelector('.nav-item[data-view="graph"]')?.click();
      if (window.ReconmindCyber3D) {
        window.ReconmindCyber3D.setMode("3d");
        showToast("3D TOPOLOGY", "Switched Network Graph to 3D interactive orbit.");
      }
    });

    const btnFx = document.createElement("button");
    btnFx.type = "button";
    btnFx.className = "cyber-hud-btn cyber-hud-hide-mobile";
    btnFx.textContent = "FX";
    btnFx.setAttribute("title", "Toggle tactical scanlines");
    btnFx.addEventListener("click", () => {
      const on = toggleScanlines();
      btnFx.classList.toggle("is-active", on);
    });

    const btnCmd = document.createElement("button");
    btnCmd.type = "button";
    btnCmd.className = "cyber-hud-btn";
    btnCmd.textContent = shortcutLabel;
    btnCmd.addEventListener("click", openPalette);

    const clockEl = document.createElement("span");
    clockEl.className = "cyber-hud-pill cyber-hud-val cyber-hud-hide-mobile";

    right.appendChild(btn3D);
    right.appendChild(btnFx);
    right.appendChild(btnCmd);
    right.appendChild(clockEl);

    bar.appendChild(left);
    bar.appendChild(center);
    bar.appendChild(right);
    document.body.appendChild(bar);

    function syncHudMetrics() {
      const activeNav = document.querySelector(".nav-item.is-active");
      const activeView = activeNav?.getAttribute("data-view") || "overview";
      viewVal.textContent = activeView.toUpperCase();

      const h = document.querySelector("#host-total")?.textContent?.trim() || "0";
      const s = document.querySelector("#metric-observed-services")?.textContent?.trim() || "0";
      const p = document.querySelector("#metric-open-ports")?.textContent?.trim() || "0";
      cHosts.val.textContent = h;
      cSvcs.val.textContent = s;
      cPorts.val.textContent = p;

      const is3D = Boolean(window.ReconmindCyber3D && window.ReconmindCyber3D.is3D());
      btn3D.classList.toggle("is-active", is3D && activeView === "graph");
    }

    function updateClock() {
      const now = new Date();
      const hh = String(now.getUTCHours()).padStart(2, "0");
      const mm = String(now.getUTCMinutes()).padStart(2, "0");
      const ss = String(now.getUTCSeconds()).padStart(2, "0");
      clockEl.textContent = `${hh}:${mm}:${ss}Z`;
    }

    updateClock();
    syncHudMetrics();
    setInterval(updateClock, 1000);
    setInterval(syncHudMetrics, 800);
    window.addEventListener("reconmind:cyber3d-mode", syncHudMetrics);
  }

  /* ========================================================================
     CMD+K / CTRL+K TACTICAL COMMAND PALETTE
     ======================================================================== */
  function createCommandPalette(toggleScanlines) {
    const backdrop = document.createElement("div");
    backdrop.className = "cyber-cmd-backdrop";
    backdrop.hidden = true;

    const dialog = document.createElement("div");
    dialog.className = "cyber-cmd-dialog";
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-label", "RECONMIND Command Palette");

    const header = document.createElement("div");
    header.className = "cyber-cmd-header";
    const prompt = document.createElement("span");
    prompt.className = "cyber-cmd-prompt";
    prompt.textContent = ">_";

    const input = document.createElement("input");
    input.type = "text";
    input.className = "cyber-cmd-input";
    input.placeholder = "Jump to view, toggle 3D topology, search hosts/services, run action...";
    input.setAttribute("autocomplete", "off");
    input.setAttribute("spellcheck", "false");

    const escHint = document.createElement("span");
    escHint.className = "cyber-kbd";
    escHint.textContent = "ESC";

    header.appendChild(prompt);
    header.appendChild(input);
    header.appendChild(escHint);

    const listEl = document.createElement("div");
    listEl.className = "cyber-cmd-list";
    listEl.setAttribute("role", "listbox");

    const footer = document.createElement("div");
    footer.className = "cyber-cmd-footer";
    const hints = document.createElement("div");
    hints.className = "cyber-cmd-hints";
    hints.textContent = "↑↓ Navigate  ·  ↵ Execute  ·  ESC Close";
    const countLabel = document.createElement("span");
    countLabel.textContent = "RECONMIND OPS";
    footer.appendChild(hints);
    footer.appendChild(countLabel);

    dialog.appendChild(header);
    dialog.appendChild(listEl);
    dialog.appendChild(footer);
    backdrop.appendChild(dialog);
    document.body.appendChild(backdrop);

    let lastFocused = null;
    let filteredCommands = [];
    let selectedIndex = 0;

    function jumpView(viewName, label) {
      const btn = document.querySelector(`.nav-item[data-view="${viewName}"]`);
      if (btn) {
        btn.click();
        showToast("NAVIGATION", `Switched to ${label}`);
      }
    }

    function buildCommands() {
      const cmds = [
        // 3D Engine commands
        {
          group: "3D ENGINE",
          title: "Open 3D Network Topology",
          sub: "Launch interactive 3D orbit graph with animated telemetry",
          tag: "3D",
          keywords: "3d graph topology orbit sphere holo",
          run: () => {
            document.querySelector('.nav-item[data-view="graph"]')?.click();
            window.ReconmindCyber3D?.setMode("3d");
            showToast("3D ENGINE", "3D Network Topology active.");
          },
        },
        {
          group: "3D ENGINE",
          title: "Switch Network Graph to 2D SVG",
          sub: "Return to flat accessible SVG graph renderer",
          tag: "2D",
          keywords: "2d svg flat graph",
          run: () => {
            document.querySelector('.nav-item[data-view="graph"]')?.click();
            window.ReconmindCyber3D?.setMode("2d");
            showToast("GRAPH MODE", "Switched to 2D SVG view.");
          },
        },
        {
          group: "3D ENGINE",
          title: "Toggle 3D Auto-Orbit",
          sub: "Start or pause continuous 3D camera rotation",
          tag: "3D",
          keywords: "rotate spin orbit camera",
          run: () => {
            window.ReconmindCyber3D?.toggleAutoRotate();
            showToast("3D CAMERA", "Toggled auto-orbit.");
          },
        },
        {
          group: "3D ENGINE",
          title: "Toggle 3D Stratum Layers",
          sub: "Separate Addresses, Hosts, and Services along vertical Z-planes",
          tag: "3D",
          keywords: "strata layers depth planes z-axis",
          run: () => {
            window.ReconmindCyber3D?.toggleStrata();
            showToast("3D LAYOUT", "Toggled vertical stratum planes.");
          },
        },
        {
          group: "3D ENGINE",
          title: "Reset 3D Camera",
          sub: "Re-center orbit angles, pan offset, and zoom level",
          tag: "3D",
          keywords: "reset fit center camera",
          run: () => {
            window.ReconmindCyber3D?.resetCamera();
            showToast("3D CAMERA", "Camera reset to default framing.");
          },
        },

        // Navigation commands
        {
          group: "NAVIGATION",
          title: "Overview",
          sub: "Telemetry KPIs, charts, AI analysis, and scan provenance",
          tag: "VIEW",
          keywords: "home dashboard kpi charts overview",
          run: () => jumpView("overview", "Overview"),
        },
        {
          group: "NAVIGATION",
          title: "Attack Surface",
          sub: "Exposed service findings and observation rules",
          tag: "VIEW",
          keywords: "surface exposure risk findings",
          run: () => jumpView("surface", "Attack Surface"),
        },
        {
          group: "NAVIGATION",
          title: "Host Inventory",
          sub: "Filter, search, and inspect discovered hosts",
          tag: "VIEW",
          keywords: "hosts ip mac inventory table",
          run: () => jumpView("hosts", "Host Inventory"),
        },
        ...(document.body.classList.contains("v1-cloud-active")
          ? []
          : [
              {
                group: "NAVIGATION",
                title: "Services",
                sub: "Open ports, protocols, products, and banners",
                tag: "VIEW",
                keywords: "services ports tcp udp banners",
                run: () => jumpView("services", "Services"),
              },
            ]),
        {
          group: "NAVIGATION",
          title: "Network Graph",
          sub: "Host-to-address and host-to-service topology",
          tag: "VIEW",
          keywords: "network graph map links",
          run: () => jumpView("graph", "Network Graph"),
        },
        ...(document.body.classList.contains("v1-cloud-active")
          ? []
          : [
              {
                group: "NAVIGATION",
                title: "Evidence",
                sub: "Artifact integrity, hashes, and provenance details",
                tag: "VIEW",
                keywords: "evidence hash sha256 provenance",
                run: () => jumpView("evidence", "Evidence"),
              },
            ]),
        {
          group: "NAVIGATION",
          title: "Reports",
          sub: "Offline report previews and exports",
          tag: "VIEW",
          keywords: "reports export pdf markdown",
          run: () => jumpView("reports", "Reports"),
        },
        {
          group: "NAVIGATION",
          title: "Settings",
          sub: "Workspace preferences and security boundary",
          tag: "VIEW",
          keywords: "settings preferences config",
          run: () => jumpView("settings", "Settings"),
        },

        // Workspace Actions
        {
          group: "ACTIONS",
          title: "Load JSON Artifact",
          sub: "Open local file picker for Nmap or RECONMIND JSON",
          tag: "FILE",
          keywords: "import upload open json file scan",
          run: () => document.querySelector("#scan-file")?.click(),
        },
        {
          group: "ACTIONS",
          title: "Refresh Stored Scan History",
          sub: "Query same-origin API for saved scans",
          tag: "SYNC",
          keywords: "refresh reload history sqlite",
          run: () => {
            document.querySelector("#refresh-history-btn")?.click();
            showToast("HISTORY", "Refreshing stored scan list.");
          },
        },
        {
          group: "ACTIONS",
          title: "Toggle Tactical Scanlines (FX)",
          sub: "Enable or disable subtle HUD scanline overlay",
          tag: "HUD",
          keywords: "scanlines crt fx visual theme",
          run: () => {
            const on = toggleScanlines();
            showToast("VISUAL FX", on ? "Tactical scanlines enabled." : "Tactical scanlines disabled.");
          },
        },
      ];

      // Conditional actions when artifact is loaded
      const saveBtn = document.querySelector("#save-history-btn");
      if (saveBtn && !saveBtn.hidden) {
        cmds.push({
          group: "ACTIONS",
          title: "Save Artifact to Local History",
          sub: "Persist currently loaded scan to local database",
          tag: "SAVE",
          keywords: "save persist store history",
          run: () => saveBtn.click(),
        });
      }

      const clearBtn = document.querySelector("#clear-artifact");
      if (clearBtn && !clearBtn.hidden) {
        cmds.push({
          group: "ACTIONS",
          title: "Unload Current Artifact",
          sub: "Clear loaded scan data from browser memory",
          tag: "CLEAR",
          keywords: "unload clear reset close artifact",
          run: () => clearBtn.click(),
        });
      }

      // Dynamic live topology nodes from loaded scan
      const nodes = window.ReconmindCyber3D ? window.ReconmindCyber3D.getNodes() : [];
      for (const n of nodes.slice(0, 60)) {
        cmds.push({
          group: "LOADED TOPOLOGY",
          title: n.label,
          sub: `Inspect ${n.type} node (${n.degree} links) in Graph view`,
          tag: n.type.toUpperCase(),
          keywords: `${n.type} ${n.label} ${n.id}`,
          run: () => {
            document.querySelector('.nav-item[data-view="graph"]')?.click();
            window.ReconmindCyber3D?.focusNode(n.id);
            showToast("NODE FOCUSED", `${n.type.toUpperCase()}: ${n.label}`);
          },
        });
      }

      return cmds;
    }

    function renderList() {
      const q = input.value.trim().toLowerCase();
      const all = buildCommands();
      filteredCommands = q
        ? all.filter((c) => {
            const hay = `${c.title} ${c.sub} ${c.group} ${c.keywords}`.toLowerCase();
            return q.split(/\s+/).every((tok) => hay.includes(tok));
          })
        : all.slice(0, 18);

      selectedIndex = Math.min(selectedIndex, Math.max(0, filteredCommands.length - 1));
      listEl.textContent = "";

      if (filteredCommands.length === 0) {
        const empty = document.createElement("div");
        empty.className = "cyber-cmd-empty";
        empty.textContent = `No commands or topology nodes match "${input.value.trim()}".`;
        listEl.appendChild(empty);
        countLabel.textContent = "0 MATCHES";
        return;
      }

      countLabel.textContent = `${filteredCommands.length} COMMAND${filteredCommands.length === 1 ? "" : "S"}`;

      let currentGroup = "";
      filteredCommands.forEach((cmd, idx) => {
        if (cmd.group !== currentGroup) {
          currentGroup = cmd.group;
          const gl = document.createElement("div");
          gl.className = "cyber-cmd-group-label";
          gl.textContent = currentGroup;
          listEl.appendChild(gl);
        }

        const item = document.createElement("button");
        item.type = "button";
        item.className = `cyber-cmd-item${idx === selectedIndex ? " is-selected" : ""}`;
        item.setAttribute("role", "option");
        item.setAttribute("aria-selected", String(idx === selectedIndex));

        const main = document.createElement("span");
        main.className = "cyber-cmd-item-main";
        const title = document.createElement("span");
        title.className = "cyber-cmd-item-title";
        title.textContent = cmd.title;
        const sub = document.createElement("span");
        sub.className = "cyber-cmd-item-sub";
        sub.textContent = cmd.sub;
        main.appendChild(title);
        main.appendChild(sub);

        const tag = document.createElement("span");
        tag.className = "cyber-cmd-item-tag";
        tag.textContent = cmd.tag;

        item.appendChild(main);
        item.appendChild(tag);

        item.addEventListener("mouseenter", () => {
          selectedIndex = idx;
          updateSelectionVisuals();
        });
        item.addEventListener("click", () => executeSelected(idx));
        listEl.appendChild(item);
      });
    }

    function updateSelectionVisuals() {
      const items = listEl.querySelectorAll(".cyber-cmd-item");
      items.forEach((el, idx) => {
        const sel = idx === selectedIndex;
        el.classList.toggle("is-selected", sel);
        el.setAttribute("aria-selected", String(sel));
        if (sel) el.scrollIntoView({ block: "nearest" });
      });
    }

    function executeSelected(idx) {
      const cmd = filteredCommands[typeof idx === "number" ? idx : selectedIndex];
      close();
      if (cmd && typeof cmd.run === "function") cmd.run();
    }

    function open() {
      if (!backdrop.hidden) return;
      lastFocused = document.activeElement;
      backdrop.hidden = false;
      input.value = "";
      selectedIndex = 0;
      renderList();
      input.focus();
    }

    function close() {
      if (backdrop.hidden) return;
      backdrop.hidden = true;
      if (lastFocused && typeof lastFocused.focus === "function") {
        lastFocused.focus();
      }
    }

    input.addEventListener("input", () => {
      selectedIndex = 0;
      renderList();
    });

    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        if (filteredCommands.length > 0) {
          selectedIndex = (selectedIndex + 1) % filteredCommands.length;
          updateSelectionVisuals();
        }
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (filteredCommands.length > 0) {
          selectedIndex = (selectedIndex - 1 + filteredCommands.length) % filteredCommands.length;
          updateSelectionVisuals();
        }
      } else if (e.key === "Enter") {
        e.preventDefault();
        executeSelected();
      } else if (e.key === "Escape") {
        e.preventDefault();
        close();
      }
    });

    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) close();
    });

    return { open, close, isOpen: () => !backdrop.hidden };
  }

  /* ========================================================================
     BOOTSTRAP & GLOBAL KEYBOARD SHORTCUTS
     ======================================================================== */
  function boot() {
    function toggleScanlines() {
      return document.body.classList.toggle("cyber-fx-scanlines");
    }

    const palette = createCommandPalette(toggleScanlines);
    injectTopbarTrigger(palette.open);
    buildHudBar(palette.open, toggleScanlines);

    window.addEventListener("keydown", (e) => {
      // Cmd+K / Ctrl+K opens Command Palette anywhere
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        if (palette.isOpen()) palette.close();
        else palette.open();
        return;
      }

      // Skip single-key shortcuts while typing inside form inputs
      const tag = (document.activeElement?.tagName || "").toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select") return;

      // Press "3" while inside Network Graph view to toggle 2D/3D
      const graphPanel = document.querySelector("#view-graph");
      if (e.key === "3" && graphPanel && !graphPanel.hidden && window.ReconmindCyber3D) {
        window.ReconmindCyber3D.toggleMode();
        showToast(
          "GRAPH RENDERER",
          window.ReconmindCyber3D.is3D() ? "3D Topology active." : "2D SVG view active."
        );
      }
    });

    window.ReconmindHUD = {
      openPalette: palette.open,
      closePalette: palette.close,
      toast: showToast,
      toggleScanlines,
    };
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot, { once: true });
  } else {
    boot();
  }
})();
