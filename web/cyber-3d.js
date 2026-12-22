(() => {
  "use strict";

  const HIGH_INTEREST_PORTS = /\b(21|22|23|25|53|80|111|135|139|389|443|445|1433|1521|2375|3306|3389|5432|5900|6379|8080|8443|9200|27017)\b/;

  const prefersReducedMotion = () =>
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function clamp(val, min, max) {
    return Math.max(min, Math.min(max, val));
  }

  function safeInt(selector) {
    const el = document.querySelector(selector);
    if (!el) return 0;
    const n = parseInt((el.textContent || "0").replace(/[^0-9]/g, ""), 10);
    return Number.isFinite(n) ? n : 0;
  }

  /* ========================================================================
     MODULE 1: HERO HOLOGRAPHIC RECON CORE (Ambient Interactive 3D Sphere)
     ======================================================================== */
  function initHeroHoloCore() {
    const intro = document.querySelector("#import-banner .import-intro");
    if (!intro || intro.querySelector(".cyber-holo-card")) return;

    const card = document.createElement("div");
    card.className = "cyber-holo-card";
    card.setAttribute("aria-hidden", "true");

    const canvas = document.createElement("canvas");
    canvas.className = "cyber-holo-canvas";
    card.appendChild(canvas);

    const overlay = document.createElement("div");
    overlay.className = "cyber-holo-overlay";

    const topRow = document.createElement("div");
    topRow.className = "cyber-holo-row";
    const badge = document.createElement("span");
    badge.className = "cyber-holo-badge";
    const dot = document.createElement("span");
    dot.className = "cyber-pulse-dot";
    const badgeLabel = document.createElement("span");
    badgeLabel.textContent = "3D SURFACE LATTICE";
    badge.appendChild(dot);
    badge.appendChild(badgeLabel);

    const telemetryRight = document.createElement("span");
    telemetryRight.textContent = "LOCAL MEMORY // ZERO EGRESS";
    topRow.appendChild(badge);
    topRow.appendChild(telemetryRight);

    const bottomRow = document.createElement("div");
    bottomRow.className = "cyber-holo-row";
    const statsEl = document.createElement("span");
    statsEl.textContent = "STANDBY // AWAITING ARTIFACT";
    const coordsEl = document.createElement("span");
    coordsEl.textContent = "AZ 000.0 / EL 018.0";
    bottomRow.appendChild(statsEl);
    bottomRow.appendChild(coordsEl);

    overlay.appendChild(topRow);
    overlay.appendChild(bottomRow);
    card.appendChild(overlay);
    intro.appendChild(card);

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    // Generate Fibonacci sphere points
    const spherePoints = [];
    const totalPts = 78;
    const goldenAngle = Math.PI * (3 - Math.sqrt(5));
    for (let i = 0; i < totalPts; i++) {
      const y = 1 - (i / (totalPts - 1)) * 2;
      const radius = Math.sqrt(1 - y * y);
      const theta = goldenAngle * i;
      spherePoints.push({
        x: Math.cos(theta) * radius,
        y,
        z: Math.sin(theta) * radius,
        beacon: i % 7 === 0,
      });
    }

    let width = 300;
    let height = 170;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let yaw = 0;
    let pitch = 0.28;
    let targetPitch = 0.28;
    let pointerOffset = 0;
    let rafId = 0;

    function resize() {
      const rect = card.getBoundingClientRect();
      if (rect.width < 10 || rect.height < 10) return;
      width = rect.width;
      height = rect.height;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }

    const ro = new ResizeObserver(resize);
    ro.observe(card);
    resize();

    card.addEventListener("pointermove", (e) => {
      const rect = card.getBoundingClientRect();
      const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = ((e.clientY - rect.top) / rect.height) * 2 - 1;
      pointerOffset = nx * 0.018;
      targetPitch = clamp(0.28 + ny * 0.45, -0.7, 0.9);
    });

    card.addEventListener("pointerleave", () => {
      pointerOffset = 0;
      targetPitch = 0.28;
    });

    function drawFrame(now) {
      rafId = requestAnimationFrame(drawFrame);
      if (document.hidden || width < 10) return;

      const reduced = prefersReducedMotion();
      const hosts = safeInt("#host-total");
      const ports = safeInt("#metric-open-ports");
      const speed = reduced ? 0.0004 : hosts > 0 ? 0.0055 : 0.0028;

      yaw += speed + pointerOffset;
      pitch += (targetPitch - pitch) * 0.08;

      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = height * 0.52;
      const R = Math.min(width * 0.28, height * 0.41);
      const fov = 320;
      const cosY = Math.cos(yaw);
      const sinY = Math.sin(yaw);
      const cosP = Math.cos(pitch);
      const sinP = Math.sin(pitch);

      // Orbital ring
      ctx.beginPath();
      for (let i = 0; i <= 64; i++) {
        const a = (i / 64) * Math.PI * 2;
        const rx = Math.cos(a) * R * 1.48;
        const rz = Math.sin(a) * R * 1.48;
        const ry = Math.sin(a * 2 + yaw) * 4;
        const y1 = ry * cosP - rz * sinP;
        const z1 = ry * sinP + rz * cosP;
        const scale = fov / (fov + z1 + 140);
        const sx = cx + rx * scale;
        const sy = cy + y1 * scale;
        if (i === 0) ctx.moveTo(sx, sy);
        else ctx.lineTo(sx, sy);
      }
      ctx.strokeStyle = hosts > 0 ? "rgba(163, 255, 18, 0.28)" : "rgba(56, 242, 255, 0.24)";
      ctx.lineWidth = 1;
      ctx.stroke();

      // Project sphere nodes
      const projected = spherePoints.map((pt) => {
        const x0 = pt.x * R;
        const y0 = pt.y * R;
        const z0 = pt.z * R;
        const x1 = x0 * cosY - z0 * sinY;
        const z1 = x0 * sinY + z0 * cosY;
        const y2 = y0 * cosP - z1 * sinP;
        const z2 = y0 * sinP + z1 * cosP;
        const scale = fov / (fov + z2 + 140);
        return {
          sx: cx + x1 * scale,
          sy: cy + y2 * scale,
          z: z2,
          scale,
          beacon: pt.beacon,
        };
      });

      // Draw lattice chords between near neighbors
      ctx.lineWidth = 0.8;
      for (let i = 0; i < projected.length; i++) {
        const a = projected[i];
        for (let j = i + 1; j < projected.length; j++) {
          const b = projected[j];
          const dx = a.sx - b.sx;
          const dy = a.sy - b.sy;
          const d2 = dx * dx + dy * dy;
          if (d2 < 980) {
            const depthAlpha = clamp(((a.z + b.z) * 0.5 + R) / (2 * R), 0.1, 1);
            ctx.strokeStyle = `rgba(56, 242, 255, ${(0.22 * depthAlpha).toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(a.sx, a.sy);
            ctx.lineTo(b.sx, b.sy);
            ctx.stroke();
          }
        }
      }

      // Draw nodes back-to-front
      projected.sort((a, b) => a.z - b.z);
      const pulse = 0.5 + 0.5 * Math.sin(now * 0.004);
      for (const p of projected) {
        const depth = clamp((p.z + R) / (2 * R), 0.15, 1);
        const rad = (p.beacon ? 2.5 + pulse * 0.9 : 1.45) * p.scale;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, rad, 0, Math.PI * 2);
        if (p.beacon) {
          ctx.fillStyle = hosts > 0
            ? `rgba(163, 255, 18, ${(0.95 * depth).toFixed(2)})`
            : `rgba(192, 132, 252, ${(0.9 * depth).toFixed(2)})`;
        } else {
          ctx.fillStyle = `rgba(56, 242, 255, ${(0.85 * depth).toFixed(2)})`;
        }
        ctx.fill();
      }

      // Update lightweight text readout every ~12 frames
      if ((Math.floor(now / 120) % 2) === 0) {
        const degYaw = (((yaw * 180) / Math.PI) % 360 + 360) % 360;
        const degPitch = (pitch * 180) / Math.PI;
        coordsEl.textContent = `AZ ${degYaw.toFixed(1).padStart(5, "0")} / EL ${degPitch.toFixed(1)}`;
        statsEl.textContent = hosts > 0
          ? `ACTIVE TELEMETRY // ${hosts} HOSTS / ${ports} OPEN PORTS`
          : "STANDBY // DROP JSON ARTIFACT TO MAP TOPOLOGY";
      }
    }

    rafId = requestAnimationFrame(drawFrame);
    window.addEventListener("beforeunload", () => {
      cancelAnimationFrame(rafId);
      ro.disconnect();
    });
  }

  /* ========================================================================
     MODULE 2: INTERACTIVE 3D NETWORK TOPOLOGY ENGINE (#view-graph)
     ======================================================================== */
  function createTopology3DEngine() {
    const toolbar = document.querySelector("#view-graph .graph-toolbar");
    const canvasWrap = document.querySelector("#view-graph .graph-canvas-wrap");
    const svgEl = document.querySelector("#network-graph-svg");
    if (!toolbar || !canvasWrap || !svgEl) return null;

    // 1. Inject [ 2D SVG | 3D TOPOLOGY ] mode switch (default = 2D SVG for full test compat)
    const modeSwitch = document.createElement("div");
    modeSwitch.className = "cyber-mode-switch";
    modeSwitch.setAttribute("role", "group");
    modeSwitch.setAttribute("aria-label", "Graph renderer mode");

    const btn2D = document.createElement("button");
    btn2D.type = "button";
    btn2D.className = "cyber-mode-btn is-active";
    btn2D.textContent = "2D SVG";
    btn2D.setAttribute("aria-pressed", "true");

    const btn3D = document.createElement("button");
    btn3D.type = "button";
    btn3D.className = "cyber-mode-btn";
    btn3D.textContent = "3D TOPOLOGY";
    btn3D.setAttribute("aria-pressed", "false");

    modeSwitch.appendChild(btn2D);
    modeSwitch.appendChild(btn3D);

    const zoomControls = toolbar.querySelector(".graph-zoom-controls");
    if (zoomControls) toolbar.insertBefore(modeSwitch, zoomControls);
    else toolbar.appendChild(modeSwitch);

    // 2. Build 3D Stage Container
    const stage = document.createElement("div");
    stage.className = "cyber-3d-stage";
    stage.hidden = true;
    stage.setAttribute("aria-label", "Interactive 3D attack surface topology canvas");

    const canvas = document.createElement("canvas");
    canvas.className = "cyber-3d-canvas";
    stage.appendChild(canvas);

    // Top HUD inside 3D stage
    const hudTop = document.createElement("div");
    hudTop.className = "cyber-3d-hud-top";

    const telemetry = document.createElement("div");
    telemetry.className = "cyber-3d-telemetry";
    const telemetryText = document.createElement("span");
    telemetryText.textContent = "3D ENGINE READY";
    telemetry.appendChild(telemetryText);

    const ctrlGroup = document.createElement("div");
    ctrlGroup.className = "cyber-3d-controls";

    function makeCtrl(label, initialOn) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = `cyber-3d-ctrl-btn${initialOn ? " is-on" : ""}`;
      b.textContent = label;
      return b;
    }

    const btnOrbit = makeCtrl("AUTO-ORBIT", true);
    const btnStrata = makeCtrl("STRATA", true);
    const btnPackets = makeCtrl("PACKETS", true);
    const btnReset3D = makeCtrl("RESET CAM", false);
    const btnExpand = makeCtrl("EXPAND", false);

    ctrlGroup.appendChild(btnOrbit);
    ctrlGroup.appendChild(btnStrata);
    ctrlGroup.appendChild(btnPackets);
    ctrlGroup.appendChild(btnReset3D);
    ctrlGroup.appendChild(btnExpand);

    hudTop.appendChild(telemetry);
    hudTop.appendChild(ctrlGroup);
    stage.appendChild(hudTop);

    // Bottom HUD inside 3D stage
    const hudBottom = document.createElement("div");
    hudBottom.className = "cyber-3d-hud-bottom";

    const hint = document.createElement("div");
    hint.className = "cyber-3d-hint";
    hint.textContent = "DRAG: ORBIT  |  SHIFT+DRAG: PAN  |  SCROLL: ZOOM  |  CLICK NODE: INSPECT";

    const hoverCard = document.createElement("div");
    hoverCard.className = "cyber-3d-hover-card";
    hoverCard.hidden = true;
    const hoverType = document.createElement("span");
    hoverType.className = "cyber-3d-hover-type";
    const hoverTitle = document.createElement("strong");
    hoverTitle.className = "cyber-3d-hover-title";
    const hoverMeta = document.createElement("span");
    hoverMeta.className = "cyber-3d-hover-meta";
    hoverCard.appendChild(hoverType);
    hoverCard.appendChild(hoverTitle);
    hoverCard.appendChild(hoverMeta);

    hudBottom.appendChild(hint);
    hudBottom.appendChild(hoverCard);
    stage.appendChild(hudBottom);

    const renderControls = canvasWrap.querySelector(".graph-render-controls");
    if (renderControls) canvasWrap.insertBefore(stage, renderControls);
    else canvasWrap.appendChild(stage);

    const ctx = canvas.getContext("2d");
    if (!ctx) return null;

    // 3. Engine State
    const eng = {
      active: false,
      autoRotate: !prefersReducedMotion(),
      strata: true,
      packets: !prefersReducedMotion(),
      expanded: false,
      width: 800,
      height: 540,
      dpr: Math.min(window.devicePixelRatio || 1, 2),
      yaw: 0.55,
      pitch: 0.42,
      velYaw: 0,
      velPitch: 0,
      zoom: 1.0,
      panX: 0,
      panY: 0,
      nodes: [],
      edges: [],
      pulses: [],
      projected: [],
      hoveredId: null,
      selectedId: null,
      dragging: false,
      dragMode: "orbit",
      lastX: 0,
      lastY: 0,
      downX: 0,
      downY: 0,
    };

    btnOrbit.setAttribute("aria-pressed", String(eng.autoRotate));
    btnStrata.setAttribute("aria-pressed", String(eng.strata));
    btnPackets.setAttribute("aria-pressed", String(eng.packets));
    btnExpand.setAttribute("aria-pressed", String(eng.expanded));
    if (!eng.autoRotate) btnOrbit.classList.remove("is-on");
    if (!eng.packets) btnPackets.classList.remove("is-on");

    function resize() {
      const rect = stage.getBoundingClientRect();
      if (rect.width < 20 || rect.height < 20) return;
      eng.width = rect.width;
      eng.height = rect.height;
      eng.dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(eng.width * eng.dpr);
      canvas.height = Math.round(eng.height * eng.dpr);
      ctx.setTransform(eng.dpr, 0, 0, eng.dpr, 0, 0);
    }

    const ro = new ResizeObserver(resize);
    ro.observe(stage);

    // 4. Parse Live Graph Directly from #network-graph-svg
    function parseTransformXY(el) {
      const tr = el.getAttribute("transform") || "";
      const m = tr.match(/translate\(\s*([+-]?\d*\.?\d+)(?:[\s,]+([+-]?\d*\.?\d+))?\s*\)/);
      if (m) return { x: parseFloat(m[1]), y: parseFloat(m[2] || "0") };
      const circle = el.querySelector("circle");
      if (circle) {
        return {
          x: parseFloat(circle.getAttribute("cx") || "0"),
          y: parseFloat(circle.getAttribute("cy") || "0"),
        };
      }
      const rect = el.querySelector("rect");
      if (rect) {
        return {
          x: parseFloat(rect.getAttribute("x") || "0") + parseFloat(rect.getAttribute("width") || "0") * 0.5,
          y: parseFloat(rect.getAttribute("y") || "0") + parseFloat(rect.getAttribute("height") || "0") * 0.5,
        };
      }
      return { x: 0, y: 0 };
    }

    function parseEdgeEndpoints(edgeEl) {
      if (edgeEl.tagName.toLowerCase() === "line") {
        return {
          x1: parseFloat(edgeEl.getAttribute("x1") || "0"),
          y1: parseFloat(edgeEl.getAttribute("y1") || "0"),
          x2: parseFloat(edgeEl.getAttribute("x2") || "0"),
          y2: parseFloat(edgeEl.getAttribute("y2") || "0"),
        };
      }
      const d = edgeEl.getAttribute("d") || "";
      const nums = d.match(/[+-]?\d*\.?\d+/g);
      if (nums && nums.length >= 4) {
        return {
          x1: parseFloat(nums[0]),
          y1: parseFloat(nums[1]),
          x2: parseFloat(nums[nums.length - 2]),
          y2: parseFloat(nums[nums.length - 1]),
        };
      }
      return null;
    }

    function hashFloat(str, seed) {
      let h = seed || 2166136261;
      for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 16777619);
      }
      return ((h >>> 0) % 1000) / 1000;
    }

    function syncFromSvg() {
      const nodeEls = Array.from(svgEl.querySelectorAll(".graph-node"));
      const rawNodes = nodeEls.map((el, idx) => {
        const id = el.getAttribute("data-graph-node-id") || `node-${idx}`;
        let type = "host";
        if (el.classList.contains("graph-node--service")) type = "service";
        else if (el.classList.contains("graph-node--address")) type = "address";

        const labelEl = el.querySelector(".graph-node-label");
        const label = (labelEl && labelEl.textContent ? labelEl.textContent.trim() : "") ||
          el.getAttribute("aria-label") || id;
        const pos = parseTransformXY(el);
        const selected = el.classList.contains("is-selected") || el.getAttribute("aria-pressed") === "true";
        if (selected) eng.selectedId = id;

        return {
          id,
          type,
          label,
          ariaLabel: el.getAttribute("aria-label") || label,
          svgX: pos.x,
          svgY: pos.y,
          selected,
          highInterest: type === "service" && HIGH_INTEREST_PORTS.test(label),
          degree: 0,
        };
      });

      if (!rawNodes.some((n) => n.selected)) {
        eng.selectedId = null;
      }

      // Normalize 2D coordinates into 3D space
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      for (const n of rawNodes) {
        if (n.svgX < minX) minX = n.svgX;
        if (n.svgX > maxX) maxX = n.svgX;
        if (n.svgY < minY) minY = n.svgY;
        if (n.svgY > maxY) maxY = n.svgY;
      }
      const spanX = Math.max(1, maxX - minX);
      const spanY = Math.max(1, maxY - minY);
      const spread = rawNodes.length > 40 ? 270 : 210;

      const byId = new Map();
      eng.nodes = rawNodes.map((n, idx) => {
        const nx = rawNodes.length > 1 ? ((n.svgX - minX) / spanX) * 2 - 1 : 0;
        const ny = rawNodes.length > 1 ? ((n.svgY - minY) / spanY) * 2 - 1 : 0;

        // Place in volumetric 3D coordinates with deterministic organic depth
        const angle = (idx / Math.max(1, rawNodes.length)) * Math.PI * 2 + hashFloat(n.id, 13) * 0.4;
        const radial = Math.hypot(nx, ny);
        const jitter = (hashFloat(n.id, 97) - 0.5) * 42;

        const baseX = nx * spread + Math.cos(angle) * 18;
        const baseZ = ny * spread * 0.85 + Math.sin(angle) * 28 + jitter;

        // Vertical strata Y (Canvas Y: negative = up, positive = down)
        let strataY = 0;
        if (n.type === "address") strataY = -105;
        else if (n.type === "host") strataY = 0;
        else strataY = 105;

        const flatY = (hashFloat(n.id, 41) - 0.5) * 55 - radial * 24;

        const nodeObj = {
          ...n,
          x: baseX,
          yStrata: strataY + (hashFloat(n.id, 7) - 0.5) * 18,
          yFlat: flatY,
          z: baseZ,
        };
        byId.set(nodeObj.id, nodeObj);
        return nodeObj;
      });

      // Match SVG edges to parsed nodes
      function nearestNode(x, y) {
        let best = null;
        let bestD = Infinity;
        for (const n of eng.nodes) {
          const dx = n.svgX - x;
          const dy = n.svgY - y;
          const d = dx * dx + dy * dy;
          if (d < bestD) {
            bestD = d;
            best = n;
          }
        }
        return best;
      }

      const edgeEls = Array.from(svgEl.querySelectorAll(".graph-edge"));
      const parsedEdges = [];
      for (const edgeEl of edgeEls) {
        const srcId = edgeEl.getAttribute("data-source") || edgeEl.getAttribute("data-from");
        const dstId = edgeEl.getAttribute("data-target") || edgeEl.getAttribute("data-to");
        let a = srcId ? byId.get(srcId) : null;
        let b = dstId ? byId.get(dstId) : null;

        if (!a || !b) {
          const ep = parseEdgeEndpoints(edgeEl);
          if (ep) {
            a = nearestNode(ep.x1, ep.y1);
            b = nearestNode(ep.x2, ep.y2);
          }
        }

        if (a && b && a.id !== b.id) {
          a.degree++;
          b.degree++;
          parsedEdges.push({
            a,
            b,
            highlighted: edgeEl.classList.contains("is-highlighted"),
          });
        }
      }
      eng.edges = parsedEdges;

      // Seed animated data-packet pulses along edges (capped for 60 FPS)
      const pulseCount = Math.min(parsedEdges.length, 90);
      eng.pulses = [];
      for (let i = 0; i < pulseCount; i++) {
        const edgeIdx = Math.floor((i / Math.max(1, pulseCount)) * parsedEdges.length);
        eng.pulses.push({
          edgeIdx,
          t: hashFloat(`${i}`, 31),
          speed: 0.004 + hashFloat(`${i}`, 59) * 0.007,
        });
      }

      updateTelemetry();
    }

    function updateTelemetry() {
      const hosts = eng.nodes.filter((n) => n.type === "host").length;
      const addrs = eng.nodes.filter((n) => n.type === "address").length;
      const svcs = eng.nodes.filter((n) => n.type === "service").length;
      if (eng.nodes.length === 0) {
        telemetryText.textContent = "3D STANDBY // LOAD ARTIFACT TO MAP NODES";
      } else {
        telemetryText.textContent =
          `3D TOPOLOGY // ${hosts} HOSTS · ${addrs} ADDR · ${svcs} SERVICES · ${eng.edges.length} LINKS`;
      }
    }

    const observer = new MutationObserver(() => {
      syncFromSvg();
    });
    observer.observe(svgEl, { childList: true, subtree: true, attributes: true });
    syncFromSvg();

    // 5. Projection & 3D Rendering
    function projectPoint(x, y, z) {
      const cosY = Math.cos(eng.yaw);
      const sinY = Math.sin(eng.yaw);
      const cosP = Math.cos(eng.pitch);
      const sinP = Math.sin(eng.pitch);

      const x1 = x * cosY - z * sinY;
      const z1 = x * sinY + z * cosY;
      const y2 = y * cosP - z1 * sinP;
      const z2 = y * sinP + z1 * cosP;

      const camDist = 640 / eng.zoom;
      const fov = 560;
      const denom = Math.max(80, fov + z2 + camDist - 360);
      const scale = fov / denom;
      return {
        sx: eng.width * 0.5 + eng.panX + x1 * scale,
        sy: eng.height * 0.5 + eng.panY + y2 * scale,
        z: z2,
        scale,
      };
    }

    function drawTacticalPlane(yLevel, gridSize, step, strokeStyle, label) {
      ctx.save();
      ctx.strokeStyle = strokeStyle;
      ctx.lineWidth = 1;
      for (let v = -gridSize; v <= gridSize; v += step) {
        const p1 = projectPoint(-gridSize, yLevel, v);
        const p2 = projectPoint(gridSize, yLevel, v);
        ctx.beginPath();
        ctx.moveTo(p1.sx, p1.sy);
        ctx.lineTo(p2.sx, p2.sy);
        ctx.stroke();

        const q1 = projectPoint(v, yLevel, -gridSize);
        const q2 = projectPoint(v, yLevel, gridSize);
        ctx.beginPath();
        ctx.moveTo(q1.sx, q1.sy);
        ctx.lineTo(q2.sx, q2.sy);
        ctx.stroke();
      }
      if (label) {
        const lp = projectPoint(-gridSize + 12, yLevel, -gridSize + 12);
        ctx.font = '600 10px ui-monospace, "SFMono-Regular", Menlo, monospace';
        ctx.fillStyle = strokeStyle.replace(/[\d.]+\)$/, "0.65)");
        ctx.fillText(label, lp.sx, lp.sy - 4);
      }
      ctx.restore();
    }

    function drawNodeShape(p, node, now) {
      const isHovered = eng.hoveredId === node.id;
      const isSelected = eng.selectedId === node.id;
      const baseR = node.type === "host" ? 11 : node.type === "address" ? 7.5 : 8.5;
      const r = clamp(baseR * p.scale, 4, 24) * (isHovered || isSelected ? 1.28 : 1);

      let color = "#a3ff12";
      let glow = "rgba(163, 255, 18, 0.45)";
      if (node.type === "address") {
        color = "#38f2ff";
        glow = "rgba(56, 242, 255, 0.45)";
      } else if (node.type === "service") {
        color = node.highInterest ? "#ffb020" : "#c084fc";
        glow = node.highInterest ? "rgba(255, 176, 32, 0.5)" : "rgba(192, 132, 252, 0.45)";
      }

      // Outer halo
      const grad = ctx.createRadialGradient(p.sx, p.sy, r * 0.2, p.sx, p.sy, r * 2.5);
      grad.addColorStop(0, glow);
      grad.addColorStop(1, "rgba(0, 0, 0, 0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, r * 2.5, 0, Math.PI * 2);
      ctx.fill();

      // Selection / hover targeting reticle
      if (isSelected || isHovered) {
        const pulseR = r * (1.75 + 0.18 * Math.sin(now * 0.008));
        ctx.strokeStyle = isSelected ? "#ffffff" : color;
        ctx.lineWidth = isSelected ? 1.8 : 1.2;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, pulseR, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Node core geometry
      ctx.fillStyle = "#08101e";
      ctx.strokeStyle = color;
      ctx.lineWidth = isSelected ? 2.4 : 1.7;

      if (node.type === "host") {
        // Hexagon core
        ctx.beginPath();
        for (let i = 0; i < 6; i++) {
          const a = (Math.PI / 3) * i - Math.PI / 6;
          const vx = p.sx + Math.cos(a) * r;
          const vy = p.sy + Math.sin(a) * r;
          if (i === 0) ctx.moveTo(vx, vy);
          else ctx.lineTo(vx, vy);
        }
        ctx.closePath();
        ctx.fill();
        ctx.stroke();

        // Inner bright pip
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, r * 0.36, 0, Math.PI * 2);
        ctx.fill();
      } else if (node.type === "address") {
        // Diamond beacon
        ctx.beginPath();
        ctx.moveTo(p.sx, p.sy - r);
        ctx.lineTo(p.sx + r, p.sy);
        ctx.lineTo(p.sx, p.sy + r);
        ctx.lineTo(p.sx - r, p.sy);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
      } else {
        // Service orb
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, r, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, r * 0.42, 0, Math.PI * 2);
        ctx.fill();
      }

      // Label rendering (always for hovered/selected, or when count is compact)
      const showLabel =
        isHovered ||
        isSelected ||
        eng.nodes.length <= 42 ||
        (node.type === "host" && eng.nodes.length <= 90);

      if (showLabel && p.scale > 0.48) {
        const text = node.label.length > 26 ? `${node.label.slice(0, 24)}…` : node.label;
        ctx.font = `${isSelected || isHovered ? "700" : "500"} ${clamp(Math.round(11 * p.scale), 9, 13)}px ui-monospace, "SFMono-Regular", Menlo, monospace`;
        ctx.fillStyle = isSelected || isHovered ? "#ffffff" : "rgba(218, 236, 255, 0.85)";
        ctx.textAlign = "center";
        ctx.fillText(text, p.sx, p.sy + r + 13);
        ctx.textAlign = "start";
      }
    }

    function drawStandbyLattice(now) {
      drawTacticalPlane(110, 220, 55, "rgba(56, 242, 255, 0.14)", "SURFACE FLOOR");
      const rings = 3;
      for (let rIdx = 0; rIdx < rings; rIdx++) {
        const rad = 75 + rIdx * 52;
        const y = (rIdx - 1) * 48;
        ctx.beginPath();
        for (let i = 0; i <= 48; i++) {
          const a = (i / 48) * Math.PI * 2 + now * 0.0004 * (rIdx + 1);
          const p = projectPoint(Math.cos(a) * rad, y, Math.sin(a) * rad);
          if (i === 0) ctx.moveTo(p.sx, p.sy);
          else ctx.lineTo(p.sx, p.sy);
        }
        ctx.strokeStyle = rIdx === 1 ? "rgba(163, 255, 18, 0.3)" : "rgba(56, 242, 255, 0.25)";
        ctx.lineWidth = 1.2;
        ctx.stroke();
      }
    }

    function renderLoop(now) {
      requestAnimationFrame(renderLoop);
      if (!eng.active || document.hidden || eng.width < 20) return;

      if (!eng.dragging) {
        if (eng.autoRotate) eng.yaw += 0.0028;
        eng.yaw += eng.velYaw;
        eng.pitch = clamp(eng.pitch + eng.velPitch, -1.25, 1.25);
        eng.velYaw *= 0.92;
        eng.velPitch *= 0.92;
      }

      ctx.clearRect(0, 0, eng.width, eng.height);

      if (eng.nodes.length === 0) {
        drawStandbyLattice(now);
        return;
      }

      // Draw floor / stratum planes
      if (eng.strata) {
        drawTacticalPlane(-105, 260, 65, "rgba(56, 242, 255, 0.08)", "LAYER 01 // ADDRESSES");
        drawTacticalPlane(0, 260, 65, "rgba(163, 255, 18, 0.09)", "LAYER 02 // HOST CORE");
        drawTacticalPlane(105, 260, 65, "rgba(192, 132, 252, 0.08)", "LAYER 03 // SERVICES");
      } else {
        drawTacticalPlane(130, 260, 65, "rgba(56, 242, 255, 0.09)", "RECON PLANE");
      }

      // Project all nodes
      const projMap = new Map();
      const projList = eng.nodes.map((node) => {
        const y = eng.strata ? node.yStrata : node.yFlat;
        const p = projectPoint(node.x, y, node.z);
        const entry = { node, ...p };
        projMap.set(node.id, entry);
        return entry;
      });
      eng.projected = projList;

      // Draw edges
      for (const edge of eng.edges) {
        const pa = projMap.get(edge.a.id);
        const pb = projMap.get(edge.b.id);
        if (!pa || !pb) continue;

        const touchesFocus =
          eng.hoveredId === edge.a.id ||
          eng.hoveredId === edge.b.id ||
          eng.selectedId === edge.a.id ||
          eng.selectedId === edge.b.id ||
          edge.highlighted;

        ctx.beginPath();
        ctx.moveTo(pa.sx, pa.sy);
        ctx.lineTo(pb.sx, pb.sy);
        if (touchesFocus) {
          ctx.strokeStyle = "rgba(56, 242, 255, 0.85)";
          ctx.lineWidth = 1.9;
        } else {
          const avgScale = clamp((pa.scale + pb.scale) * 0.5, 0.3, 1.2);
          ctx.strokeStyle = `rgba(110, 175, 235, ${(0.24 * avgScale).toFixed(3)})`;
          ctx.lineWidth = 1;
        }
        ctx.stroke();
      }

      // Draw animated data-packet pulses along edges
      if (eng.packets && eng.pulses.length > 0) {
        for (const pulse of eng.pulses) {
          const edge = eng.edges[pulse.edgeIdx];
          if (!edge) continue;
          const pa = projMap.get(edge.a.id);
          const pb = projMap.get(edge.b.id);
          if (!pa || !pb) continue;
          pulse.t = (pulse.t + pulse.speed) % 1;
          const px = pa.sx + (pb.sx - pa.sx) * pulse.t;
          const py = pa.sy + (pb.sy - pa.sy) * pulse.t;
          ctx.fillStyle = edge.b.type === "service" ? "#c084fc" : "#38f2ff";
          ctx.beginPath();
          ctx.arc(px, py, 2.2, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // Painter's depth sort (farthest first -> nearest last)
      projList.sort((a, b) => b.z - a.z);
      for (const item of projList) {
        drawNodeShape(item, item.node, now);
      }
    }

    requestAnimationFrame(renderLoop);

    // 6. Pointer Interaction (Orbit, Pan, Zoom, Hit-Test, Click-to-Inspect)
    function hitTest(clientX, clientY) {
      const rect = canvas.getBoundingClientRect();
      const mx = clientX - rect.left;
      const my = clientY - rect.top;
      // Iterate nearest-first (reverse of painter's order)
      for (let i = eng.projected.length - 1; i >= 0; i--) {
        const item = eng.projected[i];
        const hitR = clamp(15 * item.scale, 10, 26);
        const dx = mx - item.sx;
        const dy = my - item.sy;
        if (dx * dx + dy * dy <= hitR * hitR) return item.node;
      }
      return null;
    }

    function updateHoverCard(node) {
      if (!node) {
        hoverCard.hidden = true;
        return;
      }
      hoverCard.hidden = false;
      hoverType.textContent = `${node.type.toUpperCase()} NODE${node.highInterest ? " // HIGH INTEREST" : ""}`;
      hoverTitle.textContent = node.label;
      hoverMeta.textContent = `${node.degree} linked observation${node.degree === 1 ? "" : "s"} · Click to inspect`;
    }

    canvas.addEventListener("pointerdown", (e) => {
      eng.dragging = true;
      eng.dragMode = e.shiftKey || e.button === 2 ? "pan" : "orbit";
      eng.lastX = e.clientX;
      eng.lastY = e.clientY;
      eng.downX = e.clientX;
      eng.downY = e.clientY;
      eng.velYaw = 0;
      eng.velPitch = 0;
      stage.classList.add("is-dragging");
      canvas.setPointerCapture(e.pointerId);
    });

    canvas.addEventListener("pointermove", (e) => {
      if (eng.dragging) {
        const dx = e.clientX - eng.lastX;
        const dy = e.clientY - eng.lastY;
        eng.lastX = e.clientX;
        eng.lastY = e.clientY;

        if (eng.dragMode === "pan") {
          eng.panX += dx;
          eng.panY += dy;
        } else {
          eng.yaw += dx * 0.007;
          eng.pitch = clamp(eng.pitch + dy * 0.007, -1.25, 1.25);
          eng.velYaw = dx * 0.0025;
          eng.velPitch = dy * 0.0025;
        }
        return;
      }

      const hit = hitTest(e.clientX, e.clientY);
      eng.hoveredId = hit ? hit.id : null;
      updateHoverCard(hit);
    });

    canvas.addEventListener("pointerup", (e) => {
      const moved = Math.hypot(e.clientX - eng.downX, e.clientY - eng.downY);
      eng.dragging = false;
      stage.classList.remove("is-dragging");

      if (moved < 6) {
        const hit = hitTest(e.clientX, e.clientY);
        if (hit) selectNode(hit.id);
      }
    });

    canvas.addEventListener("pointerleave", () => {
      if (!eng.dragging) {
        eng.hoveredId = null;
        updateHoverCard(null);
      }
    });

    canvas.addEventListener("contextmenu", (e) => e.preventDefault());

    canvas.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const factor = e.deltaY > 0 ? 0.91 : 1.1;
        eng.zoom = clamp(eng.zoom * factor, 0.35, 3.2);
      },
      { passive: false }
    );

    // Sync click back into real SVG node so dashboard.js updates #graph-inspector-body
    function selectNode(nodeId) {
      eng.selectedId = nodeId;
      const target = svgEl.querySelector(`.graph-node[data-graph-node-id="${CSS.escape(nodeId)}"]`);
      if (target) {
        target.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
      }
    }

    function setMode(mode) {
      const to3D = mode === "3d";
      eng.active = to3D;
      canvasWrap.classList.toggle("is-3d-active", to3D);
      stage.hidden = !to3D;
      btn2D.classList.toggle("is-active", !to3D);
      btn3D.classList.toggle("is-active", to3D);
      btn2D.setAttribute("aria-pressed", String(!to3D));
      btn3D.setAttribute("aria-pressed", String(to3D));
      if (to3D) {
        syncFromSvg();
        resize();
      } else if (eng.expanded) {
        toggleExpand(false);
      }
      window.dispatchEvent(new CustomEvent("reconmind:cyber3d-mode", { detail: { mode } }));
    }

    function toggleExpand(force) {
      eng.expanded = typeof force === "boolean" ? force : !eng.expanded;
      stage.classList.toggle("is-expanded", eng.expanded);
      btnExpand.classList.toggle("is-on", eng.expanded);
      btnExpand.setAttribute("aria-pressed", String(eng.expanded));
      btnExpand.textContent = eng.expanded ? "EXIT FULL" : "EXPAND";
      setTimeout(resize, 30);
    }

    function resetCamera() {
      eng.yaw = 0.55;
      eng.pitch = 0.42;
      eng.velYaw = 0;
      eng.velPitch = 0;
      eng.zoom = 1.0;
      eng.panX = 0;
      eng.panY = 0;
    }

    // Wire toolbar & stage controls
    btn2D.addEventListener("click", () => setMode("2d"));
    btn3D.addEventListener("click", () => setMode("3d"));

    btnOrbit.addEventListener("click", () => {
      eng.autoRotate = !eng.autoRotate;
      btnOrbit.classList.toggle("is-on", eng.autoRotate);
      btnOrbit.setAttribute("aria-pressed", String(eng.autoRotate));
    });

    btnStrata.addEventListener("click", () => {
      eng.strata = !eng.strata;
      btnStrata.classList.toggle("is-on", eng.strata);
      btnStrata.setAttribute("aria-pressed", String(eng.strata));
    });

    btnPackets.addEventListener("click", () => {
      eng.packets = !eng.packets;
      btnPackets.classList.toggle("is-on", eng.packets);
      btnPackets.setAttribute("aria-pressed", String(eng.packets));
    });

    btnReset3D.addEventListener("click", resetCamera);
    btnExpand.addEventListener("click", () => toggleExpand());

    // Also hook existing toolbar zoom/fit buttons when in 3D mode (non-destructively)
    document.querySelector("#graph-zoom-in")?.addEventListener("click", () => {
      if (eng.active) eng.zoom = clamp(eng.zoom * 1.18, 0.35, 3.2);
    });
    document.querySelector("#graph-zoom-out")?.addEventListener("click", () => {
      if (eng.active) eng.zoom = clamp(eng.zoom * 0.85, 0.35, 3.2);
    });
    document.querySelector("#graph-reset")?.addEventListener("click", () => {
      if (eng.active) resetCamera();
    });

    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && eng.expanded) toggleExpand(false);
    });

    return {
      setMode,
      toggleMode: () => setMode(eng.active ? "2d" : "3d"),
      is3D: () => eng.active,
      toggleAutoRotate: () => btnOrbit.click(),
      toggleStrata: () => btnStrata.click(),
      togglePackets: () => btnPackets.click(),
      resetCamera,
      focusNode: (nodeId) => {
        syncFromSvg();
        selectNode(nodeId);
        const node = eng.nodes.find((n) => n.id === nodeId);
        if (node) {
          eng.panX = 0;
          eng.panY = 0;
          eng.zoom = Math.max(eng.zoom, 1.35);
        }
      },
      getNodes: () => {
        syncFromSvg();
        return eng.nodes.map((n) => ({
          id: n.id,
          type: n.type,
          label: n.label,
          degree: n.degree,
          highInterest: n.highInterest,
        }));
      },
    };
  }

  function boot() {
    initHeroHoloCore();
    const api = createTopology3DEngine();
    if (api) window.ReconmindCyber3D = api;
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot, { once: true });
  } else {
    boot();
  }
})();
