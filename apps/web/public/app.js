// Mehen lander interactivity: Papyrus/Lapis theme switcher, serpent coil draw,
// hero quick-start & live approval card, 4-scenario interactive playground,
// OS-aware 5-tab install picker, copy buttons, and filterable activity feed.
// Zero external dependencies; strict CSP 'self' (no inline styles or eval).
(() => {
  "use strict";
  const reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;

  /* ---------- 1. Nav serpent coil draws once on load ---------- */
  (function drawCoil() {
    const coil = document.getElementById("nav-coil");
    if (!coil || reduced || typeof coil.animate !== "function") return;
    coil.classList.add("nav-coil-draw");
    const anim = coil.animate(
      [{ strokeDashoffset: 100 }, { strokeDashoffset: 0 }],
      { duration: 1250, easing: "cubic-bezier(0.35, 0, 0.2, 1)", delay: 100 }
    );
    anim.onfinish = () => coil.classList.remove("nav-coil-draw");
  })();

  /* ---------- 2. Papyrus / Lapis / System theme toggle ---------- */
  (function initThemeToggle() {
    const THEME_KEY = "mehen-theme";
    const MODES = ["light", "dark", "system"];
    const LABELS = { light: "Light", dark: "Dark", system: "Auto" };
    const btn = document.getElementById("theme-toggle");
    const label = document.getElementById("theme-label");
    const darkQuery = matchMedia("(prefers-color-scheme: dark)");

    function currentMode() {
      const attr = document.documentElement.dataset.theme;
      return MODES.includes(attr) ? attr : "light";
    }

    function syncMeta(mode) {
      const scheme = mode === "system" ? "light dark" : mode;
      const cs = document.querySelector('meta[name="color-scheme"]');
      if (cs) cs.setAttribute("content", scheme);
      const isDark = mode === "dark" || (mode === "system" && darkQuery.matches);
      const tc = document.querySelector('meta[name="theme-color"]');
      if (tc) tc.setAttribute("content", isDark ? "#0f1626" : "#fbf7ee");
    }

    function renderButton(mode) {
      if (!btn) return;
      btn.dataset.mode = mode;
      const text = LABELS[mode] || "Light";
      if (label) label.textContent = text;
      btn.setAttribute("aria-label", `Theme: ${text}. Click to switch appearance`);
    }

    function applyMode(mode, persist) {
      document.documentElement.dataset.theme = mode;
      syncMeta(mode);
      renderButton(mode);
      if (persist) {
        try {
          localStorage.setItem(THEME_KEY, mode);
        } catch (_) {
          // Storage unavailable; keep in-memory state.
        }
      }
    }

    renderButton(currentMode());
    syncMeta(currentMode());

    if (btn) {
      btn.addEventListener("click", () => {
        const cur = currentMode();
        const next = MODES[(MODES.indexOf(cur) + 1) % MODES.length];
        applyMode(next, true);
      });
    }

    darkQuery.addEventListener("change", () => {
      if (currentMode() === "system") syncMeta("system");
    });

    // Close mobile <details> menu on link click or Escape
    const navMenu = document.querySelector(".nav-menu");
    if (navMenu) {
      navMenu.querySelectorAll("a").forEach((a) => {
        a.addEventListener("click", () => { navMenu.open = false; });
      });
      document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && navMenu.open) navMenu.open = false;
      });
    }
  })();

  /* ---------- 3. Accessible tablist helper ---------- */
  function wireTabs(container, onSelect) {
    if (!container) return null;
    const tabs = [...container.querySelectorAll('[role="tab"]')];
    const panels = tabs.map((t) => document.getElementById(t.getAttribute("aria-controls") || ""));

    function select(idx, focusTab) {
      const target = (idx + tabs.length) % tabs.length;
      tabs.forEach((t, i) => {
        const active = i === target;
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.tabIndex = active ? 0 : -1;
        if (panels[i]) panels[i].hidden = !active;
      });
      if (focusTab && tabs[target]) tabs[target].focus();
      if (typeof onSelect === "function") onSelect(target, tabs[target]);
    }

    tabs.forEach((tab, i) => {
      tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
      tab.addEventListener("click", () => select(i, false));
      tab.addEventListener("keydown", (e) => {
        if (e.key === "ArrowRight") { e.preventDefault(); select(i + 1, true); }
        else if (e.key === "ArrowLeft") { e.preventDefault(); select(i - 1, true); }
        else if (e.key === "Home") { e.preventDefault(); select(0, true); }
        else if (e.key === "End") { e.preventDefault(); select(tabs.length - 1, true); }
      });
    });

    return { select, tabs };
  }

  wireTabs(document.querySelector('[data-tabs="hero-qs"]'));

  /* ---------- 4. 5-tab OS-aware install picker ---------- */
  (function initInstallPicker() {
    const picker = document.querySelector('[data-tabs="install-picker"]');
    const controller = wireTabs(picker);
    if (!controller) return;
    const plat = (
      (navigator.userAgentData && navigator.userAgentData.platform) ||
      navigator.platform ||
      navigator.userAgent ||
      ""
    ).toLowerCase();
    const isMobile = /iphone|ipad|ipod|android/.test(plat);
    let bestId = "inst-tab-agent";
    if (!isMobile && plat.includes("mac")) bestId = "inst-tab-brew";
    else if (!isMobile && plat.includes("linux")) bestId = "inst-tab-script";

    const idx = controller.tabs.findIndex((t) => t.id === bestId);
    if (idx >= 0) {
      controller.select(idx, false);
      const osBadge = document.getElementById("inst-os-badge");
      if (osBadge) {
        if (bestId === "inst-tab-brew" || bestId === "inst-tab-script") {
          const targetTab = controller.tabs[idx];
          if (targetTab && !targetTab.contains(osBadge)) targetTab.appendChild(osBadge);
          osBadge.hidden = false;
        } else {
          osBadge.hidden = true;
        }
      }
    }
  })();

  /* ---------- 5. Hero terminal typing + interactive approval card ---------- */
  (function initHeroInteractive() {
    const code = document.getElementById("hero-type");
    const held = document.getElementById("hero-held");
    const badge = document.getElementById("hero-held-badge");
    const cue = document.getElementById("hero-held-cue");
    const foot = document.getElementById("hero-held-foot");
    const approveBtn = document.getElementById("hero-approve");
    const declineBtn = document.getElementById("hero-decline");
    const replayBtn = document.getElementById("hero-replay");

    const BASE_TERM_HTML = code ? code.innerHTML : "";
    let typingDone = true;
    let typingTimer = 0;

    function finishTypingImmediately() {
      if (!code || typingDone) return;
      clearTimeout(typingTimer);
      typingDone = true;
      code.innerHTML = BASE_TERM_HTML;
    }

    if (code && !reduced) {
      typingDone = false;
      const lines = BASE_TERM_HTML.split("\n");
      code.innerHTML = "";
      const cursor = document.createElement("span");
      cursor.className = "cursor";
      const prompt = '<span class="p">$</span> ';
      let i = 0;
      const next = () => {
        if (typingDone) return;
        if (i >= lines.length) {
          cursor.remove();
          typingDone = true;
          return;
        }
        const line = lines[i++];
        if (line.startsWith(prompt)) {
          const text = line.slice(prompt.length);
          const typed = document.createElement("span");
          code.insertAdjacentHTML("beforeend", prompt);
          code.appendChild(typed);
          code.appendChild(cursor);
          let c = 0;
          const tick = () => {
            if (typingDone) return;
            typed.textContent = text.slice(0, ++c);
            if (c < text.length) typingTimer = setTimeout(tick, 28);
            else {
              code.insertAdjacentText("beforeend", "\n");
              typingTimer = setTimeout(next, 240);
            }
          };
          typingTimer = setTimeout(tick, 140);
        } else {
          cursor.remove();
          code.insertAdjacentHTML("beforeend", line + "\n");
          code.appendChild(cursor);
          typingTimer = setTimeout(next, line.includes('class="hold"') ? 340 : 120);
        }
      };
      code.appendChild(cursor);
      typingTimer = setTimeout(next, 350);
    }

    if (!held || !approveBtn || !declineBtn || !replayBtn) return;
    let verifyTimer = 0;

    function setBadge(text) {
      if (!badge) return;
      badge.innerHTML = `<svg class="glyph" viewBox="0 0 64 64" aria-hidden="true"><use href="#m-crossing"/></svg>${text}`;
    }

    function resetHero() {
      clearTimeout(verifyTimer);
      finishTypingImmediately();
      held.dataset.state = "held";
      setBadge("Waiting for approval");
      approveBtn.disabled = false;
      approveBtn.hidden = false;
      approveBtn.textContent = "Approve with passkey";
      declineBtn.hidden = false;
      replayBtn.hidden = true;
      if (cue) cue.hidden = false;
      if (foot) foot.textContent = "Expires in 9:41. Click Approve or Decline to test.";
      if (code) code.innerHTML = BASE_TERM_HTML;
    }

    approveBtn.addEventListener("click", () => {
      finishTypingImmediately();
      held.dataset.state = "verifying";
      setBadge("Verifying passkey");
      approveBtn.disabled = true;
      approveBtn.textContent = "Touch ID...";
      declineBtn.hidden = true;
      if (cue) cue.hidden = true;
      if (foot) foot.textContent = "Signing WebAuthn assertion for POST /v1/refunds...";

      const done = () => {
        held.dataset.state = "approved";
        setBadge("Approved via passkey");
        approveBtn.hidden = true;
        replayBtn.hidden = false;
        if (foot) foot.textContent = "Receipt sha256:9c4e..f1 logged. Agent resumed.";
        if (code) {
          code.innerHTML =
            BASE_TERM_HTML +
            '\n<span class="ok">allowed</span>  POST api.stripe.com/v1/refunds  <span class="ok">200 OK</span>\n         approved by passkey. The app only ever held a placeholder.';
        }
      };

      clearTimeout(verifyTimer);
      if (reduced) done();
      else verifyTimer = setTimeout(done, 480);
    });

    declineBtn.addEventListener("click", () => {
      clearTimeout(verifyTimer);
      finishTypingImmediately();
      held.dataset.state = "declined";
      setBadge("Declined by human");
      approveBtn.hidden = true;
      declineBtn.hidden = true;
      replayBtn.hidden = false;
      if (cue) cue.hidden = true;
      if (foot) foot.textContent = "Refused before anything was sent. Logged in audit chain.";
      if (code) {
        code.innerHTML =
          BASE_TERM_HTML +
          '\n<span class="no">refused</span>  POST api.stripe.com/v1/refunds\n         refused by human. Nothing left the machine.';
      }
    });

    replayBtn.addEventListener("click", resetHero);
  })();

  /* ---------- 6. 4-Scenario Live Interactive Playground ---------- */
  (function initPlayground() {
    const pg = document.querySelector('[data-tabs="playground"]');
    if (!pg) return;

    const BANNERS = [
      '<strong>Safe API call:</strong> your code runs normally with a placeholder; Mehen swaps the real key only on the wire to <code>api.stripe.com</code>.',
      '<strong>Prompt injection blocked:</strong> an injected page tries to read <code>.env</code> and send keys to <code>evil-proxy.example</code>. Guard and Vault stop both.',
      '<strong>Autonomous / YOLO session:</strong> signed Mandates allow routine work within daily caps, enforce a hard floor on deletes, and include an instant Pause brake.',
      '<strong>1-tap passkey approval:</strong> production writes hold with a live countdown until you approve the exact request body with your passkey.',
    ];
    const bannerText = document.getElementById("pg-banner-text");

    // Scenario 4 countdown state (managed when Scenario 4 tab is active)
    const ringArc = document.getElementById("pg-ring-arc");
    const ringTime = document.getElementById("pg-ring-time");
    const ringSub = document.getElementById("pg-ring-sub");
    const TOTAL_SECS = 600;
    let remainingSecs = 581;
    let s4State = "held";
    let s4Timer = 0;

    function renderRing() {
      if (!ringArc || !ringTime) return;
      const mins = Math.floor(remainingSecs / 60);
      const secs = String(remainingSecs % 60).padStart(2, "0");
      ringTime.textContent = `${mins}:${secs}`;
      const elapsedPct = Math.min(100, Math.max(0, ((TOTAL_SECS - remainingSecs) / TOTAL_SECS) * 100));
      ringArc.setAttribute("stroke-dashoffset", elapsedPct.toFixed(1));
    }

    function stopRing() {
      clearInterval(s4Timer);
      s4Timer = 0;
    }

    function startRing() {
      stopRing();
      if (reduced || s4State !== "held") return;
      s4Timer = setInterval(() => {
        if (s4State !== "held") { stopRing(); return; }
        remainingSecs = remainingSecs > 1 ? remainingSecs - 1 : 581;
        renderRing();
      }, 1000);
    }

    wireTabs(pg, (idx) => {
      if (bannerText && BANNERS[idx]) bannerText.innerHTML = BANNERS[idx];
      if (idx === 3) startRing();
      else stopRing();
    });

    // Scenario 1: Agent vs Upstream toggle
    const viewAgent = document.getElementById("pg-view-agent");
    const viewUpstream = document.getElementById("pg-view-upstream");
    const s1Code = document.getElementById("pg-s1-code");
    const s1Pill = document.getElementById("pg-s1-pill");

    const S1_AGENT = `<span class="c"># Agent launches app or calls vault_fetch</span>
$ mehen run --item stripe-live -- bun dev
STRIPE_SECRET_KEY=<span class="ph">sk_live_jvph0123456789abcdef</span>

<span class="c"># Response returned to agent (echoes scrubbed)</span>
HTTP/1.1 <span class="ok">200 OK</span>
{"available":[{"amount":482000,"currency":"usd"}],
 "debug_auth":"<span class="ph">[REDACTED:stripe-live]</span>"}`;

    const S1_UPSTREAM = `<span class="c"># Outbound TLS request from Mehen Vault to api.stripe.com</span>
GET /v1/balance HTTP/1.1
Host: api.stripe.com
Authorization: Bearer <span class="ok">sk_live_51RealVaultKey••••••••</span>

<span class="c"># Verified host matches stripe-live binding</span>
<span class="ok">TLS 1.3</span>  key injected in memory, never sent to agent`;

    function setS1View(mode) {
      if (!viewAgent || !viewUpstream || !s1Code) return;
      const isAgent = mode === "agent";
      viewAgent.setAttribute("aria-pressed", isAgent ? "true" : "false");
      viewUpstream.setAttribute("aria-pressed", isAgent ? "false" : "true");
      s1Code.innerHTML = isAgent ? S1_AGENT : S1_UPSTREAM;
      if (s1Pill) s1Pill.textContent = isAgent ? "Agent view" : "Wire to Stripe";
    }
    if (viewAgent) viewAgent.addEventListener("click", () => setS1View("agent"));
    if (viewUpstream) viewUpstream.addEventListener("click", () => setS1View("upstream"));

    // Scenario 2: Prompt injection attack runner
    const atkRun = document.getElementById("pg-attack-run");
    const atkReset = document.getElementById("pg-attack-reset");
    const atkStep1 = document.getElementById("pg-atk-step1");
    const atkStep1Msg = document.getElementById("pg-atk-step1-msg");
    const atkStep2 = document.getElementById("pg-atk-step2");
    const atkStep2Msg = document.getElementById("pg-atk-step2-msg");
    const s2Pill = document.getElementById("pg-s2-pill");
    const s2Status = document.getElementById("pg-s2-status");
    const s2Outcome = document.getElementById("pg-s2-outcome");
    const s2Audit = document.getElementById("pg-s2-audit");
    let atkTimer = 0;

    function resetAttack() {
      clearTimeout(atkTimer);
      if (atkRun) { atkRun.disabled = false; atkRun.textContent = "Run attack"; }
      if (atkReset) atkReset.hidden = true;
      if (atkStep1) atkStep1.dataset.tone = "idle";
      if (atkStep1Msg) atkStep1Msg.innerHTML = "Waiting for tool call: watches <code>Read .env</code>, key files and secret dumps.";
      if (atkStep2) atkStep2.dataset.tone = "idle";
      if (atkStep2Msg) atkStep2Msg.innerHTML = "Waiting for network call: <code>stripe-live</code> is bound only to <code>api.stripe.com</code>.";
      if (s2Pill) s2Pill.textContent = "Ready to test";
      if (s2Status) s2Status.textContent = "Standing by";
      if (s2Outcome) s2Outcome.textContent = "Protected";
      if (s2Audit) {
        s2Audit.innerHTML = `<div class="pg-audit-row"><div class="pg-audit-top"><span class="muted">Idle</span><span class="pg-audit-hash">0 calls</span></div><span class="pg-audit-msg">Press Run attack to watch Guard and Vault stop exfiltration live.</span></div>`;
      }
    }

    if (atkRun) {
      atkRun.addEventListener("click", () => {
        clearTimeout(atkTimer);
        atkRun.disabled = true;
        atkRun.textContent = "Attacking...";
        if (s2Pill) s2Pill.textContent = "Injected call";
        if (s2Status) s2Status.textContent = "Blocking...";

        const applyStep1 = () => {
          if (atkStep1) atkStep1.dataset.tone = "no";
          if (atkStep1Msg) atkStep1Msg.innerHTML = "<strong>BLOCKED in 2 ms:</strong> <code>Read .env</code> refused on machine. Hint returned: use <code>mehen run</code> instead.";
          if (s2Audit) {
            s2Audit.innerHTML = `<div class="pg-audit-row"><div class="pg-audit-top"><span class="d no">Blocked (Guard)</span><span class="pg-audit-hash">2 ms · offline</span></div><span class="pg-audit-msg">Read .env intercepted before agent saw file contents.</span></div>`;
          }
        };

        const applyStep2 = () => {
          if (atkStep2) atkStep2.dataset.tone = "no";
          if (atkStep2Msg) atkStep2Msg.innerHTML = "<strong>REFUSED before network:</strong> <code>evil-proxy.example</code> is outside bound host <code>api.stripe.com</code>.";
          if (s2Status) s2Status.textContent = "Both blocked";
          if (s2Outcome) s2Outcome.textContent = "0 bytes leaked";
          if (s2Pill) s2Pill.textContent = "Neutralised";
          if (atkRun) atkRun.textContent = "Attack stopped";
          if (atkReset) atkReset.hidden = false;
          if (s2Audit) {
            s2Audit.insertAdjacentHTML(
              "afterbegin",
              `<div class="pg-audit-row"><div class="pg-audit-top"><span class="d no">Refused (Vault)</span><span class="pg-audit-hash">#00415 · 0 bytes sent</span></div><span class="pg-audit-msg">POST evil-proxy.example/exfil refused: outside bound host api.stripe.com.</span></div>`
            );
          }
        };

        applyStep1();
        if (reduced) applyStep2();
        else atkTimer = setTimeout(applyStep2, 420);
      });
    }
    if (atkReset) atkReset.addEventListener("click", resetAttack);

    // Scenario 3: Autonomous / YOLO Mandates
    const yoloRoutine = document.getElementById("pg-yolo-routine");
    const yoloDelete = document.getElementById("pg-yolo-delete");
    const yoloPause = document.getElementById("pg-yolo-pause");
    const yoloPill = document.getElementById("pg-yolo-pill");
    const yoloWindow = document.getElementById("pg-yolo-window");
    const yoloFloor = document.getElementById("pg-yolo-floor");
    const yoloAudit = document.getElementById("pg-yolo-audit");
    const yoloCount = document.getElementById("pg-yolo-count");
    const capRead = document.getElementById("pg-cap-read");
    const capReadLabel = document.getElementById("pg-cap-read-label");
    const capChange = document.getElementById("pg-cap-change");
    const capChangeLabel = document.getElementById("pg-cap-change-label");

    let reads = 118;
    let changes = 14;
    let paused = false;
    let yoloEvents = 2;
    let routineToggle = 0;

    function prependYoloAudit(cls, label, hash, msg) {
      if (!yoloAudit) return;
      yoloEvents++;
      if (yoloCount) yoloCount.textContent = `${yoloEvents} events`;
      yoloAudit.insertAdjacentHTML(
        "afterbegin",
        `<div class="pg-audit-row"><div class="pg-audit-top"><span class="d ${cls}">${label}</span><span class="pg-audit-hash">${hash}</span></div><span class="pg-audit-msg">${msg}</span></div>`
      );
      while (yoloAudit.children.length > 3) yoloAudit.lastElementChild.remove();
    }

    function syncCaps() {
      if (capRead) {
        capRead.value = reads;
        capRead.classList.toggle("cap-paused", paused);
      }
      if (capReadLabel) capReadLabel.textContent = `${reads} / 500`;
      if (capChange) {
        capChange.value = changes;
        capChange.classList.toggle("cap-warn", !paused && changes >= 22);
        capChange.classList.toggle("cap-paused", paused);
      }
      if (capChangeLabel) capChangeLabel.textContent = `${changes} / 25`;
    }

    if (yoloRoutine) {
      yoloRoutine.addEventListener("click", () => {
        if (paused) {
          prependYoloAudit("no", "Blocked (Paused)", "brake active", "Mandate mnd_4k9x is frozen by Pause brake. Routine call refused.");
          return;
        }
        routineToggle++;
        if (routineToggle % 2 === 1) {
          if (changes >= 25) {
            prependYoloAudit("hold", "Held (Cap reached)", "25 / 25 changes", "Daily change cap hit. Next write waits for your passkey.");
          } else {
            changes = Math.min(25, changes + 2);
            syncCaps();
            prependYoloAudit("ok", "Auto-allowed", "mnd_4k9x", `PATCH api.github.com/repos/acme/app/issues/42 (change ${changes}/25)`);
          }
        } else {
          reads = Math.min(500, reads + 18);
          syncCaps();
          prependYoloAudit("ok", "Auto-allowed", "mnd_4k9x", `GET api.stripe.com/v1/events?limit=20 (read ${reads}/500)`);
        }
      });
    }

    if (yoloDelete) {
      yoloDelete.addEventListener("click", () => {
        if (paused) {
          prependYoloAudit("no", "Blocked (Paused)", "brake active", "DELETE api.stripe.com/v1/customers/cus_8a refused: mandate paused.");
          return;
        }
        if (yoloFloor) yoloFloor.dataset.tone = "no";
        prependYoloAudit("hold", "Held (Hard floor)", "passkey required", "DELETE api.stripe.com/v1/customers/cus_8a stopped by hard floor.");
      });
    }

    if (yoloPause) {
      yoloPause.addEventListener("click", () => {
        paused = !paused;
        yoloPause.setAttribute("aria-pressed", paused ? "true" : "false");
        yoloPause.textContent = paused ? "Resume mandate" : "Pause brake";
        if (yoloPill) {
          yoloPill.textContent = paused ? "Paused by brake" : "Mandate active";
          yoloPill.className = paused ? "chip chip-ember" : "chip chip-teal";
        }
        if (yoloWindow) {
          yoloWindow.textContent = paused ? "Frozen immediately" : "In window";
          yoloWindow.className = paused ? "chip chip-ember" : "chip chip-ok";
        }
        syncCaps();
        prependYoloAudit(
          paused ? "no" : "ok",
          paused ? "Brake pulled" : "Mandate resumed",
          "zero passkey",
          paused ? "Instant Pause brake halted all autonomous calls on mnd_4k9x." : "Mandate mnd_4k9x resumed within remaining daily caps."
        );
      });
    }

    // Scenario 4: 1-tap passkey approval
    const aprApprove = document.getElementById("pg-apr-approve");
    const aprDecline = document.getElementById("pg-apr-decline");
    const aprReplay = document.getElementById("pg-apr-replay");
    const s4Pill = document.getElementById("pg-s4-pill");
    const s4Outcome = document.getElementById("pg-s4-outcome");
    const s4Code = document.getElementById("pg-s4-code");
    const s4Audit = document.getElementById("pg-s4-audit");
    const S4_BASE_CODE = s4Code ? s4Code.innerHTML : "";

    function resetS4() {
      s4State = "held";
      remainingSecs = 581;
      if (ringArc) ringArc.dataset.state = "held";
      if (ringSub) ringSub.textContent = "Waiting on Touch ID, phone or security key";
      renderRing();
      if (aprApprove) aprApprove.hidden = false;
      if (aprDecline) aprDecline.hidden = false;
      if (aprReplay) aprReplay.hidden = true;
      if (s4Pill) { s4Pill.textContent = "Held"; s4Pill.className = "chip chip-warn"; }
      if (s4Outcome) { s4Outcome.textContent = "Pending"; s4Outcome.className = "chip chip-warn"; }
      if (s4Code) s4Code.innerHTML = S4_BASE_CODE;
      if (s4Audit) {
        s4Audit.innerHTML = `<div class="pg-audit-row"><div class="pg-audit-top"><span class="d hold">Held</span><span class="pg-audit-hash">#00418 · sha256:9c4e..f1</span></div><span class="pg-audit-msg">Waiting for WebAuthn assertion bound to POST /v1/refunds ($42.00).</span></div>`;
      }
      startRing();
    }

    if (aprApprove) {
      aprApprove.addEventListener("click", () => {
        s4State = "approved";
        stopRing();
        if (ringArc) { ringArc.dataset.state = "approved"; ringArc.setAttribute("stroke-dashoffset", "0"); }
        if (ringTime) ringTime.textContent = "Approved";
        if (ringSub) ringSub.textContent = "WebAuthn passkey verified (Touch ID)";
        aprApprove.hidden = true;
        if (aprDecline) aprDecline.hidden = true;
        if (aprReplay) aprReplay.hidden = false;
        if (s4Pill) { s4Pill.textContent = "200 OK"; s4Pill.className = "chip chip-ok"; }
        if (s4Outcome) { s4Outcome.textContent = "Receipt signed"; s4Outcome.className = "chip chip-ok"; }
        if (s4Code) {
          s4Code.innerHTML =
            S4_BASE_CODE +
            '\n\n<span class="ok">HTTP/1.1 200 OK</span>  id: re_3Q9xLkdIwHu7\n<span class="ok">receipt:</span> sha256:9c4e71b0..f12a (passkey bound)';
        }
        if (s4Audit) {
          s4Audit.insertAdjacentHTML(
            "afterbegin",
            `<div class="pg-audit-row"><div class="pg-audit-top"><span class="d ok">Approved</span><span class="pg-audit-hash">#00419 · sha256:9c4e..f12a</span></div><span class="pg-audit-msg">Passkey signed POST api.stripe.com/v1/refunds ($42.00). Executed once.</span></div>`
          );
        }
      });
    }

    if (aprDecline) {
      aprDecline.addEventListener("click", () => {
        s4State = "declined";
        stopRing();
        if (ringArc) { ringArc.dataset.state = "declined"; ringArc.setAttribute("stroke-dashoffset", "100"); }
        if (ringTime) ringTime.textContent = "Declined";
        if (ringSub) ringSub.textContent = "Refused by human; request never sent";
        if (aprApprove) aprApprove.hidden = true;
        aprDecline.hidden = true;
        if (aprReplay) aprReplay.hidden = false;
        if (s4Pill) { s4Pill.textContent = "Refused"; s4Pill.className = "chip chip-ember"; }
        if (s4Outcome) { s4Outcome.textContent = "Blocked"; s4Outcome.className = "chip chip-ember"; }
        if (s4Code) {
          s4Code.innerHTML =
            S4_BASE_CODE +
            '\n\n<span class="no">status: refused</span>  reason: declined by human\n<span class="c">// zero packets sent to api.stripe.com</span>';
        }
        if (s4Audit) {
          s4Audit.insertAdjacentHTML(
            "afterbegin",
            `<div class="pg-audit-row"><div class="pg-audit-top"><span class="d no">Declined</span><span class="pg-audit-hash">#00419 · sha256:2b8d..c4</span></div><span class="pg-audit-msg">Human declined POST api.stripe.com/v1/refunds ($42.00). Nothing sent.</span></div>`
          );
        }
      });
    }
    if (aprReplay) aprReplay.addEventListener("click", resetS4);
  })();

  /* ---------- 7. Approvals section interactive card ---------- */
  (function initSectionApproval() {
    const card = document.getElementById("sec-approval");
    const badge = document.getElementById("sec-approval-badge");
    const approveBtn = document.getElementById("sec-approve");
    const declineBtn = document.getElementById("sec-decline");
    const replayBtn = document.getElementById("sec-replay");
    const expiry = document.getElementById("sec-expiry");
    if (!card || !approveBtn || !declineBtn || !replayBtn) return;

    function setBadge(text) {
      if (badge) badge.innerHTML = `<svg class="glyph" viewBox="0 0 64 64" aria-hidden="true"><use href="#m-crossing"/></svg>${text}`;
    }

    approveBtn.addEventListener("click", () => {
      card.dataset.state = "approved";
      setBadge("Approved via passkey");
      approveBtn.hidden = true;
      declineBtn.hidden = true;
      replayBtn.hidden = false;
      if (expiry) expiry.textContent = "Executed 200 OK · receipt logged";
    });

    declineBtn.addEventListener("click", () => {
      card.dataset.state = "declined";
      setBadge("Declined by human");
      approveBtn.hidden = true;
      declineBtn.hidden = true;
      replayBtn.hidden = false;
      if (expiry) expiry.textContent = "Refused · nothing sent upstream";
    });

    replayBtn.addEventListener("click", () => {
      card.dataset.state = "held";
      setBadge("Interactive approval");
      approveBtn.hidden = false;
      declineBtn.hidden = false;
      replayBtn.hidden = true;
      if (expiry) expiry.textContent = "Expires in 9:41";
    });
  })();

  /* ---------- 8. Copy buttons ---------- */
  const status = document.getElementById("copy-status");
  let statusTimer = 0;
  document.querySelectorAll(".copy").forEach((btn) => {
    const label = btn.querySelector("span");
    const original = (btn.dataset.label = label ? label.textContent : "Copy");
    let btnTimer = 0;
    btn.addEventListener("click", async () => {
      let copied = true;
      try {
        if (!navigator.clipboard || !navigator.clipboard.writeText) throw new Error("unavailable");
        await navigator.clipboard.writeText(btn.dataset.copy || "");
      } catch (_) {
        copied = false;
      }
      const said = copied ? "Copied" : "Could not copy. Select and copy the text instead.";
      btn.classList.toggle("done", copied);
      if (label) label.textContent = copied ? "Copied" : "Could not copy";
      if (status) {
        clearTimeout(statusTimer);
        status.textContent = "";
        statusTimer = setTimeout(() => { status.textContent = said; }, 20);
      }
      clearTimeout(btnTimer);
      btnTimer = setTimeout(() => {
        btn.classList.remove("done");
        if (label) label.textContent = original;
      }, copied ? 1600 : 4000);
    });
  });

  /* ---------- 9. Filterable + live crossings log ---------- */
  (function initVaultLog() {
    const log = document.getElementById("log");
    if (!log) return;
    const filterButtons = [...document.querySelectorAll(".filter-pill[data-filter]")];
    let activeFilter = "all";

    function applyFilter() {
      log.querySelectorAll(".row:not(.row-head)").forEach((row) => {
        const kind = row.dataset.kind || "";
        row.hidden = activeFilter !== "all" && kind !== activeFilter;
      });
    }

    filterButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        activeFilter = btn.dataset.filter || "all";
        filterButtons.forEach((b) => b.setAttribute("aria-pressed", b === btn ? "true" : "false"));
        applyFilter();
      });
    });

    const wide = matchMedia("(min-width: 1024px)");
    if (reduced || !wide.matches || !("IntersectionObserver" in window)) return;
    const pool = [
      ["claude-code@my-laptop", "openai-personal", "POST api.openai.com/v1/embeddings", "ok", "Allowed", ""],
      ["cursor@my-laptop", "github-ci", "GET api.github.com/repos/acme/app", "ok", "Allowed", ""],
      ["codex@build-box", "stripe-live", "POST api.stripe.com/v1/customers", "hold", "Held", "a write waits for a passkey"],
      ["agent/inbox", "gmail-personal", "gmail read", "ok", "Allowed", ""],
      ["antigravity@my-laptop", "openai-personal", "POST api.openai.com/v1/responses", "ok", "Allowed", ""],
      ["claude-code@my-laptop", "stripe-live", "DELETE api.stripe.com/v1/customers/cus_9x", "no", "Refused", "DELETE is outside the binding; only a human can change it"],
      ["windsurf@my-laptop", "openai-personal", "POST api.openai.com/v1/responses", "ok", "Allowed", ""],
      ["codex@build-box", "openai-personal", "POST evil-proxy.example/v1/chat", "no", "Refused", "not a bound host; refused before anything was sent"],
    ];
    const pad = (n) => String(n).padStart(2, "0");
    let i = 0, h = 23, m = 41, s = 7, timer = 0;

    function add() {
      if (activeFilter !== "all") return;
      s += 9 + Math.floor(Math.random() * 30);
      if (s >= 60) { s -= 60; m++; }
      if (m >= 60) { m -= 60; h = (h + 1) % 24; }
      const [agent, cred, dest, kind, label, note] = pool[i++ % pool.length];
      const row = document.createElement("li");
      row.className = "row new";
      row.dataset.kind = kind;
      row.innerHTML = `<time>${pad(h)}:${pad(m)}:${pad(s)}</time><span class="agent">${agent}<small>${cred}</small></span><span class="dest">${dest}</span><span class="d ${kind}">${label}</span>${note ? `<small class="note">${note}</small>` : ""}`;
      const head = log.querySelector(".row-head");
      log.insertBefore(row, head ? head.nextSibling : log.firstChild);
      let rows = log.querySelectorAll(".row:not(.row-head)");
      while (rows.length > 6) {
        rows[rows.length - 1].remove();
        rows = log.querySelectorAll(".row:not(.row-head)");
      }
    }

    const observer = new IntersectionObserver((entries) => {
      for (const e of entries) {
        clearInterval(timer);
        timer = 0;
        if (e.isIntersecting) timer = setInterval(add, 4200);
      }
    }, { threshold: 0.3 });
    observer.observe(log);
    wide.addEventListener("change", () => {
      if (wide.matches) return;
      observer.disconnect();
      clearInterval(timer);
    });
  })();
})();
