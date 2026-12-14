/**
 * Password Security Analyzer – Have I Been Pwned Checker
 * ---------------------------------------------------------------------------
 * Implements privacy-preserving password breach checking using the browser's
 * Web Crypto API (SHA-1) and the Have I Been Pwned (HIBP) v3 Range API
 * (k-anonymity model).
 *
 * Security Guarantees:
 * - Passwords are NEVER transmitted over the network.
 * - Complete SHA-1 hashes are NEVER transmitted over the network.
 * - Passwords and hashes are NEVER logged to the console or saved in storage.
 * - Only the first 5 uppercase hexadecimal characters of the SHA-1 hash are
 *   sent to https://api.pwnedpasswords.com/range/{prefix}.
 */

"use strict";

(() => {
  const HIBP_RANGE_ENDPOINT = "https://api.pwnedpasswords.com/range/";
  const REQUEST_TIMEOUT_MS = 12000;
  const THEME_STORAGE_KEY = "psa-theme";

  // Application runtime state (in-memory only)
  const state = {
    isChecking: false,
    sessionCheckCount: 0,
  };

  // DOM References
  const elements = {
    root: document.documentElement,
    themeToggleBtn: document.getElementById("theme-toggle"),
    mobileMenuBtn: document.getElementById("mobile-menu-toggle"),
    navMenu: document.getElementById("nav-menu"),
    navLinks: document.querySelectorAll(".nav-link"),
    heroCheckBtn: document.getElementById("hero-cta-check"),
    form: document.getElementById("password-checker-form"),
    inputGroup: document.getElementById("input-group"),
    passwordInput: document.getElementById("password-input"),
    toggleVisibilityBtn: document.getElementById("toggle-visibility-btn"),
    checkBtn: document.getElementById("check-password-btn"),
    clearBtn: document.getElementById("clear-btn"),
    validationMsg: document.getElementById("validation-message"),
    loadingState: document.getElementById("loading-state"),
    resultContainer: document.getElementById("result-container"),
    pipelineSteps: document.querySelectorAll(".pipeline-step"),
    sessionCountEl: document.getElementById("session-check-count"),
    apiStatusDot: document.getElementById("api-status-dot"),
    apiStatusText: document.getElementById("api-status-text"),
    apiStatusDetail: document.getElementById("api-status-detail"),
  };

  /* =========================================================================
     Theme Management (Dark / Light Mode)
     ========================================================================= */

  /**
   * Applies the requested theme ("dark" or "light") to the document root
   * and updates the toggle button's accessible attributes.
   * @param {"dark" | "light"} theme
   */
  function applyTheme(theme) {
    const normalized = theme === "light" ? "light" : "dark";
    elements.root.setAttribute("data-theme", normalized);

    const isLight = normalized === "light";
    elements.themeToggleBtn.setAttribute("aria-pressed", String(isLight));
    elements.themeToggleBtn.setAttribute(
      "aria-label",
      isLight ? "Switch to dark mode" : "Switch to light mode"
    );
  }

  /**
   * Initializes theme from saved UI preference (theme only, never passwords)
   * or falls back to dark mode.
   */
  function initTheme() {
    try {
      const savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
      if (savedTheme === "light" || savedTheme === "dark") {
        applyTheme(savedTheme);
        return;
      }
    } catch {
      // Ignore storage access errors in restricted browser modes
    }
    applyTheme("dark");
  }

  function handleThemeToggle() {
    const current = elements.root.getAttribute("data-theme");
    const next = current === "light" ? "dark" : "light";
    applyTheme(next);
    try {
      localStorage.setItem(THEME_STORAGE_KEY, next);
    } catch {
      // Ignore storage write errors
    }
  }

  /* =========================================================================
     Navigation & Smooth Scrolling
     ========================================================================= */

  function setMobileMenuOpen(isOpen) {
    elements.navMenu.classList.toggle("is-open", isOpen);
    elements.mobileMenuBtn.setAttribute("aria-expanded", String(isOpen));
  }

  function initNavigation() {
    elements.mobileMenuBtn.addEventListener("click", () => {
      const currentlyOpen =
        elements.mobileMenuBtn.getAttribute("aria-expanded") === "true";
      setMobileMenuOpen(!currentlyOpen);
    });

    // Smooth scroll and active state handling for navbar links
    elements.navLinks.forEach((link) => {
      link.addEventListener("click", (event) => {
        const targetId = link.getAttribute("href");
        if (targetId && targetId.startsWith("#")) {
          const targetEl = document.querySelector(targetId);
          if (targetEl) {
            event.preventDefault();
            targetEl.scrollIntoView({ behavior: "smooth", block: "start" });
          }
        }

        elements.navLinks.forEach((item) => item.classList.remove("active"));
        link.classList.add("active");
        setMobileMenuOpen(false);
      });
    });

    // Hero CTA focuses the password input after scrolling smoothly
    if (elements.heroCheckBtn) {
      elements.heroCheckBtn.addEventListener("click", (event) => {
        const checkerSection = document.getElementById("checker");
        if (checkerSection) {
          event.preventDefault();
          checkerSection.scrollIntoView({ behavior: "smooth", block: "start" });
          window.setTimeout(() => {
            elements.passwordInput.focus({ preventScroll: true });
          }, 420);
        }
      });
    }

    // Close mobile menu when pressing Escape or clicking outside
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") {
        setMobileMenuOpen(false);
      }
    });

    document.addEventListener("click", (event) => {
      const clickedInsideNav =
        elements.navMenu.contains(event.target) ||
        elements.mobileMenuBtn.contains(event.target);
      if (!clickedInsideNav) {
        setMobileMenuOpen(false);
      }
    });
  }

  /* =========================================================================
     Cryptographic Hashing & HIBP k-Anonymity Range API
     ========================================================================= */

  /**
   * Computes an uppercase hexadecimal SHA-1 hash of the input string
   * using the browser's Web Crypto API.
   *
   * Note: SHA-1 is used solely to match the Have I Been Pwned dataset index
   * for k-anonymity lookups, not for storing passwords.
   *
   * @param {string} plainText
   * @returns {Promise<string>} 40-character uppercase hex digest
   */
  async function computeSha1Hex(plainText) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Your browser's Web Crypto API is unavailable in this context. Please open this page over HTTPS or localhost in a modern browser."
      );
    }

    const encoder = new TextEncoder();
    const encodedBytes = encoder.encode(plainText);
    const hashBuffer = await window.crypto.subtle.digest("SHA-1", encodedBytes);
    const hashBytes = new Uint8Array(hashBuffer);

    let hexDigest = "";
    for (let i = 0; i < hashBytes.length; i += 1) {
      hexDigest += hashBytes[i].toString(16).padStart(2, "0");
    }

    return hexDigest.toUpperCase();
  }

  /**
   * Queries the HIBP Pwned Passwords Range API with only the first 5 characters
   * of the SHA-1 hash and parses matching suffixes locally.
   *
   * @param {string} prefix - First 5 uppercase hex chars of SHA-1 hash
   * @param {string} suffix - Remaining 35 uppercase hex chars of SHA-1 hash
   * @returns {Promise<number>} Occurrence count (0 if not found)
   */
  async function queryHibpRange(prefix, suffix) {
    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => {
      controller.abort();
    }, REQUEST_TIMEOUT_MS);

    try {
      const response = await fetch(`${HIBP_RANGE_ENDPOINT}${prefix}`, {
        method: "GET",
        cache: "no-store",
        signal: controller.signal,
      });

      if (response.status === 429) {
        throw new Error(
          "Too many requests were sent in a short time (HTTP 429). Please wait a moment and try again."
        );
      }

      if (!response.ok) {
        throw new Error(
          `The Have I Been Pwned service returned an unexpected status (HTTP ${response.status}).`
        );
      }

      const bodyText = await response.text();
      if (!bodyText || !bodyText.includes(":")) {
        throw new Error(
          "Received an unexpected or empty response format from the HIBP API."
        );
      }

      updatePipelineStep("compare", "active");

      // Compare each returned suffix locally in memory
      const lines = bodyText.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i].trim();
        if (!line) continue;

        const separatorIndex = line.indexOf(":");
        if (separatorIndex === -1) continue;

        const candidateSuffix = line.slice(0, separatorIndex).trim().toUpperCase();
        if (candidateSuffix === suffix) {
          const count = Number.parseInt(line.slice(separatorIndex + 1).trim(), 10);
          return Number.isFinite(count) && count > 0 ? count : 0;
        }
      }

      return 0;
    } catch (error) {
      if (error && error.name === "AbortError") {
        throw new Error(
          "The request to Have I Been Pwned timed out. Please check your internet connection and retry."
        );
      }
      if (error instanceof TypeError) {
        throw new Error(
          "Network error: Unable to reach api.pwnedpasswords.com. Please verify your internet connection."
        );
      }
      throw error;
    } finally {
      window.clearTimeout(timeoutId);
    }
  }

  /* =========================================================================
     UI State & Result Rendering Helpers
     ========================================================================= */

  function updateApiStatus(statusKey, labelText, detailText) {
    elements.apiStatusDot.className = `status-indicator status-${statusKey}`;
    elements.apiStatusText.textContent = labelText;
    elements.apiStatusDetail.textContent = detailText;
  }

  function incrementSessionCounter() {
    state.sessionCheckCount += 1;
    elements.sessionCountEl.textContent = state.sessionCheckCount.toLocaleString();
  }

  function resetPipelineSteps() {
    elements.pipelineSteps.forEach((step) => {
      step.classList.remove("is-active", "is-done");
    });
  }

  /**
   * Highlights the current stage of the 3-step k-anonymity pipeline.
   * @param {"hash" | "query" | "compare"} activeStepName
   * @param {"active" | "done"} mode
   */
  function updatePipelineStep(activeStepName, mode) {
    const order = ["hash", "query", "compare"];
    const targetIndex = order.indexOf(activeStepName);

    elements.pipelineSteps.forEach((stepEl) => {
      const stepName = stepEl.getAttribute("data-step");
      const stepIndex = order.indexOf(stepName);

      stepEl.classList.remove("is-active", "is-done");
      if (stepIndex < targetIndex || (stepIndex === targetIndex && mode === "done")) {
        stepEl.classList.add("is-done");
      } else if (stepIndex === targetIndex && mode === "active") {
        stepEl.classList.add("is-active");
      }
    });
  }

  function showValidationError(message) {
    elements.validationMsg.textContent = message;
    elements.validationMsg.classList.remove("hidden");
    elements.inputGroup.classList.add("input-error");
  }

  function clearValidationError() {
    elements.validationMsg.textContent = "";
    elements.validationMsg.classList.add("hidden");
    elements.inputGroup.classList.remove("input-error");
  }

  function setLoading(isLoading) {
    state.isChecking = isLoading;
    elements.checkBtn.disabled = isLoading;
    elements.clearBtn.disabled = isLoading;
    elements.loadingState.classList.toggle("hidden", !isLoading);

    if (isLoading) {
      elements.resultContainer.classList.add("hidden");
      elements.resultContainer.replaceChildren();
    }
  }

  /**
   * Helper to build inline SVG icons safely without innerHTML.
   * @param {"exposed" | "safe" | "error" | "retry"} iconType
   * @returns {SVGSVGElement}
   */
  function createResultIcon(iconType) {
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");

    const addPath = (tag, attrs) => {
      const el = document.createElementNS(svgNS, tag);
      Object.entries(attrs).forEach(([key, value]) => el.setAttribute(key, value));
      svg.appendChild(el);
    };

    if (iconType === "exposed") {
      addPath("circle", { cx: "12", cy: "12", r: "10" });
      addPath("line", { x1: "12", y1: "8", x2: "12", y2: "12" });
      addPath("line", { x1: "12", y1: "16", x2: "12.01", y2: "16" });
    } else if (iconType === "safe") {
      addPath("path", { d: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" });
      addPath("path", { d: "M9 12l2 2 4-4" });
    } else if (iconType === "error") {
      addPath("path", {
        d: "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z",
      });
      addPath("line", { x1: "12", y1: "9", x2: "12", y2: "13" });
      addPath("line", { x1: "12", y1: "17", x2: "12.01", y2: "17" });
    } else if (iconType === "retry") {
      addPath("polyline", { points: "23 4 23 10 17 10" });
      addPath("path", { d: "M20.49 15a9 9 0 1 1-2.12-9.36L23 10" });
    }

    return svg;
  }

  /**
   * Renders Result 1 (Exposed), Result 2 (Not Found), or Result 3 (API Error).
   * @param {"exposed" | "safe" | "error"} variant
   * @param {object} options
   */
  function renderResultCard(variant, options = {}) {
    const card = document.createElement("div");
    card.className = `result-card result-${variant}`;
    card.setAttribute("role", variant === "error" ? "alert" : "status");

    const iconBox = document.createElement("div");
    iconBox.className = "result-icon-box";
    iconBox.appendChild(createResultIcon(variant));

    const content = document.createElement("div");
    content.className = "result-content";

    const heading = document.createElement("h3");
    heading.className = "result-heading";

    const description = document.createElement("p");
    description.className = "result-description";

    content.appendChild(heading);
    content.appendChild(description);

    if (variant === "exposed") {
      heading.textContent = "Password Exposed!";
      description.textContent = "This password has appeared in known data breaches.";

      const counterPill = document.createElement("div");
      counterPill.className = "breach-counter-pill";
      counterPill.textContent = `Breach occurrences: ${options.count.toLocaleString()} ${
        options.count === 1 ? "time" : "times"
      }`;
      content.appendChild(counterPill);

      const recommendation = document.createElement("p");
      recommendation.className = "result-recommendation";
      recommendation.textContent =
        "Recommendation: Change this password immediately and anywhere else it has been reused.";
      content.appendChild(recommendation);
    } else if (variant === "safe") {
      heading.textContent = "No Exposure Found!";
      description.textContent =
        "This password was not found in the HIBP Pwned Passwords dataset.";

      const recommendation = document.createElement("p");
      recommendation.className = "result-recommendation";
      recommendation.textContent =
        "Recommendation: Continue using unique passwords and enable multi-factor authentication.";
      content.appendChild(recommendation);

      const disclaimer = document.createElement("p");
      disclaimer.className = "result-disclaimer";
      disclaimer.textContent =
        "Note: Absence from known breach datasets does not guarantee a password is strong or immune to guessing attacks—ensure it is long, random, and unique.";
      content.appendChild(disclaimer);
    } else {
      heading.textContent = "Unable to Complete Check";
      description.textContent =
        options.message ||
        "An unexpected error occurred while contacting the breach check service.";

      const actions = document.createElement("div");
      actions.className = "result-actions";

      const retryBtn = document.createElement("button");
      retryBtn.type = "button";
      retryBtn.className = "btn btn-retry";
      retryBtn.appendChild(createResultIcon("retry"));

      const retryLabel = document.createElement("span");
      retryLabel.textContent = "Retry";
      retryBtn.appendChild(retryLabel);

      retryBtn.addEventListener("click", () => {
        runPasswordCheck();
      });

      actions.appendChild(retryBtn);
      content.appendChild(actions);
    }

    card.appendChild(iconBox);
    card.appendChild(content);

    elements.resultContainer.replaceChildren(card);
    elements.resultContainer.classList.remove("hidden");
  }

  /* =========================================================================
     Password Visibility, Clear & Main Check Workflow
     ========================================================================= */

  function setPasswordVisibility(visible) {
    elements.passwordInput.type = visible ? "text" : "password";
    elements.toggleVisibilityBtn.setAttribute("aria-pressed", String(visible));
    elements.toggleVisibilityBtn.setAttribute(
      "aria-label",
      visible ? "Hide password" : "Show password"
    );
  }

  function handleClear() {
    if (state.isChecking) return;

    elements.passwordInput.value = "";
    setPasswordVisibility(false);
    clearValidationError();
    resetPipelineSteps();
    elements.loadingState.classList.add("hidden");
    elements.resultContainer.classList.add("hidden");
    elements.resultContainer.replaceChildren();
    elements.passwordInput.focus();
  }

  async function runPasswordCheck() {
    // Prevent overlapping requests while a check is already running
    if (state.isChecking) return;

    const password = elements.passwordInput.value;

    // Validate empty input
    if (!password || password.trim().length === 0) {
      showValidationError("Please enter a password before checking for data breaches.");
      elements.passwordInput.focus();
      return;
    }

    clearValidationError();
    setLoading(true);
    updatePipelineStep("hash", "active");
    updateApiStatus("checking", "Checking...", "Querying HIBP range endpoint over HTTPS.");

    try {
      // Step 1: Local SHA-1 hashing inside the browser
      const fullSha1Hex = await computeSha1Hex(password);
      const hashPrefix = fullSha1Hex.slice(0, 5);
      const hashSuffix = fullSha1Hex.slice(5);

      // Step 2 & 3: Query HIBP range API with 5-char prefix and compare locally
      updatePipelineStep("query", "active");
      const breachCount = await queryHibpRange(hashPrefix, hashSuffix);

      updatePipelineStep("compare", "done");
      incrementSessionCounter();
      updateApiStatus(
        "connected",
        "Connected (200 OK)",
        "Last HIBP k-anonymity lookup succeeded."
      );

      if (breachCount > 0) {
        renderResultCard("exposed", { count: breachCount });
      } else {
        renderResultCard("safe");
      }
    } catch (error) {
      resetPipelineSteps();
      updateApiStatus(
        "error",
        "Connection Issue",
        "Last HIBP lookup could not be completed."
      );
      renderResultCard("error", {
        message:
          error && error.message
            ? error.message
            : "Could not complete the breach check. Please try again.",
      });
    } finally {
      setLoading(false);
    }
  }

  /* =========================================================================
     Initialization
     ========================================================================= */

  function init() {
    initTheme();
    initNavigation();

    elements.themeToggleBtn.addEventListener("click", handleThemeToggle);

    elements.toggleVisibilityBtn.addEventListener("click", () => {
      const currentlyVisible = elements.passwordInput.type === "text";
      setPasswordVisibility(!currentlyVisible);
    });

    elements.passwordInput.addEventListener("input", () => {
      if (!elements.validationMsg.classList.contains("hidden")) {
        clearValidationError();
      }
    });

    elements.clearBtn.addEventListener("click", handleClear);

    elements.form.addEventListener("submit", (event) => {
      event.preventDefault();
      runPasswordCheck();
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
