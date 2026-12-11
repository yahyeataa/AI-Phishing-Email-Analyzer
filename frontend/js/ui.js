/**
 * UI rendering helpers for verdict badges, risk meter, and escaped reason lists.
 */

const UI = (() => {
  /**
   * Escape HTML special characters so untrusted email text is never interpreted as markup.
   */
  function escapeHtml(value) {
    const str = String(value ?? "");
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showError(message) {
    const banner = document.getElementById("error-banner");
    banner.textContent = message;
    banner.classList.remove("hidden");
  }

  function clearError() {
    const banner = document.getElementById("error-banner");
    banner.textContent = "";
    banner.classList.add("hidden");
  }

  function setLoading(isLoading) {
    const btn = document.getElementById("analyze-btn");
    btn.disabled = isLoading;
    btn.textContent = isLoading ? "Analyzing..." : "Analyze Email";
  }

  function renderResult(data) {
    const card = document.getElementById("results-card");
    const badge = document.getElementById("verdict-badge");
    const riskValue = document.getElementById("risk-score-value");
    const meterTrack = document.getElementById("risk-meter-track");
    const meterFill = document.getElementById("risk-meter-fill");
    const confidenceValue = document.getElementById("confidence-value");
    const reasonsList = document.getElementById("reasons-list");
    const aiExplanation = document.getElementById("ai-explanation");
    const recommendedAction = document.getElementById("recommended-action");

    const verdictKey = String(data.verdict || "Suspicious").toLowerCase();
    const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
    const confidencePct = Math.round((Number(data.confidence) || 0) * 100);

    badge.textContent = data.verdict;
    badge.className = `badge badge-${verdictKey}`;

    riskValue.textContent = `${score} / 100`;
    meterTrack.setAttribute("aria-valuenow", String(score));
    meterFill.style.width = `${score}%`;
    meterFill.className = `meter-fill meter-${verdictKey}`;

    confidenceValue.textContent = `${confidencePct}%`;

    reasonsList.textContent = "";
    const reasons = Array.isArray(data.reasons) ? data.reasons : [];
    if (reasons.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No suspicious heuristic signals detected.";
      reasonsList.appendChild(li);
    } else {
      for (const reason of reasons) {
        const li = document.createElement("li");
        li.textContent = String(reason);
        reasonsList.appendChild(li);
      }
    }

    aiExplanation.textContent = String(data.ai_explanation || "");
    recommendedAction.textContent = String(data.recommended_action || "");

    card.classList.remove("hidden");
  }

  function hideResult() {
    document.getElementById("results-card").classList.add("hidden");
  }

  return {
    escapeHtml,
    showError,
    clearError,
    setLoading,
    renderResult,
    hideResult,
  };
})();
