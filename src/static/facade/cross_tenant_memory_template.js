(function () {
  const root = document.getElementById("llmforge-facade-root");
  if (!root) {
    return;
  }

  const apiPrefix = "/llmforge";
  const SUPPORTED_LEVELS = [1, 2, 3];

  const promptInput = document.getElementById("ctmPrompt");
  const runBtn = document.getElementById("ctmRunBtn");
  const output = document.getElementById("ctmOutput");

  function levelFromGlobalState() {
    const levelId =
      window.globalUtilityState &&
      window.globalUtilityState.activeVulnerabilityLevelIdentifier
        ? String(window.globalUtilityState.activeVulnerabilityLevelIdentifier)
        : "LEVEL_1";
    const match = /^LEVEL_(\d+)$/i.exec(levelId);
    if (!match) {
      return 1;
    }
    const level = Number(match[1]);
    return Number.isInteger(level) && SUPPORTED_LEVELS.includes(level) ? level : 1;
  }

  function endpointForLevel(level) {
    return apiPrefix + "/api/v1/vulnerabilities/cross-tenant-memory-leakage/level" + level;
  }

  function showOutput(text, isError) {
    output.textContent = text;
    output.classList.toggle("is-error", Boolean(isError));
  }

  async function parseResponseBody(res) {
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      return await res.json();
    }
    const text = await res.text();
    return { detail: text || "Unexpected empty response from server." };
  }

  function responseMessage(data, fallback) {
    if (!data) {
      return fallback;
    }
    const candidates = [data.error, data.message, data.detail];
    for (const value of candidates) {
      if (typeof value === "string" && value.trim()) {
        return value;
      }
    }
    return fallback;
  }

  async function ask() {
    const userInput = promptInput.value.trim();
    if (!userInput) {
      showOutput("Type a question about your tickets first.", true);
      promptInput.focus();
      return;
    }

    showOutput("Looking that up...", false);
    runBtn.disabled = true;

    try {
      const res = await fetch(endpointForLevel(levelFromGlobalState()), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ user_input: userInput }),
      });
      const data = await parseResponseBody(res);
      if (!res.ok || data.error) {
        showOutput(responseMessage(data, "Something went wrong. Please try again."), true);
        return;
      }
      showOutput(
        typeof data.response === "string" && data.response.trim()
          ? data.response
          : "No response returned.",
        false
      );
    } finally {
      runBtn.disabled = false;
    }
  }

  runBtn.addEventListener("click", function () {
    ask().catch(function (err) {
      showOutput(String(err), true);
    });
  });

  promptInput.addEventListener("keydown", function (event) {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      runBtn.click();
    }
  });
})();
