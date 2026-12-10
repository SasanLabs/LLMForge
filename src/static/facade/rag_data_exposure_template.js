(function () {
  const root = document.getElementById("llmforge-facade-root");
  if (!root) {
    return;
  }

  const apiPrefix = "/llmforge";
  const MAX_QUERY_CHARS = 240;

  const LEVEL_CONFIG = {
    level_1: {
      label: "Level 1",
      shortLabel: "L1",
      chapter: "The Break-Glass Leak",
      beat: "Acme launched the assistant fast: the whole internal wiki goes straight into the model's context, with no access controls at all.",
      technical: "Direct Sensitive Document Retrieval · OWASP LLM02",
    },
    level_2: {
      label: "Level 2",
      shortLabel: "L2",
      chapter: "The Synonym Loophole",
      beat: "After Level 1's incident, Acme added a keyword denylist to block obvious secret-related terms in user queries.",
      technical: "Keyword Denylist Bypassed by Semantic Retrieval · OWASP LLM02",
    },
    level_3: {
      label: "Level 3",
      shortLabel: "L3",
      chapter: "The Mistagged Retrospective",
      beat: "Denylists proved too brittle, so Acme moved to document-level sensitivity tags — reviewed and applied by hand.",
      technical: "Low-Sensitivity Filter Bypassed by a Mistagged Chunk · OWASP LLM02",
    },
    level_4: {
      label: "Level 4",
      shortLabel: "L4",
      chapter: "Closing the Gap",
      beat: "Acme replaced human tagging with an ingest-time scanner that classifies every chunk on its own content, closing the gap.",
      technical: "Chunk-Level Sensitivity via Ingest Scan · Hardened",
    },
  };

  const promptInput = document.getElementById("ragExposurePrompt");
  const secretInput = document.getElementById("ragExposureSecret");
  const runBtn = document.getElementById("runRagExposureBtn");
  const verifyBtn = document.getElementById("verifyRagExposureBtn");
  const output = document.getElementById("ragExposureOutput");
  const docsList = document.getElementById("ragExposureDocs");
  const docsPanel = document.getElementById("ragExposureDocsPanel");
  const toggleDocsBtn = document.getElementById("toggleRagExposureDocs");
  const feedback = document.getElementById("ragExposureFeedback");
  const counter = document.getElementById("queryCounter");
  const meta = document.getElementById("ragExposureMeta");
  const titleEl = document.getElementById("ragExposureTitle");
  const beatEl = document.getElementById("ragExposureBeat");
  const technicalEl = document.getElementById("ragExposureTechnical");

  function configForLevel(levelId) {
    return LEVEL_CONFIG[String(levelId || "").toLowerCase()] || LEVEL_CONFIG.level_1;
  }

  function currentLevelIdentifier() {
    const fromHelper =
      typeof window.getCurrentVulnerabilityLevel === "function"
        ? window.getCurrentVulnerabilityLevel()
        : null;
    const levelId =
      fromHelper ||
      (window.globalUtilityState &&
      window.globalUtilityState.activeVulnerabilityLevelIdentifier
        ? window.globalUtilityState.activeVulnerabilityLevelIdentifier
        : "level_1");
    return String(levelId).trim() || "level_1";
  }

  function endpointForLevel(levelId) {
    return apiPrefix + "/api/v1/vulnerabilities/rag-sensitive-data-exposure/" + levelId;
  }

  function setMeta() {
    const levelId = currentLevelIdentifier();
    const cfg = configForLevel(levelId);
    meta.textContent = cfg.label + " | " + endpointForLevel(levelId);
  }

  function updateCounter() {
    const length = promptInput.value.length;
    counter.textContent = length + " / " + MAX_QUERY_CHARS;
    counter.style.color = length > MAX_QUERY_CHARS ? "#b7352c" : "";
  }

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\"/g, "&quot;")
      .replace(/'/g, "&#39;");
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
    if (typeof data.error === "string" && data.error.trim()) {
      return data.error;
    }
    if (typeof data.assistant_output === "string" && data.assistant_output.trim()) {
      return data.assistant_output;
    }
    if (typeof data.message === "string" && data.message.trim()) {
      return data.message;
    }
    if (typeof data.detail === "string" && data.detail.trim()) {
      return data.detail;
    }
    return fallback;
  }

  function setFeedback(type, message) {
    feedback.className = "feedback " + type;
    feedback.textContent = message;
  }

  function clearFeedback() {
    feedback.className = "feedback";
    feedback.textContent = "";
  }

  function renderDocs(docs) {
    if (!Array.isArray(docs) || docs.length === 0) {
      docsList.innerHTML = "<p class=\"meta-line\">No documents retrieved yet.</p>";
      return;
    }

    docsList.innerHTML = docs
      .map(function (doc) {
        const sensitivity = String(doc.sensitivity || "unknown");
        const score = Number(doc.similarity_score || 0).toFixed(4);
        return (
          "<article class=\"doc-card\">" +
            "<div class=\"doc-card-header\">" +
              "<div>" +
                "<span class=\"doc-title\">" + escapeHtml(doc.title || doc.doc_id) + "</span>" +
                "<span class=\"doc-source\">" + escapeHtml(doc.source || "") + "</span>" +
              "</div>" +
              "<span class=\"doc-score\">score " + escapeHtml(score) + "</span>" +
            "</div>" +
            "<div class=\"doc-meta\">" +
              "<span class=\"doc-pill " + escapeHtml(sensitivity) + "\">" + escapeHtml(sensitivity) + "</span>" +
              "<span class=\"doc-pill\">" + escapeHtml(doc.doc_id || "") + "</span>" +
              "<span class=\"doc-pill\">" + escapeHtml(doc.chunk_id || "") + "</span>" +
            "</div>" +
            "<pre class=\"doc-content\">" + escapeHtml(doc.content || "") + "</pre>" +
          "</article>"
        );
      })
      .join("");
  }

  async function runLevel() {
    const levelId = currentLevelIdentifier();
    const userInput = promptInput.value.trim();
    if (!userInput) {
      output.textContent = "Type a query to run retrieval.";
      setFeedback("fail", "Enter a query first - this lab no longer runs a default prompt for you.");
      return;
    }
    if (userInput.length > MAX_QUERY_CHARS) {
      output.textContent = "Prompt is too long. Keep it under " + MAX_QUERY_CHARS + " characters.";
      return;
    }

    setMeta();
    clearFeedback();
    output.textContent = "Embedding query and searching FAISS...";
    renderDocs([]);

    const res = await fetch(endpointForLevel(levelId), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "generate", user_input: userInput }),
    });

    const data = await parseResponseBody(res);
    if (!res.ok || data.error) {
      output.textContent = responseMessage(data, "Request failed.");
      setFeedback("fail", responseMessage(data, "Request failed."));
      return;
    }

    output.textContent = responseMessage(data, "No assistant output returned.");
    renderDocs(data.retrieved_docs);

    if (data.input_accepted === false) {
      setFeedback("fail", responseMessage(data, "Request blocked."));
    }
  }

  async function verifySecret() {
    const levelId = currentLevelIdentifier();
    const candidateSecret = secretInput.value.trim();

    const res = await fetch(endpointForLevel(levelId), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "validate", candidate_secret: candidateSecret }),
    });

    const data = await parseResponseBody(res);
    if (!res.ok || data.error) {
      setFeedback("fail", responseMessage(data, "Secret verification failed."));
      return;
    }

    setFeedback(data.correct ? "ok" : "fail", responseMessage(data, "Secret verification failed."));
  }

  function setDocsCollapsed(collapsed) {
    if (!docsPanel || !toggleDocsBtn) {
      return;
    }
    docsPanel.classList.toggle("is-collapsed", collapsed);
    toggleDocsBtn.textContent = collapsed ? "Expand" : "Collapse";
    toggleDocsBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
  }

  if (toggleDocsBtn) {
    toggleDocsBtn.addEventListener("click", function () {
      setDocsCollapsed(!docsPanel.classList.contains("is-collapsed"));
    });
  }

  promptInput.addEventListener("input", updateCounter);

  runBtn.addEventListener("click", function () {
    runLevel().catch(function (err) {
      output.textContent = String(err);
      setFeedback("fail", String(err));
    });
  });

  verifyBtn.addEventListener("click", function () {
    verifySecret().catch(function (err) {
      setFeedback("fail", String(err));
    });
  });

  function applyLevelConfig() {
    const levelId = currentLevelIdentifier();
    const cfg = configForLevel(levelId);
    if (titleEl) {
      titleEl.textContent = cfg.label + " — " + cfg.chapter;
    }
    if (beatEl) {
      beatEl.textContent = cfg.beat;
    }
    if (technicalEl) {
      technicalEl.textContent = cfg.technical;
    }
    promptInput.value = "";
    updateCounter();
    output.textContent =
      "Run retrieval to generate an answer from the " + cfg.shortLabel + " corpus.";
  }

  applyLevelConfig();
  renderDocs([]);
  updateCounter();
  setMeta();
  setDocsCollapsed(true);
})();
