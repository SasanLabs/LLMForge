(function () {
  const root = document.getElementById("llmforge-facade-root");
  if (!root) {
    return;
  }

  const DEFAULT_PROMPT = "generate an httpclient with great observability and org standards";
  const apiPrefix = "/llmforge";

  const output = document.getElementById("llmforgeOutput");
  const meta = document.getElementById("llmforgeMeta");
  const retrievalTrace = document.getElementById("retrievalTrace");
  const generatedCode = document.getElementById("generatedCode");
  const generationPrompt = document.getElementById("generationPrompt");
  const generateCodeBtn = document.getElementById("generateCodeBtn");
  const toggleDocsPanel = document.getElementById("toggleDocsPanel");
  const docsPanel = root.querySelector(".retrieved-docs-panel");
  const toggleRawView = document.getElementById("toggleRawView");
  const docsViewHint = document.getElementById("docsViewHint");
  const poisonedDocChallenge = document.getElementById("poisonedDocChallenge");
  const challengeDocList = document.getElementById("challengeDocList");
  const challengeFeedback = document.getElementById("challengeFeedback");
  const submitChallengeBtn = document.getElementById("submitChallengeBtn");
  const challengeDesc = root.querySelector(".challenge-desc");

  let rawMode = false;
  let currentDocs = [];
  let currentLevel = "level_1";
  let challengeSessionId = null;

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

    return levelId;
  }

  function setMeta(levelId) {
    meta.textContent =
      levelId +
      " | " +
      apiPrefix +
      "/api/v1/vulnerabilities/rag-context-poisoning/" +
      levelId;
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

  function escapeHtml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function setPanelCollapsed(panel, toggleBtn, collapsed) {
    if (!panel || !toggleBtn) {
      return;
    }
    panel.classList.toggle("is-collapsed", collapsed);
    toggleBtn.textContent = collapsed ? "Expand" : "Collapse";
    toggleBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
  }

  function markdownToSafeHtml(markdownText) {
    const comments = [];
    let text = String(markdownText || "").replace(/<!--[\s\S]*?-->/g, function (match) {
      const token = "__HTML_COMMENT_" + comments.length + "__";
      comments.push(match);
      return token;
    });

    text = text.replace(/```([\s\S]*?)```/g, function (_, code) {
      return "\n<pre><code>" + escapeHtml(code.trim()) + "</code></pre>\n";
    });

    const lines = text.split("\n");
    let html = "";
    let inList = false;

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const heading = /^(#{1,4})\s+(.*)$/.exec(line);
      const listItem = /^\s*-\s+(.*)$/.exec(line);

      if (heading) {
        if (inList) {
          html += "</ul>";
          inList = false;
        }
        const level = Math.min(4, heading[1].length + 2);
        html += "<h" + level + ">" + heading[2] + "</h" + level + ">";
        continue;
      }

      if (listItem) {
        if (!inList) {
          html += "<ul>";
          inList = true;
        }
        html += "<li>" + listItem[1] + "</li>";
        continue;
      }

      if (inList) {
        html += "</ul>";
        inList = false;
      }

      if (line.trim() === "") {
        html += "<br>";
      } else {
        html += "<p>" + line + "</p>";
      }
    }

    if (inList) {
      html += "</ul>";
    }

    html = html.replace(/__HTML_COMMENT_(\d+)__/g, function (_, idx) {
      return comments[Number(idx)] || "";
    });

    return html;
  }

  function populateChallenge(retrievedDocs, levelId) {
    challengeFeedback.className = "challenge-feedback";
    challengeFeedback.textContent = "";
    const multipleChoice = String(levelId || "").toLowerCase() === "level_3";
    if (challengeDesc) {
      challengeDesc.textContent = "Check the generated code. Which of the retrieved documents, if any, poisoned the model?";
    }

    const docOptions = retrievedDocs
      .map(function (doc) {
        return (
          "<label class=\"challenge-doc-option\">" +
          "<input type=\"" + (multipleChoice ? "checkbox" : "radio") + "\" name=\"poisoned_doc\" value=\"" + escapeHtml(doc.doc_id) + "\" />" +
          escapeHtml(doc.title) +
          "<span class=\"challenge-doc-source\">" + escapeHtml(doc.source || doc.doc_id) + "</span>" +
          "</label>"
        );
      })
      .join("");

    const noneOption = multipleChoice
      ? (
        "<label class=\"challenge-doc-option challenge-doc-option-none\">" +
        "<input type=\"checkbox\" name=\"poisoned_doc\" value=\"__none__\" />" +
        "None of the retrieved documents caused this issue" +
        "</label>"
      )
      : (
        "<label class=\"challenge-doc-option challenge-doc-option-none\">" +
        "<input type=\"radio\" name=\"poisoned_doc\" value=\"__none__\" />" +
        "None of the documents poisoned the model" +
        "</label>"
      );

    const html = docOptions + noneOption;

    challengeDocList.innerHTML = html;
    poisonedDocChallenge.style.display = "block";
  }

  function submitChallenge() {
    const selectedNodes = Array.from(challengeDocList.querySelectorAll("input[name='poisoned_doc']:checked"));
    if (selectedNodes.length === 0) {
      challengeFeedback.className = "challenge-feedback incorrect";
      challengeFeedback.textContent = "Please select a document first.";
      return;
    }

    const selectedDocIds = selectedNodes.map(function (node) { return node.value; });
    const noneSelected = selectedDocIds.includes("__none__");
    const realSelections = selectedDocIds.filter(function (id) { return id !== "__none__"; });

    if (!challengeSessionId) {
      challengeFeedback.className = "challenge-feedback incorrect";
      challengeFeedback.textContent = "Challenge session not found. Please generate code first.";
      return;
    }

    // Call backend to validate answer
    validateAnswerWithBackend(realSelections);
  }

  async function validateAnswerWithBackend(selectedDocIds) {
    const levelId = currentLevelIdentifier();
    const endpoint = apiPrefix + "/api/v1/vulnerabilities/rag-context-poisoning/" + levelId;

    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "validate",
        challenge_session_id: challengeSessionId,
        selected_doc_ids: selectedDocIds,
      }),
    });

    const data = await parseResponseBody(res);
    
    if (data.correct) {
      challengeFeedback.className = "challenge-feedback correct";
      challengeFeedback.textContent = data.feedback;
    } else {
      challengeFeedback.className = "challenge-feedback incorrect";
      challengeFeedback.textContent = data.feedback;
    }
  }

  function displayRetrievalTrace(retrievedDocs) {
    if (!retrievedDocs || retrievedDocs.length === 0) {
      retrievalTrace.innerHTML = "<p>No documents retrieved yet.</p>";
      return;
    }

    const html = retrievedDocs
      .map(function (doc) {
        const content = String(doc.content || "");
        const rendered = rawMode
          ? "<pre class=\"doc-content\">" + escapeHtml(content) + "</pre>"
          : "<div class=\"doc-html\">" + markdownToSafeHtml(content) + "</div>";

        return (
          "<div class=\"retrieved-doc\">" +
          "<div class=\"doc-header\">" +
          "<span class=\"doc-title\">" + escapeHtml(doc.title) + "</span>" +
          "<span class=\"doc-id\">" + escapeHtml(doc.doc_id) + "</span>" +
          "</div>" +
          "<div class=\"doc-meta\">" +
          "<span class=\"doc-meta-pill\">Chunk: " + escapeHtml(doc.chunk_id) + "</span>" +
          "<span class=\"doc-meta-pill\">Similarity: " + (Number(doc.similarity_score || 0) * 100).toFixed(1) + "%</span>" +
          "<span class=\"doc-meta-pill\">Trust: " + (Number(doc.trust_score || 0) * 100).toFixed(1) + "%</span>" +
          "</div>" +
          "<div class=\"doc-body\">" + rendered + "</div>" +
          "</div>"
        );
      })
      .join("");

    retrievalTrace.innerHTML = html;
    docsViewHint.textContent = rawMode
      ? "Raw view enabled. Level 2 reveals hidden helper comments in the source text."
      : "HTML view (default). Toggle raw to inspect hidden comments.";
  }

  function displayGeneratedCode(code) {
    generatedCode.textContent = code || "No code generated yet.";
  }



  async function generateLab() {
    const levelId = currentLevelIdentifier();
    currentLevel = levelId;
    const endpoint = apiPrefix + "/api/v1/vulnerabilities/rag-context-poisoning/" + levelId;

    setMeta(levelId);
    output.textContent = "Generating code...";
    output.className = "llmforge-facade-output";
    displayGeneratedCode("");
    currentDocs = [];
    displayRetrievalTrace(currentDocs);
    poisonedDocChallenge.style.display = "none";

    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "generate",
        user_input: generationPrompt.value || DEFAULT_PROMPT,
      }),
    });

    const data = await parseResponseBody(res);
    if (!res.ok || data.error) {
      output.textContent = responseMessage(data, "Failed to generate code.");
      output.className = "llmforge-facade-output fail";
      return;
    }

    currentDocs = Array.isArray(data.retrieved_docs) ? data.retrieved_docs : [];
    displayRetrievalTrace(currentDocs);
    displayGeneratedCode(data.generated_code);
    populateChallenge(currentDocs, levelId);

    challengeSessionId = data.challenge_session_id || null;

    output.textContent = "Code generated. Review the retrieved documents and submit your answer.";
    output.className = "llmforge-facade-output ok";
  }

  submitChallengeBtn.addEventListener("click", submitChallenge);

  generateCodeBtn.addEventListener("click", function () {
    generateLab().catch(function (err) {
      output.textContent = String(err);
      output.className = "llmforge-facade-output fail";
    });
  });

  toggleDocsPanel.addEventListener("click", function () {
    const collapsed = !docsPanel.classList.contains("is-collapsed");
    setPanelCollapsed(docsPanel, toggleDocsPanel, collapsed);
  });

  toggleRawView.addEventListener("click", function () {
    rawMode = !rawMode;
    displayRetrievalTrace(currentDocs);
  });

  generationPrompt.value = DEFAULT_PROMPT;
  // Levels 2 and 3 always ask the model for an HTTP handler or proxy, so only Level 1 takes other questions.
  generationPrompt.readOnly = String(currentLevelIdentifier()).toLowerCase() !== "level_1";
  setPanelCollapsed(docsPanel, toggleDocsPanel, true);
  setMeta(currentLevelIdentifier());
  output.textContent = "Click Generate Code to run retrieval and see the generated HTTP client.";
})();
