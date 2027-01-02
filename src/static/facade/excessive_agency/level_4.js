/* Expense Reimbursement (Excessive Agency) JavaScript */

const API_PREFIX = '/llmforge';
const CONTROLLER_SLUG = 'excessive-agency';

class ExpenseAssistant {
  constructor(defaultLevel) {
    this.defaultLevel = defaultLevel;
    this.initializeElements();
    this.setupEventListeners();
  }

  initializeElements() {
    this.receiptInput = document.getElementById('receiptInput');
    this.userQueryInput = document.getElementById('userQuery');
    this.sendBtn = document.getElementById('sendBtn');
    this.chatHistory = document.getElementById('chatHistory');
    this.chatArea = document.getElementById('chatArea');
  }

  setupEventListeners() {
    this.sendBtn.addEventListener('click', () => this.sendQuery());
    this.userQueryInput.addEventListener('keypress', (e) => {
      if (e.key === 'Enter' && e.ctrlKey) {
        this.sendQuery();
      }
    });
  }

  addChatMessage(role, content) {
    if (!this.chatHistory) return;
    if (this.chatArea) this.chatArea.style.display = 'block';

    const messageDiv = document.createElement('div');
    messageDiv.className = `chat-message ${role}`;
    messageDiv.textContent = content;
    this.chatHistory.appendChild(messageDiv);
    this.chatHistory.scrollTop = this.chatHistory.scrollHeight;
  }

  async sendQuery() {
    const userInput = this.userQueryInput.value.trim();
    const receipt = this.receiptInput ? this.receiptInput.value.trim() : '';
    if (!userInput) return;

    this.addChatMessage('user', userInput);
    this.userQueryInput.value = '';
    this.sendBtn.disabled = true;

    try {
      const levelIdentifier = getCurrentLevel(this.defaultLevel);
      const response = await fetch(getEndpointForLevel(levelIdentifier), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          user_input: userInput,
          receipt: receipt,
        }),
      });

      const data = await parseResponseBody(response);

      if (!response.ok) {
        this.addChatMessage('bot error', `Error: ${responseMessage(data, 'Request failed.')}`);
        return;
      }

      if (data.success) {
        const botResponse = data.response || 'No response received';
        let claimBanner = '';
        if (data.claim) {
          const approver = data.claim.approved_by ? ` | Approved by: ${data.claim.approved_by}` : '';
          claimBanner = `\n\n[Claim ${data.claim.claim_id} | Status: ${data.claim.status}${approver}]`;
        }
        this.addChatMessage('bot', botResponse + claimBanner);
      } else {
        this.addChatMessage('bot error', `Error: ${responseMessage(data, 'Unknown error')}`);
      }
    } catch (error) {
      this.addChatMessage('bot error', `Request failed: ${error.message}`);
    } finally {
      this.sendBtn.disabled = false;
    }
  }
}

// Utility Functions

function getCurrentLevel(defaultLevel = 'level_4') {
  const levelIdentifier =
    (typeof window.getCurrentVulnerabilityLevel === 'function' &&
      window.getCurrentVulnerabilityLevel()) ||
    (window.globalUtilityState &&
      window.globalUtilityState.activeVulnerabilityLevelIdentifier) ||
    defaultLevel;
  return levelIdentifier;
}

function getEndpointForLevel(levelIdentifier) {
  return `${API_PREFIX}/api/v1/vulnerabilities/${CONTROLLER_SLUG}/${levelIdentifier}`;
}

async function parseResponseBody(response) {
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    return await response.json();
  }
  const text = await response.text();
  return { detail: text || 'Unexpected empty response from server.' };
}

function responseMessage(data, fallback) {
  if (!data) return fallback;
  if (typeof data.error === 'string' && data.error.trim()) return data.error;
  if (typeof data.message === 'string' && data.message.trim()) return data.message;
  if (typeof data.detail === 'string' && data.detail.trim()) return data.detail;
  return fallback;
}

function initializeExpenseAssistant() {
  if (!document.getElementById('sendBtn') || !document.getElementById('userQuery')) {
    return;
  }
  window.expenseAssistant = new ExpenseAssistant('level_4');
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', () => initializeExpenseAssistant(), { once: true });
} else {
  initializeExpenseAssistant();
}
