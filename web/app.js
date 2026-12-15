const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const TAG_BYTES = 16;

const SESSION_KEYS = {
  serverUrl: "clipsync.serverUrl",
  token: "clipsync.token",
  passphrase: "clipsync.passphrase",
  device: "clipsync.device",
};

const state = {
  serverUrl: window.location.origin,
  token: "",
  passphrase: "",
  device: "Web Dashboard",
  clips: [], // { raw, plaintext, decrypted, showCipher }
  selectedLang: "all",
  pinnedOnly: false,
  searchQuery: "",
};

// DOM references
const el = {
  statusPill: document.getElementById("status-pill"),
  statusText: document.getElementById("status-text"),
  refreshBtn: document.getElementById("refresh-btn"),
  lockBtn: document.getElementById("lock-btn"),
  cryptoWarning: document.getElementById("crypto-warning"),
  unlockPanel: document.getElementById("unlock-panel"),
  unlockForm: document.getElementById("unlock-form"),
  serverUrlInput: document.getElementById("server-url-input"),
  deviceInput: document.getElementById("device-input"),
  tokenInput: document.getElementById("token-input"),
  passphraseInput: document.getElementById("passphrase-input"),
  unlockSubmit: document.getElementById("unlock-submit"),
  unlockError: document.getElementById("unlock-error"),
  workspace: document.getElementById("workspace"),
  composerForm: document.getElementById("composer-form"),
  clipInput: document.getElementById("clip-input"),
  languageSelect: document.getElementById("language-select"),
  pinCheckbox: document.getElementById("pin-checkbox"),
  saveClipBtn: document.getElementById("save-clip-btn"),
  searchInput: document.getElementById("search-input"),
  langFilters: document.getElementById("lang-filters"),
  pinnedFilterBtn: document.getElementById("pinned-filter-btn"),
  clipStats: document.getElementById("clip-stats"),
  syncMeta: document.getElementById("sync-meta"),
  clipsList: document.getElementById("clips-list"),
  toast: document.getElementById("toast"),
};

// --- Zero-Knowledge Web Crypto Engine (100% compatible with macOS Swift CryptoEngine) ---

function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveAesKey(passphrase, saltBytes) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveKey"],
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function encryptText(plaintext, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const key = await deriveAesKey(passphrase, salt);
  const encoded = new TextEncoder().encode(plaintext);

  const encryptedBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, tagLength: TAG_BYTES * 8 },
    key,
    encoded,
  );

  const combined = new Uint8Array(encryptedBuf);
  const ciphertext = combined.slice(0, combined.length - TAG_BYTES);
  const tag = combined.slice(combined.length - TAG_BYTES);

  return {
    ciphertext: bytesToBase64(ciphertext),
    iv: bytesToBase64(iv),
    tag: bytesToBase64(tag),
    salt: bytesToBase64(salt),
  };
}

async function decryptPayload(payload, passphrase) {
  const salt = base64ToBytes(payload.salt);
  const iv = base64ToBytes(payload.iv);
  const ciphertext = base64ToBytes(payload.ciphertext);
  const tag = base64ToBytes(payload.tag);

  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES || tag.length !== TAG_BYTES) {
    throw new Error("Invalid encrypted payload dimensions.");
  }

  const key = await deriveAesKey(passphrase, salt);
  const combined = new Uint8Array(ciphertext.length + tag.length);
  combined.set(ciphertext, 0);
  combined.set(tag, ciphertext.length);

  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, tagLength: TAG_BYTES * 8 },
    key,
    combined,
  );

  return new TextDecoder().decode(plainBuf);
}

// --- API Helpers ---

function apiUrl(path) {
  return `${state.serverUrl.replace(/\/+$/, "")}${path}`;
}

async function apiRequest(path, options = {}) {
  const headers = {
    Authorization: `Bearer ${state.token}`,
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(options.headers || {}),
  };

  const response = await fetch(apiUrl(path), {
    ...options,
    headers,
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = data.message || data.error || `HTTP ${response.status}`;
    throw new Error(message);
  }
  return data;
}

// --- Vault Actions ---

async function syncClips() {
  const { clips } = await apiRequest("/api/clips", { method: "GET" });

  const decryptedList = await Promise.all(
    clips.map(async (raw) => {
      try {
        const plaintext = await decryptPayload(raw, state.passphrase);
        return { raw, plaintext, decrypted: true, showCipher: false };
      } catch {
        return { raw, plaintext: "", decrypted: false, showCipher: false };
      }
    }),
  );

  state.clips = decryptedList;
  el.syncMeta.textContent = `Last synced ${new Date().toLocaleTimeString()}`;
  renderClips();
}

async function unlockVault({ serverUrl, token, passphrase, device }) {
  state.serverUrl = serverUrl.replace(/\/+$/, "");
  state.token = token;
  state.passphrase = passphrase;
  state.device = device || "Web Dashboard";

  await syncClips();

  sessionStorage.setItem(SESSION_KEYS.serverUrl, state.serverUrl);
  sessionStorage.setItem(SESSION_KEYS.token, state.token);
  sessionStorage.setItem(SESSION_KEYS.passphrase, state.passphrase);
  sessionStorage.setItem(SESSION_KEYS.device, state.device);

  el.unlockPanel.hidden = true;
  el.workspace.hidden = false;
  el.refreshBtn.hidden = false;
  el.lockBtn.hidden = false;
  el.statusPill.classList.remove("pill-locked");
  el.statusPill.classList.add("pill-unlocked");
  el.statusText.textContent = "Vault Unlocked (E2EE)";
}

function lockVault() {
  state.token = "";
  state.passphrase = "";
  state.clips = [];
  sessionStorage.removeItem(SESSION_KEYS.token);
  sessionStorage.removeItem(SESSION_KEYS.passphrase);

  el.tokenInput.value = "";
  el.passphraseInput.value = "";
  el.clipsList.innerHTML = "";
  el.workspace.hidden = true;
  el.unlockPanel.hidden = false;
  el.refreshBtn.hidden = true;
  el.lockBtn.hidden = true;
  el.statusPill.classList.remove("pill-unlocked");
  el.statusPill.classList.add("pill-locked");
  el.statusText.textContent = "Vault Locked";
  showToast("Vault locked and keys cleared from memory.");
}

// --- Rendering ---

function getFilteredClips() {
  const query = state.searchQuery.trim().toLowerCase();

  return state.clips.filter((item) => {
    if (state.pinnedOnly && !item.raw.pinned) {
      return false;
    }
    if (state.selectedLang !== "all" && item.raw.language !== state.selectedLang) {
      return false;
    }
    if (query) {
      const hay = `${item.plaintext}\n${item.raw.language}\n${item.raw.device}`.toLowerCase();
      return hay.includes(query);
    }
    return true;
  });
}

function formatRelativeTime(isoString) {
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(isoString).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

function renderClips() {
  const visible = getFilteredClips();
  const decryptedCount = state.clips.filter((c) => c.decrypted).length;
  const lockedCount = state.clips.length - decryptedCount;
  const lockedNote = lockedCount > 0 ? ` · ${lockedCount} locked (different passphrase)` : "";
  el.clipStats.textContent = `${visible.length} shown / ${state.clips.length} total${lockedNote}`;

  el.clipsList.innerHTML = "";
  if (visible.length === 0) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent =
      state.clips.length === 0
        ? "No encrypted clips yet. Add a snippet above or copy text on macOS."
        : "No clips match the current filter or search query.";
    el.clipsList.appendChild(empty);
    return;
  }

  for (const item of visible) {
    const card = document.createElement("article");
    card.className = `clip-card${item.raw.pinned ? " pinned" : ""}`;

    const head = document.createElement("div");
    head.className = "clip-head";

    const meta = document.createElement("div");
    meta.className = "clip-meta";

    if (item.raw.pinned) {
      const pinBadge = document.createElement("span");
      pinBadge.className = "pin-tag";
      pinBadge.textContent = "★";
      pinBadge.title = "Pinned";
      meta.appendChild(pinBadge);
    }

    const lang = document.createElement("span");
    lang.className = "lang-tag";
    lang.textContent = item.raw.language;
    meta.appendChild(lang);

    const dev = document.createElement("span");
    dev.className = "device-tag";
    dev.textContent = item.raw.device;
    meta.appendChild(dev);

    const time = document.createElement("span");
    time.className = "time-tag";
    time.textContent = formatRelativeTime(item.raw.createdAt);
    time.title = item.raw.createdAt;
    meta.appendChild(time);

    const actions = document.createElement("div");
    actions.className = "clip-actions";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn btn-ghost btn-sm";
    copyBtn.textContent = "Copy";
    copyBtn.disabled = !item.decrypted;
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(item.plaintext);
        copyBtn.textContent = "Copied!";
        showToast("Decrypted clip copied to clipboard.");
        setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1400);
      } catch {
        showToast("Clipboard permission denied by browser.");
      }
    });

    const pinBtn = document.createElement("button");
    pinBtn.type = "button";
    pinBtn.className = "btn btn-ghost btn-sm";
    pinBtn.textContent = item.raw.pinned ? "Unpin" : "Pin";
    pinBtn.addEventListener("click", async () => {
      try {
        const { clip } = await apiRequest(`/api/clips/${encodeURIComponent(item.raw.id)}`, {
          method: "PATCH",
          body: JSON.stringify({ pinned: !item.raw.pinned }),
        });
        item.raw = clip;
        state.clips.sort((a, b) => {
          if (a.raw.pinned !== b.raw.pinned) return a.raw.pinned ? -1 : 1;
          return b.raw.createdAt.localeCompare(a.raw.createdAt);
        });
        renderClips();
      } catch (err) {
        showToast(`Failed to update pin: ${err.message}`);
      }
    });

    const inspectBtn = document.createElement("button");
    inspectBtn.type = "button";
    inspectBtn.className = "btn btn-ghost btn-sm";
    inspectBtn.textContent = item.showCipher ? "Hide Blob" : "Cipher";
    inspectBtn.title = "Inspect zero-knowledge encrypted blob stored on server";
    inspectBtn.addEventListener("click", () => {
      item.showCipher = !item.showCipher;
      renderClips();
    });

    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-danger-ghost btn-sm";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      try {
        await apiRequest(`/api/clips/${encodeURIComponent(item.raw.id)}`, {
          method: "DELETE",
        });
        state.clips = state.clips.filter((c) => c.raw.id !== item.raw.id);
        renderClips();
        showToast("Encrypted clip deleted.");
      } catch (err) {
        showToast(`Delete failed: ${err.message}`);
      }
    });

    actions.append(copyBtn, pinBtn, inspectBtn, delBtn);
    head.append(meta, actions);

    const body = document.createElement("pre");
    body.className = `clip-body${item.decrypted ? "" : " undecryptable"}`;
    body.textContent = item.decrypted
      ? item.plaintext
      : "[Unable to decrypt — this clip was encrypted with a different vault passphrase]";

    card.append(head, body);

    if (item.showCipher) {
      const drawer = document.createElement("div");
      drawer.className = "cipher-drawer";
      drawer.innerHTML = [
        `<div><strong>id:</strong> ${escapeHtml(item.raw.id)}</div>`,
        `<div><strong>salt:</strong> ${escapeHtml(item.raw.salt)}</div>`,
        `<div><strong>iv:</strong> ${escapeHtml(item.raw.iv)}</div>`,
        `<div><strong>tag:</strong> ${escapeHtml(item.raw.tag)}</div>`,
        `<div><strong>ciphertext:</strong> ${escapeHtml(item.raw.ciphertext)}</div>`,
      ].join("");
      card.appendChild(drawer);
    }

    el.clipsList.appendChild(card);
  }
}

function escapeHtml(text) {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

let toastTimer = null;
function showToast(message) {
  el.toast.textContent = message;
  el.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.toast.hidden = true;
  }, 2600);
}

// --- Event Listeners ---

el.unlockForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  el.unlockError.hidden = true;
  el.unlockSubmit.disabled = true;
  el.unlockSubmit.textContent = "Deriving key & syncing...";

  try {
    await unlockVault({
      serverUrl: el.serverUrlInput.value.trim() || window.location.origin,
      token: el.tokenInput.value.trim(),
      passphrase: el.passphraseInput.value,
      device: el.deviceInput.value.trim() || "Web Dashboard",
    });
    showToast("Vault unlocked locally.");
  } catch (err) {
    el.unlockError.textContent = `Unlock failed: ${err.message}`;
    el.unlockError.hidden = false;
  } finally {
    el.unlockSubmit.disabled = false;
    el.unlockSubmit.textContent = "Unlock & Decrypt Vault";
  }
});

el.composerForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const plaintext = el.clipInput.value;
  if (!plaintext.trim()) {
    return;
  }

  el.saveClipBtn.disabled = true;
  el.saveClipBtn.textContent = "Encrypting...";

  try {
    const encrypted = await encryptText(plaintext, state.passphrase);
    const { clip } = await apiRequest("/api/clips", {
      method: "POST",
      body: JSON.stringify({
        ...encrypted,
        language: el.languageSelect.value,
        pinned: el.pinCheckbox.checked,
        device: state.device,
      }),
    });

    state.clips.unshift({
      raw: clip,
      plaintext,
      decrypted: true,
      showCipher: false,
    });
    state.clips.sort((a, b) => {
      if (a.raw.pinned !== b.raw.pinned) return a.raw.pinned ? -1 : 1;
      return b.raw.createdAt.localeCompare(a.raw.createdAt);
    });

    el.clipInput.value = "";
    el.pinCheckbox.checked = false;
    renderClips();
    showToast("Encrypted with AES-256-GCM and synced.");
  } catch (err) {
    showToast(`Sync error: ${err.message}`);
  } finally {
    el.saveClipBtn.disabled = false;
    el.saveClipBtn.textContent = "Encrypt & Sync";
  }
});

el.clipInput.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    event.preventDefault();
    el.composerForm.requestSubmit();
  }
});

el.searchInput.addEventListener("input", () => {
  state.searchQuery = el.searchInput.value;
  renderClips();
});

el.langFilters.addEventListener("click", (event) => {
  const btn = event.target.closest("button[data-lang]");
  if (!btn) return;
  state.selectedLang = btn.dataset.lang;
  for (const child of el.langFilters.querySelectorAll("button")) {
    child.classList.toggle("active", child === btn);
  }
  renderClips();
});

el.pinnedFilterBtn.addEventListener("click", () => {
  state.pinnedOnly = !state.pinnedOnly;
  el.pinnedFilterBtn.classList.toggle("active", state.pinnedOnly);
  renderClips();
});

el.refreshBtn.addEventListener("click", async () => {
  el.refreshBtn.disabled = true;
  try {
    await syncClips();
    showToast("Synced encrypted vault.");
  } catch (err) {
    showToast(`Sync failed: ${err.message}`);
  } finally {
    el.refreshBtn.disabled = false;
  }
});

el.lockBtn.addEventListener("click", () => lockVault());

// --- Bootstrap ---

function init() {
  if (!window.crypto || !window.crypto.subtle) {
    el.cryptoWarning.hidden = false;
  }

  const savedServer = sessionStorage.getItem(SESSION_KEYS.serverUrl) || window.location.origin;
  const savedDevice = sessionStorage.getItem(SESSION_KEYS.device) || "Web Dashboard";
  const savedToken = sessionStorage.getItem(SESSION_KEYS.token) || "";
  const savedPassphrase = sessionStorage.getItem(SESSION_KEYS.passphrase) || "";

  el.serverUrlInput.value = savedServer;
  el.deviceInput.value = savedDevice;

  if (savedToken && savedPassphrase && window.crypto?.subtle) {
    unlockVault({
      serverUrl: savedServer,
      token: savedToken,
      passphrase: savedPassphrase,
      device: savedDevice,
    }).catch(() => {
      // Leave unlock form visible if session token expired or server unreachable
      el.tokenInput.value = savedToken;
    });
  }
}

init();
