import type { ExtensionStatusView } from './background-controller.js';
import type { NativePairResponse, NativeSaveResponse, SearchItemMeta } from './types.js';

const statusBadge = document.getElementById('statusBadge') as HTMLSpanElement;
const pairView = document.getElementById('pairView') as HTMLElement;
const mainView = document.getElementById('mainView') as HTMLElement;
const pairForm = document.getElementById('pairForm') as HTMLFormElement;
const pairCodeInput = document.getElementById('pairCodeInput') as HTMLInputElement;
const originLabel = document.getElementById('originLabel') as HTMLDivElement;
const saveBanner = document.getElementById('saveBanner') as HTMLDivElement;
const savePromptText = document.getElementById('savePromptText') as HTMLParagraphElement;
const saveAcceptBtn = document.getElementById('saveAcceptBtn') as HTMLButtonElement;
const saveDismissBtn = document.getElementById('saveDismissBtn') as HTMLButtonElement;
const searchInput = document.getElementById('searchInput') as HTMLInputElement;
const itemsList = document.getElementById('itemsList') as HTMLUListElement;
const messageBar = document.getElementById('messageBar') as HTMLParagraphElement;

let activeTabId: number | null = null;

function setMessage(text: string): void {
  messageBar.textContent = text;
}

function renderItems(items: SearchItemMeta[]): void {
  itemsList.replaceChildren();
  if (items.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'origin';
    empty.textContent = 'No saved logins match this site.';
    itemsList.appendChild(empty);
    return;
  }

  for (const item of items) {
    const li = document.createElement('li');
    li.className = 'item-row';

    const meta = document.createElement('div');
    meta.className = 'item-meta';
    const title = document.createElement('span');
    title.className = 'item-title';
    title.textContent = item.title;
    const user = document.createElement('span');
    user.className = 'item-user';
    user.textContent = item.username ?? '';
    meta.append(title, user);

    const fillBtn = document.createElement('button');
    fillBtn.type = 'button';
    fillBtn.textContent = 'Fill';
    fillBtn.addEventListener('click', () => {
      void triggerFill(item.id);
    });

    li.append(meta, fillBtn);
    itemsList.appendChild(li);
  }
}

async function refreshItems(): Promise<void> {
  if (activeTabId === null) return;
  const resp = (await chrome.runtime.sendMessage({
    type: 'KEYHAVEN_SEARCH',
    tabId: activeTabId,
    query: searchInput.value.trim(),
  })) as { ok: boolean; locked: boolean; items: SearchItemMeta[]; error?: string };
  if (resp.locked) {
    setMessage('Vault is locked. Unlock Keyhaven Desktop first.');
    renderItems([]);
    return;
  }
  if (!resp.ok) {
    setMessage(resp.error ?? 'Search failed.');
    renderItems([]);
    return;
  }
  renderItems(resp.items);
}

async function triggerFill(itemId: string): Promise<void> {
  if (activeTabId === null) return;
  setMessage('Requesting fill from Keyhaven...');
  const resp = (await chrome.runtime.sendMessage({
    type: 'KEYHAVEN_TRIGGER_FILL',
    tabId: activeTabId,
    itemId,
  })) as { ok: boolean; status: string; error?: string };
  if (resp.status === 'filled') {
    setMessage('Filled credentials.');
    window.close();
  } else {
    setMessage(resp.error ?? `Fill ${resp.status}`);
  }
}

async function refreshPopup(): Promise<void> {
  const st = (await chrome.runtime.sendMessage({ type: 'KEYHAVEN_STATUS' })) as ExtensionStatusView;
  activeTabId = st.tabId;
  if (!st.paired) {
    statusBadge.textContent = 'Unpaired';
    pairView.classList.remove('hidden');
    mainView.classList.add('hidden');
    setMessage(st.error ?? '');
    return;
  }

  pairView.classList.add('hidden');
  mainView.classList.remove('hidden');
  statusBadge.textContent = st.locked ? 'Locked' : st.strict ? 'Strict' : 'Ready';
  originLabel.textContent = st.origin ?? 'Unsupported page';

  if (st.pendingSave) {
    savePromptText.textContent = `Save login for ${st.pendingSave.origin} (${st.pendingSave.username || 'no username'})?`;
    saveBanner.classList.remove('hidden');
  } else {
    saveBanner.classList.add('hidden');
  }

  await refreshItems();
}

pairForm.addEventListener('submit', (ev) => {
  ev.preventDefault();
  void (async () => {
    const resp = (await chrome.runtime.sendMessage({
      type: 'KEYHAVEN_PAIR',
      code: pairCodeInput.value.trim(),
    })) as NativePairResponse;
    if (!resp.ok || !resp.paired) {
      setMessage(resp.error ?? 'Pairing failed');
      return;
    }
    pairCodeInput.value = '';
    setMessage('Paired with Keyhaven Desktop.');
    await refreshPopup();
  })();
});

saveAcceptBtn.addEventListener('click', () => {
  if (activeTabId === null) return;
  const tabId = activeTabId;
  void (async () => {
    const resp = (await chrome.runtime.sendMessage({ type: 'KEYHAVEN_SAVE_CONFIRM', tabId })) as NativeSaveResponse;
    setMessage(resp.ok ? 'Login saved in Keyhaven.' : (resp.error ?? 'Save failed.'));
    await refreshPopup();
  })();
});

saveDismissBtn.addEventListener('click', () => {
  if (activeTabId === null) return;
  const tabId = activeTabId;
  void (async () => {
    await chrome.runtime.sendMessage({ type: 'KEYHAVEN_SAVE_DISMISS', tabId });
    await refreshPopup();
  })();
});

searchInput.addEventListener('input', () => {
  void refreshItems();
});

void refreshPopup();
