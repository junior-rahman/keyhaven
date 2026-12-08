import {
  type AuditRecord,
  type CreatedProfileResult,
  type CreatedVaultSecrets,
  type ItemDetail,
  type ItemMeta,
  type PendingApproval,
  type ProfileInfo,
  type RuntimeStatus,
  invokeCmd,
  listenEvent,
} from './api.js';
import {
  HoldGate,
  canDismissRecoveryKit,
  filterAuditByProfile,
  formatApprovalReason,
  formatVaultRowSummary,
  isApprovalExpired,
  remainingApprovalSeconds,
} from './state.js';

type Screen = 'vault' | 'generator' | 'activity' | 'profiles' | 'settings';

let currentScreen: Screen = 'vault';
let status: RuntimeStatus | null = null;
let items: ItemMeta[] = [];
let selectedItem: ItemDetail | null = null;
let profiles: ProfileInfo[] = [];
let auditEntries: AuditRecord[] = [];
let auditProfileFilter = '';
let recoverySecrets: CreatedVaultSecrets | null = null;
let recoverySaved = false;
let generatedPassword = '';
let pendingApproval: { req: PendingApproval; receivedAt: number } | null = null;
let bannerMessage = '';
const holdGate = new HoldGate();

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs: Record<string, string> = {},
  children: (HTMLElement | string)[] = [],
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') node.className = v;
    else node.setAttribute(k, v);
  }
  for (const child of children) {
    if (typeof child === 'string') node.appendChild(document.createTextNode(child));
    else node.appendChild(child);
  }
  return node;
}

async function refreshAll(): Promise<void> {
  status = await invokeCmd<RuntimeStatus>('vault_status');
  if (status.lockState !== 'locked') {
    items = await invokeCmd<ItemMeta[]>('items_list');
    profiles = await invokeCmd<ProfileInfo[]>('profiles_list');
    auditEntries = await invokeCmd<AuditRecord[]>('audit_list', { limit: 100 });
  } else {
    items = [];
    selectedItem = null;
    profiles = [];
    auditEntries = [];
  }
  render();
}

function renderAuthGate(): HTMLElement {
  const card = el('div', { class: 'card stack' });
  const heading = el('h2', {}, [status?.vaultLoaded ? 'Unlock Keyhaven Vault' : 'Create Keyhaven Vault']);
  card.appendChild(heading);

  const pathInput = el('input', { placeholder: 'Vault path (e.g. C:\\Users\\...\\vault.kh)', id: 'vault-path' });
  const pwInput = el('input', { type: 'password', placeholder: 'Master password', id: 'master-pw' });
  const skInput = el('input', { placeholder: 'Secret Key (32 hex chars)', id: 'secret-key' });

  card.append(pathInput, pwInput);
  if (status?.vaultLoaded) {
    card.appendChild(skInput);
  }

  const row = el('div', { class: 'row' });
  if (status?.vaultLoaded) {
    const unlockBtn = el('button', { class: 'primary' }, ['Unlock']);
    unlockBtn.onclick = () => {
      void (async () => {
        try {
          await invokeCmd('vault_unlock', { password: pwInput.value, secretKeyHex: skInput.value });
          bannerMessage = 'Vault unlocked.';
          await refreshAll();
        } catch (err) {
          bannerMessage = String(err);
          render();
        }
      })();
    };
    row.appendChild(unlockBtn);

    if (status.quickUnlockEnabled) {
      const helloBtn = el('button', {}, ['Quick Unlock (Windows Hello)']);
      helloBtn.onclick = () => {
        void (async () => {
          try {
            await invokeCmd('vault_unlock_hello');
            bannerMessage = 'Unlocked via Windows Hello.';
            await refreshAll();
          } catch (err) {
            bannerMessage = String(err);
            render();
          }
        })();
      };
      row.appendChild(helloBtn);
    }
  } else {
    const openBtn = el('button', {}, ['Open Existing Vault']);
    openBtn.onclick = () => {
      void (async () => {
        try {
          await invokeCmd('vault_open', { path: pathInput.value });
          bannerMessage = 'Vault opened.';
          await refreshAll();
        } catch (err) {
          bannerMessage = String(err);
          render();
        }
      })();
    };

    const createBtn = el('button', { class: 'primary' }, ['Create New Vault']);
    createBtn.onclick = () => {
      void (async () => {
        try {
          recoverySecrets = await invokeCmd<CreatedVaultSecrets>('vault_create', {
            path: pathInput.value,
            password: pwInput.value,
          });
          recoverySaved = false;
          bannerMessage = 'Vault created. Save your Recovery Kit before continuing.';
          await refreshAll();
        } catch (err) {
          bannerMessage = String(err);
          render();
        }
      })();
    };
    row.append(openBtn, createBtn);
  }

  card.appendChild(row);
  return card;
}

function renderRecoveryKitBanner(): HTMLElement | null {
  if (!recoverySecrets) return null;
  const card = el('div', { class: 'card stack' });
  card.appendChild(el('h3', {}, ['Recovery Kit — Shown Once']));
  card.appendChild(el('p', { class: 'mono' }, [`Secret Key: ${recoverySecrets.secretKeyHex}`]));
  card.appendChild(el('p', { class: 'mono' }, [`Recovery Key: ${recoverySecrets.recoveryKeyHex}`]));

  const chkLabel = el('label', { class: 'row' });
  const chk = el('input', { type: 'checkbox' });
  chk.checked = recoverySaved;
  chk.style.width = 'auto';
  chk.onchange = () => {
    recoverySaved = chk.checked;
    render();
  };
  chkLabel.append(chk, 'I have saved my Secret Key and Recovery Key offline.');
  card.appendChild(chkLabel);

  const dismiss = el('button', { class: 'primary' }, ['Confirm & Hide Recovery Kit']);
  dismiss.disabled = !canDismissRecoveryKit(recoverySaved);
  dismiss.onclick = () => {
    if (canDismissRecoveryKit(recoverySaved)) {
      recoverySecrets = null;
      render();
    }
  };
  card.appendChild(dismiss);
  return card;
}

function renderVaultScreen(): HTMLElement {
  const wrap = el('div', { class: 'stack' });
  const kit = renderRecoveryKitBanner();
  if (kit) wrap.appendChild(kit);

  const listCard = el('div', { class: 'card stack' });
  listCard.appendChild(el('h3', {}, [`Vault Items (${items.length})`]));
  for (const item of items) {
    const row = el('div', { class: 'row' });
    const btn = el('button', {}, [formatVaultRowSummary(item)]);
    btn.onclick = () => {
      void (async () => {
        selectedItem = await invokeCmd<ItemDetail>('item_get', { itemId: item.id });
        render();
      })();
    };
    row.appendChild(btn);
    listCard.appendChild(row);
  }
  wrap.appendChild(listCard);

  if (selectedItem) {
    const active = selectedItem;
    const detail = el('div', { class: 'card stack' });
    detail.appendChild(el('h3', {}, [active.title]));
    detail.appendChild(el('div', { class: 'muted' }, [`ID: ${active.id} · ${active.kind}`]));
    if (active.username) {
      detail.appendChild(el('div', {}, [`Username: ${active.username}`]));
    }
    const copyBtn = el('button', { class: 'primary' }, ['Copy Password (auto-clears in 30s)']);
    copyBtn.onclick = () => {
      void (async () => {
        await invokeCmd('copy_secret', { itemId: active.id, field: 'password' });
        bannerMessage = 'Copied to clipboard (excluded from history; auto-clears in 30s).';
        render();
      })();
    };
    detail.appendChild(copyBtn);
    wrap.appendChild(detail);
  }

  return wrap;
}

function renderGeneratorScreen(): HTMLElement {
  const card = el('div', { class: 'card stack' });
  card.appendChild(el('h3', {}, ['Password Generator']));
  const btn = el('button', { class: 'primary' }, ['Generate 24-char Password']);
  btn.onclick = () => {
    void (async () => {
      generatedPassword = await invokeCmd<string>('generate_password', { length: 24 });
      render();
    })();
  };
  card.appendChild(btn);
  if (generatedPassword) {
    card.appendChild(el('div', { class: 'mono' }, [generatedPassword]));
  }
  return card;
}

function renderActivityScreen(): HTMLElement {
  const card = el('div', { class: 'card stack' });
  card.appendChild(el('h3', {}, ['AI & Vault Activity']));
  const filter = el('input', { placeholder: 'Filter by profile (e.g. claude-code)', value: auditProfileFilter });
  filter.oninput = () => {
    auditProfileFilter = filter.value;
    render();
  };
  card.appendChild(filter);
  const filtered = filterAuditByProfile(auditEntries, auditProfileFilter);
  for (const rec of filtered) {
    card.appendChild(el('div', { class: 'muted mono' }, [`#${rec.seq} ${rec.at} ${JSON.stringify(rec.entry)}`]));
  }
  return card;
}

function renderProfilesScreen(): HTMLElement {
  const card = el('div', { class: 'card stack' });
  card.appendChild(el('h3', {}, ['Pairing Profiles']));
  const idInput = el('input', { placeholder: 'Profile id (e.g. claude-code)' });
  const createBtn = el('button', { class: 'primary' }, ['Add AI Profile (read + fill)']);
  createBtn.onclick = () => {
    void (async () => {
      const created = await invokeCmd<CreatedProfileResult>('profile_create', {
        id: idInput.value,
        kind: 'ai',
        scopes: { read: true, write: false, fill: true, reveal: false },
      });
      bannerMessage = `Created profile ${created.info.id}; token saved to ${created.tokenPath}`;
      await refreshAll();
    })();
  };
  card.append(idInput, createBtn);
  for (const p of profiles) {
    const row = el('div', { class: 'row' });
    row.appendChild(el('span', { class: 'mono' }, [`${p.id} (${p.kind}) [read=${String(p.scopes.read)} fill=${String(p.scopes.fill)}]`]));
    const rev = el('button', { class: 'danger' }, ['Revoke']);
    rev.onclick = () => {
      void (async () => {
        await invokeCmd('profile_revoke', { id: p.id });
        await refreshAll();
      })();
    };
    row.appendChild(rev);
    card.appendChild(row);
  }
  return card;
}

function renderSettingsScreen(): HTMLElement {
  const card = el('div', { class: 'card stack' });
  card.appendChild(el('h3', {}, ['Security Settings']));
  if (!status) return card;
  const s = status.settings;
  card.appendChild(el('div', {}, [`Protection Mode: ${s.strict ? 'Strict (Hello every secret)' : 'Standard'}`]));
  card.appendChild(el('div', {}, [`AI Enabled: ${String(s.aiEnabled)} · AI Reveal: ${String(s.aiRevealEnabled)}`]));
  card.appendChild(el('div', {}, [`Idle Auto-Lock: ${s.idleLockSecs}s`]));

  const row = el('div', { class: 'row' });
  const toggleStrict = el('button', {}, [s.strict ? 'Switch to Standard Mode' : 'Switch to Strict Mode']);
  toggleStrict.onclick = () => {
    void (async () => {
      await invokeCmd('settings_update', {
        strict: !s.strict,
        aiEnabled: s.aiEnabled,
        aiRevealEnabled: s.aiRevealEnabled,
        idleLockSecs: s.idleLockSecs,
      });
      await refreshAll();
    })();
  };
  const helloBtn = el('button', {}, [status.quickUnlockEnabled ? 'Disable Hello Quick Unlock' : 'Enable Hello Quick Unlock']);
  helloBtn.onclick = () => {
    void (async () => {
      await invokeCmd(status?.quickUnlockEnabled ? 'vault_disable_hello' : 'vault_enable_hello');
      await refreshAll();
    })();
  };
  row.append(toggleStrict, helloBtn);
  card.appendChild(row);
  return card;
}

function renderApprovalModal(): HTMLElement | null {
  if (!pendingApproval) return null;
  const { req, receivedAt } = pendingApproval;
  const now = Date.now();
  if (isApprovalExpired(receivedAt, now, req.ttlSecs)) {
    pendingApproval = null;
    return null;
  }

  const backdrop = el('div', { class: 'modal-backdrop' });
  const modal = el('div', { class: 'modal stack' });
  modal.appendChild(el('h3', {}, [`Approval Request: ${req.action}`]));
  modal.appendChild(el('div', {}, [`App: ${req.peer} (profile: ${req.profile})`]));
  modal.appendChild(el('div', {}, [`Item: ${req.itemTitle ?? 'Vault'} · Target: ${req.target ?? 'n/a'}`]));
  modal.appendChild(el('div', { class: 'badge warn' }, [formatApprovalReason(req)]));
  modal.appendChild(el('div', { class: 'muted' }, [`Expires in ${remainingApprovalSeconds(receivedAt, now, req.ttlSecs)}s`]));

  const holdBtn = el('button', { class: 'primary' }, ['Hold 1s to Approve + Windows Hello']);
  holdBtn.onpointerdown = () => holdGate.begin(Date.now());
  holdBtn.onpointerup = () => {
    if (holdGate.complete(Date.now())) {
      const id = req.requestId;
      pendingApproval = null;
      void invokeCmd('approval_resolve', { requestId: id, approved: true });
      render();
    } else {
      bannerMessage = 'Hold for at least 1 second to approve.';
      render();
    }
  };
  holdBtn.onpointerleave = () => holdGate.cancel();

  const denyBtn = el('button', {}, ['Deny']);
  denyBtn.onclick = () => {
    const id = req.requestId;
    pendingApproval = null;
    void invokeCmd('approval_resolve', { requestId: id, approved: false });
    render();
  };

  const blockBtn = el('button', { class: 'danger' }, ['Block AI for 10 minutes']);
  blockBtn.onclick = () => {
    pendingApproval = null;
    void invokeCmd('approval_block_ai', { minutes: 10 });
    void refreshAll();
  };

  modal.appendChild(el('div', { class: 'row' }, [holdBtn, denyBtn, blockBtn]));
  backdrop.appendChild(modal);
  return backdrop;
}

function render(): void {
  const root = document.getElementById('app');
  if (!root) return;
  root.replaceChildren();

  const shell = el('div', { class: 'shell' });
  const sidebar = el('aside', { class: 'sidebar' });
  sidebar.appendChild(el('div', { class: 'brand' }, ['Keyhaven']));
  sidebar.appendChild(
    el('span', { class: `badge ${status?.lockState === 'unlocked' ? 'ok' : 'warn'}` }, [
      status ? status.lockState.toUpperCase() : 'LOADING',
    ]),
  );

  for (const [id, label] of [
    ['vault', 'Vault'],
    ['generator', 'Generator'],
    ['activity', 'AI Activity'],
    ['profiles', 'Pairing Profiles'],
    ['settings', 'Settings'],
  ] as const) {
    const b = el('button', { class: `nav-btn${currentScreen === id ? ' active' : ''}` }, [label]);
    b.onclick = () => {
      currentScreen = id;
      render();
    };
    sidebar.appendChild(b);
  }

  if (status && status.lockState !== 'locked') {
    const pauseBtn = el('button', {}, [status.lockState === 'ai_paused' ? 'Resume AI' : 'Pause AI']);
    pauseBtn.onclick = () => {
      void (async () => {
        await invokeCmd('vault_set_ai_paused', { paused: status?.lockState !== 'ai_paused' });
        await refreshAll();
      })();
    };
    const lockBtn = el('button', { class: 'danger' }, ['Lock Vault']);
    lockBtn.onclick = () => {
      void (async () => {
        await invokeCmd('vault_lock');
        await refreshAll();
      })();
    };
    sidebar.append(pauseBtn, lockBtn);
  }

  const main = el('main', { class: 'main' });
  if (bannerMessage) {
    main.appendChild(el('div', { class: 'card muted' }, [bannerMessage]));
  }

  if (!status || status.lockState === 'locked') {
    main.appendChild(renderAuthGate());
  } else if (currentScreen === 'vault') {
    main.appendChild(renderVaultScreen());
  } else if (currentScreen === 'generator') {
    main.appendChild(renderGeneratorScreen());
  } else if (currentScreen === 'activity') {
    main.appendChild(renderActivityScreen());
  } else if (currentScreen === 'profiles') {
    main.appendChild(renderProfilesScreen());
  } else {
    main.appendChild(renderSettingsScreen());
  }

  shell.append(sidebar, main);
  root.appendChild(shell);

  const modal = renderApprovalModal();
  if (modal) root.appendChild(modal);
}

void (async () => {
  await listenEvent<PendingApproval>('approval:requested', (req) => {
    pendingApproval = { req, receivedAt: Date.now() };
    render();
  });
  setInterval(() => {
    if (pendingApproval) render();
  }, 500);
  try {
    await refreshAll();
  } catch (err) {
    bannerMessage = String(err);
    render();
  }
})();
