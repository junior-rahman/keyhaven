import { describe, expect, it } from 'vitest';
import type { AuditRecord, ItemMeta, PendingApproval } from './api.js';
import {
  APPROVAL_TTL_MS,
  HOLD_APPROVE_MS,
  HoldGate,
  canDismissRecoveryKit,
  filterAuditByProfile,
  formatApprovalReason,
  formatVaultRowSummary,
  isApprovalExpired,
  remainingApprovalSeconds,
} from './state.js';

describe('desktop UI state & security rules', () => {
  it('requires holding for >= 1000ms before approving', () => {
    const gate = new HoldGate();
    gate.begin(1000);
    expect(gate.progress(1500)).toBeCloseTo(0.5);
    expect(gate.complete(1999)).toBe(false);

    gate.begin(2000);
    expect(gate.complete(2000 + HOLD_APPROVE_MS)).toBe(true);

    gate.begin(5000);
    gate.cancel();
    expect(gate.complete(7000)).toBe(false);
  });

  it('tracks the 45-second approval TTL cleanly', () => {
    expect(APPROVAL_TTL_MS).toBe(45_000);
    expect(remainingApprovalSeconds(1000, 11_000)).toBe(35);
    expect(isApprovalExpired(1000, 45_999)).toBe(false);
    expect(isApprovalExpired(1000, 46_000)).toBe(true);
  });

  it('filters AI activity entries by profile', () => {
    const records: AuditRecord[] = [
      { seq: 1, at: '2026-12-06T00:00:00Z', entry: { type: 'pipe.fill', profile: 'claude-code' } },
      { seq: 2, at: '2026-12-06T00:01:00Z', entry: { type: 'pipe.search', profile: 'claude-desktop' } },
    ];
    expect(filterAuditByProfile(records, '')).toHaveLength(2);
    expect(filterAuditByProfile(records, 'desktop')).toHaveLength(1);
    expect(filterAuditByProfile(records, 'desktop')[0]?.seq).toBe(2);
  });

  it('marks AI-created items and untrusted AI reasons clearly without secrets', () => {
    const meta: ItemMeta = {
      id: 'item-1',
      ver: 1,
      title: 'GitHub',
      tags: [],
      favorite: true,
      ai: { visible: true, fill: 'ask', totp: 'never', reveal: 'never' },
      createdBy: 'ai',
      updatedAt: '2026-12-06T00:00:00Z',
      kind: 'login',
    };
    const summary = formatVaultRowSummary(meta);
    expect(summary).toContain('AI visible');
    expect(summary).toContain('Created by AI');

    const req: PendingApproval = {
      requestId: 'req-1',
      profile: 'claude-code',
      action: 'fill',
      peer: 'node.exe',
      itemTitle: 'GitHub',
      target: 'https://github.com',
      reasonFromAi: 'Log in to push PR',
      ttlSecs: 45,
    };
    expect(formatApprovalReason(req)).toContain('From the AI — not verified');
    expect(canDismissRecoveryKit(false)).toBe(false);
    expect(canDismissRecoveryKit(true)).toBe(true);
  });
});
