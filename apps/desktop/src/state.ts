import type { AuditRecord, ItemMeta, PendingApproval } from './api.js';

export const HOLD_APPROVE_MS = 1000;
export const APPROVAL_TTL_MS = 45_000;

export class HoldGate {
  private startedAt: number | null = null;

  begin(nowMs: number): void {
    this.startedAt = nowMs;
  }

  cancel(): void {
    this.startedAt = null;
  }

  progress(nowMs: number): number {
    if (this.startedAt === null) return 0;
    return Math.max(0, Math.min(1, (nowMs - this.startedAt) / HOLD_APPROVE_MS));
  }

  complete(nowMs: number): boolean {
    if (this.startedAt === null) return false;
    const heldMs = nowMs - this.startedAt;
    this.startedAt = null;
    return heldMs >= HOLD_APPROVE_MS;
  }
}

export function remainingApprovalSeconds(receivedAtMs: number, nowMs: number, ttlSecs = 45): number {
  const elapsedMs = Math.max(0, nowMs - receivedAtMs);
  const ttlMs = ttlSecs * 1000;
  return Math.max(0, Math.ceil((ttlMs - elapsedMs) / 1000));
}

export function isApprovalExpired(receivedAtMs: number, nowMs: number, ttlSecs = 45): boolean {
  return nowMs - receivedAtMs >= ttlSecs * 1000;
}

export function filterAuditByProfile(records: readonly AuditRecord[], profileFilter: string): AuditRecord[] {
  const trimmed = profileFilter.trim().toLowerCase();
  if (!trimmed) return [...records];
  return records.filter((rec) => {
    const profile = rec.entry['profile'];
    return typeof profile === 'string' && profile.toLowerCase().includes(trimmed);
  });
}

export function formatVaultRowSummary(meta: ItemMeta): string {
  const aiTag = meta.ai.visible ? 'AI visible' : 'AI hidden';
  const creatorTag = meta.createdBy === 'ai' ? ' · Created by AI (review)' : '';
  return `${meta.title} [${meta.kind}] · ${aiTag}${creatorTag}`;
}

export function canDismissRecoveryKit(savedConfirmed: boolean): boolean {
  return savedConfirmed;
}

export function formatApprovalReason(req: PendingApproval): string {
  return req.reasonFromAi && req.reasonFromAi.trim().length > 0
    ? `From the AI — not verified: ${req.reasonFromAi}`
    : 'From the AI — not verified: (no reason supplied)';
}
