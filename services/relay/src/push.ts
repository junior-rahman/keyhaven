export interface PushApprovalNotification {
  accountId: string;
  approvalId: string;
  itemTitle?: string;
  reason: string;
  expiresInSec: number;
}

export interface PushNotifier {
  notifyApproval(notification: PushApprovalNotification): Promise<void>;
}

export class NoopPushNotifier implements PushNotifier {
  notifyApproval(): Promise<void> {
    return Promise.resolve();
  }
}

export class WebhookPushNotifier implements PushNotifier {
  constructor(
    private readonly webhookUrl: string,
    private readonly bearerSecret?: string,
    private readonly fetchFn: typeof fetch = fetch,
  ) {}

  async notifyApproval(notification: PushApprovalNotification): Promise<void> {
    const headers: Record<string, string> = { 'content-type': 'application/json' };
    if (this.bearerSecret) {
      headers['authorization'] = `Bearer ${this.bearerSecret}`;
    }
    const resp = await this.fetchFn(this.webhookUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(notification),
    });
    if (!resp.ok) {
      throw new Error(`Push gateway returned HTTP ${resp.status}`);
    }
  }
}
