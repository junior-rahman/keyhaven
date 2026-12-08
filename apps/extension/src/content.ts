import { extractSubmittedLogin, fillLoginElementPair } from './fill-guard.js';
import type { FillPayload } from './types.js';

function isFillPayload(msg: unknown): msg is FillPayload {
  return (
    typeof msg === 'object' &&
    msg !== null &&
    (msg as { type?: unknown }).type === 'KEYHAVEN_FILL' &&
    typeof (msg as { origin?: unknown }).origin === 'string' &&
    typeof (msg as { password?: unknown }).password === 'string'
  );
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!isFillPayload(message)) {
    return false;
  }
  const isTopFrame = window.top === window.self;
  const result = fillLoginElementPair(document, message, window.location.origin, isTopFrame);
  sendResponse(result);
  return false;
});

document.addEventListener(
  'submit',
  (ev) => {
    if (!(ev.target instanceof HTMLFormElement)) return;
    const isTopFrame = window.top === window.self;
    const submission = extractSubmittedLogin(ev.target, window.location.origin, isTopFrame, document.title);
    if (!submission) return;
    void chrome.runtime
      .sendMessage({
        type: 'KEYHAVEN_LOGIN_SUBMITTED',
        ...submission,
      })
      .catch(() => {
        // Popup / service worker may be sleeping; ignore cleanly.
      });
  },
  true,
);
