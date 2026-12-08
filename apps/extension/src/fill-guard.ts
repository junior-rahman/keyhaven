import type { FillPayload, FrameFillResult } from './types.js';

export function normalizeOrigin(urlStr: string): string | null {
  try {
    const u = new URL(urlStr);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      return null;
    }
    return u.origin;
  } catch {
    return null;
  }
}

export interface FrameGuardInput {
  expectedOrigin: string;
  frameOrigin: string;
  isTopFrame: boolean;
  allowCrossOriginIframe?: boolean;
}

export function canFillFrame(input: FrameGuardInput): { allowed: true } | { allowed: false; reason: FrameFillResult['reason'] } {
  if (!input.isTopFrame && !input.allowCrossOriginIframe) {
    return { allowed: false, reason: 'cross_origin_iframe_blocked' };
  }
  const expected = normalizeOrigin(input.expectedOrigin);
  const actual = normalizeOrigin(input.frameOrigin);
  if (!expected || !actual || expected !== actual) {
    return { allowed: false, reason: 'origin_mismatch' };
  }
  return { allowed: true };
}

export interface FillTargetInputs {
  usernameInput: HTMLInputElement | null;
  passwordInput: HTMLInputElement | null;
}

export function findLoginInputs(root: ParentNode): FillTargetInputs {
  const passwordInput = root.querySelector<HTMLInputElement>('input[type="password"]:not([disabled]):not([readonly])');
  if (!passwordInput) {
    return { usernameInput: null, passwordInput: null };
  }
  const form = passwordInput.form ?? root;
  const candidates = Array.from(
    form.querySelectorAll<HTMLInputElement>(
      'input[type="email"], input[type="text"], input:not([type])',
    ),
  ).filter((el) => !el.disabled && !el.readOnly && el !== passwordInput);
  return {
    usernameInput: candidates[0] ?? null,
    passwordInput,
  };
}

function setInputValueWithEvents(el: HTMLInputElement, val: string): void {
  el.value = val;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

export function fillLoginElementPair(
  root: ParentNode,
  payload: FillPayload,
  frameOrigin: string,
  isTopFrame: boolean,
): FrameFillResult {
  const guard = canFillFrame({ expectedOrigin: payload.origin, frameOrigin, isTopFrame });
  if (!guard.allowed) {
    return { filled: false, reason: guard.reason };
  }
  const { usernameInput, passwordInput } = findLoginInputs(root);
  if (!passwordInput) {
    return { filled: false, reason: 'no_password_input' };
  }
  if (usernameInput && typeof payload.username === 'string') {
    setInputValueWithEvents(usernameInput, payload.username);
  }
  setInputValueWithEvents(passwordInput, payload.password);
  return { filled: true };
}

export interface CapturedSubmission {
  origin: string;
  title: string;
  username: string;
  password: string;
}

export function extractSubmittedLogin(
  form: HTMLFormElement,
  frameOrigin: string,
  isTopFrame: boolean,
  pageTitle: string,
): CapturedSubmission | null {
  if (!isTopFrame) {
    return null;
  }
  const origin = normalizeOrigin(frameOrigin);
  if (!origin) {
    return null;
  }
  const { usernameInput, passwordInput } = findLoginInputs(form);
  if (!passwordInput || !passwordInput.value) {
    return null;
  }
  return {
    origin,
    title: pageTitle.trim() || new URL(origin).hostname,
    username: usernameInput?.value ?? '',
    password: passwordInput.value,
  };
}
