import { useEffect, useRef, useState, type FormEvent } from 'react';
import { AlertTriangle, ArrowLeft, KeyRound, Lock, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiFetch } from '../api';
import type { AuthChallenge, AuthStatus, LoginResponse, SessionUser } from '../types';
import { audioEngine } from '../utils/audioEngine';
import { sanitizeInputText, sanitizeUiErrorMessage } from '../utils/security';
import { BrandMark } from './BrandMark';
import { CrystalGlassButton } from './CrystalGlassButton';

interface AuthGateProps {
  authStatus: AuthStatus;
  customLogoUrl?: string;
  sessionNotice?: string;
  onAuthenticated: (user: SessionUser) => void;
}

type LoginMode = 'admin' | 'vcode';

declare global {
  interface Window {
    turnstile?: {
      render: (
        el: HTMLElement,
        opts: { sitekey: string; theme?: 'light' | 'dark'; callback: (t: string) => void; 'expired-callback'?: () => void }
      ) => string;
      reset: (id?: string) => void;
      remove: (id?: string) => void;
    };
  }
}

export function AuthGate({
  authStatus,
  customLogoUrl = '',
  sessionNotice = '',
  onAuthenticated,
}: AuthGateProps) {
  const isSetup = !authStatus.configured;
  const [mode, setMode] = useState<LoginMode>('admin');

  // All inputs start empty — placeholders only
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [vname, setVname] = useState('');
  const [vcode, setVcode] = useState('');
  const [remember, setRemember] = useState(true);

  // Pre-login security protections: honeypot, challenge, Turnstile, lockout, optional 2FA step
  const [honeypot, setHoneypot] = useState('');
  const [challenge, setChallenge] = useState<AuthChallenge | null>(null);
  const [challengeAnswer, setChallengeAnswer] = useState('');
  const [turnstileToken, setTurnstileToken] = useState('');
  const turnstileRef = useRef<HTMLDivElement>(null);
  const turnstileWidgetId = useRef<string | null>(null);

  const [pending2Fa, setPending2Fa] = useState<{ token: string; method: 'totp' | 'pin' } | null>(null);
  const [twoFaCode, setTwoFaCode] = useState('');

  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [lockUntil, setLockUntil] = useState(0);
  const [remainingSec, setRemainingSec] = useState(0);

  async function refreshChallenge() {
    try {
      const ch = await apiFetch<AuthChallenge>('/api/auth/challenge');
      setChallenge(ch);
      setChallengeAnswer('');
    } catch {
      // ignore
    }
    if (turnstileWidgetId.current && window.turnstile) {
      window.turnstile.reset(turnstileWidgetId.current);
      setTurnstileToken('');
    }
  }

  useEffect(() => {
    const unlock = () => audioEngine.unlockFromGesture();
    window.addEventListener('pointerdown', unlock, { capture: true, passive: true, once: true });
    return () => window.removeEventListener('pointerdown', unlock, { capture: true });
  }, []);

  useEffect(() => {
    void refreshChallenge();
  }, [mode, isSetup]);

  const effectiveTurnstileKey =
    authStatus.turnstileSiteKey && !/^(none|null|false|off|disabled)$/i.test(authStatus.turnstileSiteKey.trim())
      ? authStatus.turnstileSiteKey.trim()
      : '';

  // Load Cloudflare Turnstile only when site key is explicitly configured
  useEffect(() => {
    const siteKey = effectiveTurnstileKey;
    if (!siteKey || pending2Fa) return;

    const renderWidget = () => {
      if (!turnstileRef.current || !window.turnstile) return;
      if (turnstileWidgetId.current) {
        window.turnstile.remove(turnstileWidgetId.current);
        turnstileWidgetId.current = null;
      }
      turnstileWidgetId.current = window.turnstile.render(turnstileRef.current, {
        sitekey: siteKey,
        theme: 'light',
        callback: (tok: string) => setTurnstileToken(tok),
        'expired-callback': () => setTurnstileToken(''),
      });
    };

    if (window.turnstile) {
      renderWidget();
      return;
    }

    const script = document.createElement('script');
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    script.async = true;
    script.defer = true;
    script.onload = renderWidget;
    document.head.appendChild(script);
    return () => {
      if (turnstileWidgetId.current && window.turnstile) {
        window.turnstile.remove(turnstileWidgetId.current);
        turnstileWidgetId.current = null;
      }
    };
  }, [effectiveTurnstileKey, pending2Fa, mode]);

  useEffect(() => {
    if (!lockUntil) return;
    const tick = () => {
      const left = Math.max(0, Math.ceil((lockUntil - Date.now()) / 1000));
      setRemainingSec(left);
      if (left === 0) setLockUntil(0);
    };
    tick();
    const timer = window.setInterval(tick, 500);
    return () => window.clearInterval(timer);
  }, [lockUntil]);

  function handleFailedAttempt(err: unknown) {
    const msg = sanitizeUiErrorMessage(err);
    const retryAfter = (err as { retryAfter?: number })?.retryAfter;
    if (typeof retryAfter === 'number' && retryAfter > 0) {
      setLockUntil(Date.now() + retryAfter * 1000);
    }
    setError(msg);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (lockUntil && Date.now() < lockUntil) return;
    setError('');
    setLoading(true);
    try {
      if (pending2Fa) {
        const res = await apiFetch<LoginResponse>('/api/auth/verify-2fa', {
          method: 'POST',
          body: JSON.stringify({
            pendingToken: pending2Fa.token,
            code: twoFaCode.trim(),
          }),
        });
        if (res.user) {
          audioEngine.playActionChimeSfx();
          onAuthenticated(res.user);
        }
        return;
      }

      const securityFields = {
        hp_field: honeypot,
        turnstileToken: effectiveTurnstileKey ? turnstileToken : undefined,
        challengeToken: !effectiveTurnstileKey ? challenge?.challengeToken : undefined,
        challengeAnswer: !effectiveTurnstileKey ? challengeAnswer.trim() : undefined,
      };

      if (mode === 'vcode' && !isSetup) {
        const cleanName = sanitizeInputText(vname, 48).trim();
        const cleanCode = sanitizeInputText(vcode, 96).trim();
        if (!cleanName || !cleanCode) {
          setError('Enter both V-Name and V-Code.');
          return;
        }
        const res = await apiFetch<LoginResponse>('/api/auth/vcode-login', {
          method: 'POST',
          body: JSON.stringify({ vname: cleanName, vcode: cleanCode, remember, ...securityFields }),
        });
        if (res.user) {
          audioEngine.playActionChimeSfx();
          onAuthenticated(res.user);
        }
      } else {
        const cleanEmail = sanitizeInputText(email, 160).trim();
        if (!cleanEmail.includes('@')) {
          setError('Enter a valid email address.');
          return;
        }
        const endpoint = isSetup ? '/api/auth/setup' : '/api/auth/login';
        const res = await apiFetch<LoginResponse>(endpoint, {
          method: 'POST',
          body: JSON.stringify({ email: cleanEmail, password, remember, ...securityFields }),
        });
        if (res.requires2fa && res.pendingToken) {
          setPending2Fa({ token: res.pendingToken, method: res.method || 'pin' });
          setTwoFaCode('');
          setError('');
          return;
        }
        if (res.user) {
          audioEngine.playActionChimeSfx();
          onAuthenticated(res.user);
        }
      }
    } catch (err) {
      handleFailedAttempt(err);
      if (!pending2Fa) {
        await refreshChallenge();
      }
    } finally {
      setLoading(false);
    }
  }

  const isLocked = remainingSec > 0;
  const isBanNotice = /banned/i.test(sessionNotice || error);
  const usingTurnstile = Boolean(effectiveTurnstileKey);

  return (
    <div className="flex min-h-screen items-center justify-center py-10">
      <div className="crystal-glass-strong relative w-full max-w-[440px] rounded-3xl p-7 sm:p-8">
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-6 top-0 h-[1px] bg-gradient-to-r from-transparent via-[#38BDF8]/70 to-transparent"
        />

        <div className="flex flex-col items-center text-center">
          <BrandMark size="xl" customLogoUrl={customLogoUrl} />
          <h1 className="mt-5 font-display text-2xl font-extrabold tracking-tight text-[#0F172A]">
            {isSetup ? 'Set Up ' : 'Sign In to '}
            <span className="accent-gradient-text">SpyHosting</span>
          </h1>
          <p className="mt-1.5 text-xs text-[#475569]">
            {isSetup
              ? 'Create your administrator account to initialize the panel.'
              : pending2Fa
                ? 'Complete step-2 security verification to access the panel.'
                : 'Isolated Python & Node.js bot hosting control panel.'}
          </p>
        </div>

        {/* Maintenance mode banner */}
        {authStatus.maintenanceMode && !isSetup && !pending2Fa && (
          <div className="mt-5 flex items-start gap-2.5 rounded-xl border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-left text-xs text-amber-800">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
            <div>
              <div className="font-semibold text-amber-900">Maintenance Mode Active</div>
              <div className="mt-0.5 text-[11px] text-amber-800/90">
                {authStatus.maintenanceMessage || 'V-Code logins are temporarily paused. Administrators can still sign in.'}
              </div>
            </div>
          </div>
        )}

        {/* Expired / terminated / banned session notice */}
        {sessionNotice && !error && (
          <div
            className={`mt-5 flex items-start gap-2.5 rounded-xl border px-3.5 py-2.5 text-left text-xs ${
              /banned/i.test(sessionNotice)
                ? 'border-rose-200 bg-rose-50 text-rose-800'
                : 'border-amber-200 bg-amber-50 text-amber-800'
            }`}
          >
            {/banned/i.test(sessionNotice) ? (
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
            ) : (
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600" />
            )}
            <span>{sessionNotice}</span>
          </div>
        )}

        {/* Dual Login Tabs */}
        {!isSetup && !pending2Fa && (
          <div
            role="tablist"
            aria-label="Login type"
            className="mt-6 grid grid-cols-2 gap-1 rounded-xl border border-slate-200/85 bg-slate-100/90 p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'admin'}
              onClick={() => { setMode('admin'); setError(''); }}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-all ${
                mode === 'admin'
                  ? 'bg-white text-[#0284C7] shadow-sm ring-1 ring-slate-200/70'
                  : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Admin Login
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'vcode'}
              onClick={() => { setMode('vcode'); setError(''); }}
              className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-2 text-xs font-semibold transition-all ${
                mode === 'vcode'
                  ? 'bg-white text-[#0284C7] shadow-sm ring-1 ring-slate-200/70'
                  : 'text-[#475569] hover:text-[#0F172A]'
              }`}
            >
              <KeyRound className="h-3.5 w-3.5" />
              V-Code Login
            </button>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-5 space-y-4">
          {/* Pre-login Honeypot Trap (CSS off-screen, invisible to real users) */}
          <div aria-hidden="true" className="pointer-events-none fixed -left-[9999px] h-0 w-0 overflow-hidden opacity-0">
            <label htmlFor="hp_website">Website</label>
            <input
              id="hp_website"
              name="website"
              type="text"
              tabIndex={-1}
              autoComplete="off"
              value={honeypot}
              onChange={(e) => setHoneypot(e.target.value)}
            />
          </div>

          {pending2Fa ? (
            <div className="space-y-4">
              <div className="flex items-center gap-2.5 rounded-xl border border-sky-200 bg-sky-50/75 px-3.5 py-2.5 text-xs text-[#0F172A]">
                <Lock className="h-4 w-4 shrink-0 text-[#0284C7]" />
                <span>
                  {pending2Fa.method === 'totp'
                    ? 'Enter the 6-digit code from your authenticator app.'
                    : 'Enter your Admin Security PIN to complete sign in.'}
                </span>
              </div>
              <div>
                <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                  {pending2Fa.method === 'totp' ? 'Authenticator Code (6 digits)' : 'Admin Security PIN'}
                </label>
                <input
                  type={pending2Fa.method === 'totp' ? 'text' : 'password'}
                  inputMode={pending2Fa.method === 'totp' ? 'numeric' : 'text'}
                  required
                  autoFocus
                  autoComplete="one-time-code"
                  value={twoFaCode}
                  onChange={(e) => setTwoFaCode(e.target.value)}
                  placeholder={pending2Fa.method === 'totp' ? '000000' : 'Enter Security PIN'}
                  className="crystal-input w-full rounded-xl px-3.5 py-2.5 text-center font-mono text-base tracking-[0.25em]"
                />
              </div>
              <button
                type="button"
                onClick={() => {
                  setPending2Fa(null);
                  setTwoFaCode('');
                  setError('');
                  void refreshChallenge();
                }}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[#475569] hover:text-[#0284C7]"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back to password sign in
              </button>
            </div>
          ) : (
            <>
              {mode === 'admin' || isSetup ? (
                <>
                  <div>
                    <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                      Admin Email
                    </label>
                    <input
                      type="email"
                      required
                      autoComplete="email"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="admin@example.com"
                      className="crystal-input w-full rounded-xl px-3.5 py-2.5 text-sm"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                      Password
                    </label>
                    <input
                      type="password"
                      required
                      minLength={isSetup ? 8 : 1}
                      autoComplete={isSetup ? 'new-password' : 'current-password'}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={isSetup ? 'Create password (min 8 chars)' : 'Enter password'}
                      className="crystal-input w-full rounded-xl px-3.5 py-2.5 text-sm"
                    />
                  </div>
                </>
              ) : (
                <>
                  <div>
                    <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                      V-Name
                    </label>
                    <input
                      type="text"
                      required
                      autoComplete="username"
                      value={vname}
                      onChange={(e) => setVname(e.target.value)}
                      placeholder="Enter your V-Name"
                      className="crystal-input w-full rounded-xl px-3.5 py-2.5 font-mono text-sm"
                    />
                  </div>
                  <div>
                    <label className="mb-1.5 block text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                      V-Code
                    </label>
                    <input
                      type="password"
                      required
                      autoComplete="off"
                      value={vcode}
                      onChange={(e) => setVcode(e.target.value)}
                      placeholder="Enter your access V-Code"
                      className="crystal-input w-full rounded-xl px-3.5 py-2.5 font-mono text-sm"
                    />
                  </div>
                </>
              )}

              {/* Pre-Login Human Verification (Turnstile or Single-Use Server Challenge) */}
              {usingTurnstile ? (
                <div className="flex justify-center pt-1">
                  <div ref={turnstileRef} />
                </div>
              ) : challenge ? (
                <div className="rounded-xl border border-slate-200/85 bg-slate-50/85 px-3.5 py-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wide text-[#475569]">
                      Human Check: <span className="font-mono text-[#0284C7]">{challenge.prompt}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => void refreshChallenge()}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-[#64748B] hover:text-[#0284C7]"
                      title="New security challenge"
                    >
                      <RefreshCw className="h-3 w-3" />
                      New
                    </button>
                  </div>
                  <input
                    type="text"
                    inputMode="numeric"
                    required
                    autoComplete="off"
                    value={challengeAnswer}
                    onChange={(e) => setChallengeAnswer(e.target.value)}
                    placeholder="Enter result"
                    className="crystal-input mt-2 w-full rounded-lg px-3 py-1.5 font-mono text-xs"
                  />
                </div>
              ) : null}

              {/* Remember Session Toggle */}
              <label className="flex cursor-pointer items-center gap-2.5 text-xs text-[#475569] hover:text-[#0F172A] select-none">
                <input
                  type="checkbox"
                  checked={remember}
                  onChange={(e) => setRemember(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 bg-white accent-[#0284C7]"
                />
                Remember session on this device (30 days)
              </label>
            </>
          )}

          {error && (
            <div
              className={`flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs ${
                isBanNotice
                  ? 'border-rose-300 bg-rose-50 text-rose-800'
                  : 'border-rose-200 bg-rose-50 text-rose-700'
              }`}
            >
              <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-600" />
              <span>{error}</span>
            </div>
          )}

          <CrystalGlassButton
            type="submit"
            variant="primary"
            disabled={loading || isLocked || (usingTurnstile && !turnstileToken && !pending2Fa)}
            className="w-full py-3 text-sm"
          >
            {isLocked
              ? `Wait (${remainingSec}s)`
              : loading
                ? pending2Fa
                  ? 'Verifying...'
                  : 'Signing in...'
                : pending2Fa
                  ? 'Verify & Sign In'
                  : isSetup
                    ? 'Create Admin Account'
                    : mode === 'vcode'
                      ? 'Sign In with V-Code'
                      : 'Sign In'}
          </CrystalGlassButton>
        </form>

        <p className="mt-4 text-center text-[11px] font-medium text-[#64748B]">
          Protected session • Rate-limited • Attempts are logged
        </p>
      </div>
    </div>
  );
}
