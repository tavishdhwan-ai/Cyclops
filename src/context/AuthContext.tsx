'use client';

import React, { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react';
import { useRouter } from 'next/navigation';
import { createClient, isSupabaseConfigured } from '../lib/supabase/client';
import { validateEmail, formatAuthError } from '../lib/authUtils';
import { normalizePhoneNumber } from '../lib/phoneUtils';

export interface UserProfile {
  displayName: string;
  fullName?: string;
  username?: string;
  country?: string;
  profilePictureUrl?: string;
  dateOfBirth?: string;
  preferredLanguage?: string;
  timeZone?: string;
  goal: 'personal' | 'family' | 'learning' | '';
  concerns: string[];
  experience: 'beginner' | 'intermediate' | 'advanced' | '';
  onboardingCompleted: boolean;
  securityTier?: number;
}

export interface AuthUser {
  id: string;
  email: string;
  phoneNumber?: string;
  displayName?: string;
  fullName?: string;
  username?: string;
  avatarUrl?: string;
  securityTier?: number;
  onboardingCompleted?: boolean;
}

export type SessionStatus = 'loading' | 'authenticated' | 'unauthenticated' | 'unavailable';

interface AuthContextType {
  user: AuthUser | null;
  profile: UserProfile;
  isLoading: boolean;
  sessionStatus: SessionStatus;
  isConfigured: boolean;
  isSigningOut: boolean;
  sessionToken: string | null;
  restoreSession: () => Promise<void>;
  startSentinelAuth: (
    email: string,
    phoneNumber: string
  ) => Promise<{ success: boolean; transactionId?: string; error?: string }>;
  confirmEmailGate: (
    transactionId: string
  ) => Promise<{ success: boolean; error?: string }>;
  completeSession: (
    transactionId: string,
    isPush?: boolean
  ) => Promise<{ success: boolean; user?: AuthUser; onboardingCompleted?: boolean; error?: string }>;
  signOut: () => Promise<void>;
  updateProfile: (updates: Partial<UserProfile>) => Promise<{ success: boolean; error?: string }>;
  deleteAccount: () => Promise<{ success: boolean; error?: string }>;
  refreshProfile: () => Promise<void>;
}

const defaultProfile: UserProfile = {
  displayName: '',
  fullName: '',
  username: '',
  country: '',
  profilePictureUrl: '',
  dateOfBirth: '',
  preferredLanguage: 'en',
  timeZone: 'UTC',
  goal: '',
  concerns: [],
  experience: '',
  onboardingCompleted: false,
  securityTier: 2,
};

const AuthContext = createContext<AuthContextType | undefined>(undefined);

const LOCAL_STORAGE_PROFILE_KEY = 'sentinel_user_profile';
const LOCAL_STORAGE_USER_KEY = 'sentinel_auth_user';
const LOCAL_STORAGE_TOKEN_KEY = 'sentinel_session_token';

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const router = useRouter();
  const configured = isSupabaseConfigured();

  const [sessionToken, setSessionToken] = useState<string | null>(() => {
    if (typeof window !== 'undefined') {
      try {
        return localStorage.getItem(LOCAL_STORAGE_TOKEN_KEY);
      } catch { }
    }
    return null;
  });

  const [user, setUser] = useState<AuthUser | null>(() => {
    if (typeof window !== 'undefined') {
      try {
        const saved = localStorage.getItem(LOCAL_STORAGE_USER_KEY);
        if (saved) return JSON.parse(saved);
      } catch { }
    }
    return null;
  });

  const [profile, setProfile] = useState<UserProfile>(() => {
    if (typeof window !== 'undefined') {
      try {
        const saved = localStorage.getItem(LOCAL_STORAGE_PROFILE_KEY);
        if (saved) return JSON.parse(saved);
      } catch { }
    }
    return defaultProfile;
  });

  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [sessionStatus, setSessionStatus] = useState<SessionStatus>('loading');
  const [isSigningOut, setIsSigningOut] = useState<boolean>(false);
  const completingPromiseRef = useRef<Promise<{ success: boolean; user?: AuthUser; onboardingCompleted?: boolean; error?: string }> | null>(null);
  const restorePromiseRef = useRef<Promise<void> | null>(null);
  const restoreRetryCountRef = useRef<number>(0);

  const clearLocalSessionState = useCallback(() => {
    try {
      localStorage.removeItem(LOCAL_STORAGE_USER_KEY);
      localStorage.removeItem(LOCAL_STORAGE_PROFILE_KEY);
      localStorage.removeItem(LOCAL_STORAGE_TOKEN_KEY);
    } catch { }
    setSessionToken(null);
    setUser(null);
    setProfile(defaultProfile);
  }, []);

  // Authoritatively validate and restore the two-channel Cyclops session from FastAPI via HttpOnly cookie.
  // Deduplicates concurrent callers and never clears user state on 503/network outages.
  const restoreSession = useCallback(async () => {
    if (restorePromiseRef.current) {
      return restorePromiseRef.current;
    }

    const promise = (async () => {
      setIsLoading(true);
      try {
        const res = await fetch('/api/auth/session', {
          method: 'GET',
          credentials: 'include',
          cache: 'no-store',
          signal: AbortSignal.timeout(25000),
        });

        if (res.ok) {
          const data = await res.json();
          if (data?.authenticated && data?.user) {
            const authUser: AuthUser = {
              id: data.user.id,
              email: data.user.email || '',
              phoneNumber: data.user.phoneNumber || '',
              displayName: data.user.displayName || '',
              fullName: data.user.fullName || '',
              username: data.user.username || '',
              avatarUrl: data.user.avatarUrl || undefined,
              securityTier: data.user.securityTier || 2,
              onboardingCompleted: Boolean(data.user.onboardingCompleted),
            };
            setUser(authUser);
            try {
              localStorage.setItem(LOCAL_STORAGE_USER_KEY, JSON.stringify(authUser));
            } catch { }

            if (data.profile) {
              const fullProfile: UserProfile = {
                displayName: data.profile.displayName || authUser.displayName || '',
                fullName: data.profile.fullName || '',
                username: data.profile.username || '',
                country: data.profile.country || '',
                profilePictureUrl: data.profile.profilePictureUrl || authUser.avatarUrl || '',
                dateOfBirth: data.profile.dateOfBirth || '',
                preferredLanguage: data.profile.preferredLanguage || 'en',
                timeZone: data.profile.timeZone || 'UTC',
                goal: data.profile.goal || '',
                concerns: data.profile.concerns || [],
                experience: data.profile.experience || '',
                onboardingCompleted: Boolean(data.profile.onboardingCompleted ?? authUser.onboardingCompleted),
                securityTier: 2,
              };
              setProfile(fullProfile);
              try {
                localStorage.setItem(LOCAL_STORAGE_PROFILE_KEY, JSON.stringify(fullProfile));
              } catch { }
            }
            restoreRetryCountRef.current = 0;
            setSessionStatus('authenticated');
            return;
          }
        }

        if (res.status === 401 || res.status === 403) {
          restoreRetryCountRef.current = 0;
          clearLocalSessionState();
          setSessionStatus('unauthenticated');
          return;
        }

        // Transient 5xx / 503 (e.g. Render cold start or keep-alive reset):
        // Preserve existing user/profile state and HttpOnly cookie, and retry once automatically.
        console.warn(`[Sentinel Auth] Session verification temporarily unavailable (HTTP ${res.status}); preserving local session state.`);
        setSessionStatus('unavailable');
        if (restoreRetryCountRef.current < 1) {
          restoreRetryCountRef.current += 1;
          setTimeout(() => {
            restoreSession();
          }, 800);
        }
      } catch (err) {
        console.warn('[Sentinel Auth] Could not reach session endpoint; preserving local state:', err);
        setSessionStatus('unavailable');
        if (restoreRetryCountRef.current < 1) {
          restoreRetryCountRef.current += 1;
          setTimeout(() => {
            restoreSession();
          }, 800);
        }
      } finally {
        setIsLoading(false);
        restorePromiseRef.current = null;
      }
    })();

    restorePromiseRef.current = promise;
    return promise;
  }, [clearLocalSessionState]);

  useEffect(() => {
    restoreSession();
  }, [restoreSession]);

  // Step 1: Start Sentinel Two-Channel Authentication (Concurrent Backend + Supabase)
  const startSentinelAuth = useCallback(
    async (
      email: string,
      phoneNumber: string
    ): Promise<{ success: boolean; transactionId?: string; error?: string }> => {
      const startTime = performance.now();
      const emailVal = validateEmail(email);
      if (!emailVal.isValid) {
        return { success: false, error: emailVal.error };
      }

      const phoneVal = normalizePhoneNumber(phoneNumber);
      if (!phoneVal.isValid) {
        return { success: false, error: phoneVal.error };
      }

      try {
        // Pre-generate cryptographically random transaction ID client-side
        // so backend transaction creation and Supabase OTP dispatch run concurrently
        const randomBytes = new Uint8Array(16);
        if (typeof window !== 'undefined' && window.crypto) {
          window.crypto.getRandomValues(randomBytes);
        } else {
          for (let i = 0; i < 16; i++) randomBytes[i] = Math.floor(Math.random() * 256);
        }
        const preGeneratedTxId =
          'tx_' + Array.from(randomBytes, (b) => b.toString(16).padStart(2, '0')).join('');

        // 1. Backend transaction creation promise
        const backendPromise = fetch('/api/auth/start', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            email: emailVal.normalized,
            phoneNumber: phoneVal.normalized,
            transactionId: preGeneratedTxId,
          }),
        });

        // 2. Supabase OTP dispatch promise (runs concurrently with backend)
        const supabase = createClient();
        const origin = typeof window !== 'undefined' ? window.location.origin : '';
        const callbackUrl = `${origin}/auth/callback?tx=${preGeneratedTxId}`;

        const supabasePromise =
          supabase && configured
            ? supabase.auth.signInWithOtp({
              email: emailVal.normalized,
              options: {
                emailRedirectTo: callbackUrl,
                shouldCreateUser: true,
              },
            })
            : Promise.resolve({ data: null, error: null });

        // Await both operations concurrently
        const [res, supabaseResult] = await Promise.all([backendPromise, supabasePromise]);

        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          const errorMsg =
            errData.detail ||
            errData.message ||
            errData.error ||
            `Failed to start authentication transaction (HTTP ${res.status}).`;
          return {
            success: false,
            error: typeof errorMsg === 'string' ? errorMsg : 'Failed to start authentication transaction.',
          };
        }

        if (supabaseResult?.error) {
          return { success: false, error: formatAuthError(supabaseResult.error) };
        }

        const data = await res.json().catch(() => ({}));
        const finalTxId = data.transactionId || preGeneratedTxId;
        const totalDuration = performance.now() - startTime;
        console.info(
          `[Sentinel Performance] startSentinelAuth completed in ${totalDuration.toFixed(1)}ms (backend: ${data.durationMs ?? 'n/a'}ms)`
        );

        return { success: true, transactionId: finalTxId };
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Network error initiating authentication.';
        return { success: false, error: msg };
      }
    },
    [configured]
  );

  // Step 2: Confirm Email Gate 1
  const confirmEmailGate = useCallback(
    async (transactionId: string): Promise<{ success: boolean; error?: string }> => {
      try {
        const res = await fetch('/api/auth/confirm-email', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ transactionId, email: user?.email || '' }),
        });

        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          const errorMsg =
            errData.detail ||
            errData.message ||
            errData.error ||
            'Failed to confirm email gate.';
          return {
            success: false,
            error: typeof errorMsg === 'string' ? errorMsg : 'Failed to confirm email gate.',
          };
        }

        return { success: true };
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : 'Error confirming email gate.';
        return { success: false, error: msg };
      }
    },
    [user]
  );

  // Step 3: Complete Computer Session (revalidates both gates on server)
  const completeSession = useCallback(
    async (
      transactionId: string,
      isPush: boolean = false
    ): Promise<{ success: boolean; user?: AuthUser; onboardingCompleted?: boolean; error?: string }> => {
      if (completingPromiseRef.current) {
        return completingPromiseRef.current;
      }

      const promise = (async () => {
        try {
          const endpoint = isPush ? '/api/auth/push-login/complete' : '/api/auth/complete';
          const res = await fetch(endpoint, {
            method: 'POST',
            credentials: 'include',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ transactionId }),
            cache: 'no-store',
          });

          if (!res.ok) {
            const errData = await res.json().catch(() => ({}));
            const errorMsg =
              errData.detail ||
              errData.message ||
              errData.error ||
              'Server-side session authorization failed.';
            return {
              success: false,
              error: typeof errorMsg === 'string' ? errorMsg : 'Server-side session authorization failed.',
            };
          }

          const data = await res.json();
          const token = data.sessionToken;
          if (token) {
            setSessionToken(token);
            try {
              localStorage.setItem(LOCAL_STORAGE_TOKEN_KEY, token);
            } catch { }
          }

          const onboardingCompleted = Boolean(
            data.onboardingCompleted ?? data.user?.onboardingCompleted ?? false
          );

          const authUser: AuthUser = {
            id: data.user.id,
            email: data.user.email,
            phoneNumber: data.user.phoneNumber,
            displayName: data.user.displayName,
            fullName: data.user.fullName,
            username: data.user.username,
            avatarUrl: data.user.avatarUrl,
            securityTier: data.user.securityTier || 2,
            onboardingCompleted,
          };

          setUser(authUser);
          setSessionStatus('authenticated');
          setIsLoading(false);
          try {
            localStorage.setItem(LOCAL_STORAGE_USER_KEY, JSON.stringify(authUser));
          } catch { }

          // Fetch fresh profile from backend (non-fatal if transient delay occurs)
          try {
            const profHeaders: Record<string, string> = {};
            if (token) profHeaders['Authorization'] = `Bearer ${token}`;
            const profRes = await fetch('/api/user/profile', {
              headers: profHeaders,
              credentials: 'include',
              cache: 'no-store',
            });
            if (profRes.ok) {
              const profData = await profRes.json();
              const fullProfile: UserProfile = {
                displayName: profData.displayName || authUser.displayName || '',
                fullName: profData.fullName || '',
                username: profData.username || '',
                country: profData.country || '',
                profilePictureUrl: profData.profilePictureUrl || authUser.avatarUrl || '',
                dateOfBirth: profData.dateOfBirth || '',
                preferredLanguage: profData.preferredLanguage || 'en',
                timeZone: profData.timeZone || 'UTC',
                goal: profData.goal || '',
                concerns: profData.concerns || [],
                experience: profData.experience || '',
                onboardingCompleted: Boolean(profData.onboardingCompleted ?? onboardingCompleted),
                securityTier: 2,
              };
              setProfile(fullProfile);
              try {
                localStorage.setItem(LOCAL_STORAGE_PROFILE_KEY, JSON.stringify(fullProfile));
              } catch { }
            }
          } catch (e) {
            console.warn('Could not load profile from backend:', e);
          }

          return { success: true, user: authUser, onboardingCompleted };
        } catch (err: unknown) {
          const msg = err instanceof Error ? err.message : 'Failed to finalize authenticated session.';
          return { success: false, error: msg };
        } finally {
          completingPromiseRef.current = null;
        }
      })();

      completingPromiseRef.current = promise;
      return promise;
    },
    []
  );

  // Refresh profile from backend
  const refreshProfile = useCallback(async () => {
    try {
      const token =
        sessionToken ||
        (typeof window !== 'undefined' ? localStorage.getItem(LOCAL_STORAGE_TOKEN_KEY) : null);
      const headers: Record<string, string> = {};
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
      const res = await fetch('/api/user/profile', {
        headers,
        credentials: 'include',
        cache: 'no-store',
      });
      if (res.status === 401) {
        clearLocalSessionState();
        setSessionStatus('unauthenticated');
        return;
      }
      if (res.ok) {
        const profData = await res.json();
        const fullProfile: UserProfile = {
          displayName: profData.displayName || '',
          fullName: profData.fullName || '',
          username: profData.username || '',
          country: profData.country || '',
          profilePictureUrl: profData.profilePictureUrl || '',
          dateOfBirth: profData.dateOfBirth || '',
          preferredLanguage: profData.preferredLanguage || 'en',
          timeZone: profData.timeZone || 'UTC',
          goal: profData.goal || '',
          concerns: profData.concerns || [],
          experience: profData.experience || '',
          onboardingCompleted: Boolean(profData.onboardingCompleted),
          securityTier: 2,
        };
        setProfile(fullProfile);
        try {
          localStorage.setItem(LOCAL_STORAGE_PROFILE_KEY, JSON.stringify(fullProfile));
        } catch { }
      }
    } catch { }
  }, [sessionToken, clearLocalSessionState]);

  // Update profile preferences
  const updateProfile = useCallback(
    async (updates: Partial<UserProfile>): Promise<{ success: boolean; error?: string }> => {
      const updated: UserProfile = { ...profile, ...updates };
      setProfile(updated);

      try {
        localStorage.setItem(LOCAL_STORAGE_PROFILE_KEY, JSON.stringify(updated));
      } catch { }

      const supabase = createClient();
      if (supabase && configured && user) {
        try {
          await supabase.auth.updateUser({
            data: {
              cyclops_profile: updated,
              display_name: updated.displayName || user.displayName,
            },
          });
        } catch (e) {
          console.warn('Could not sync profile to Supabase user metadata:', e);
        }
      }

      try {
        const token =
          sessionToken ||
          (typeof window !== 'undefined' ? localStorage.getItem(LOCAL_STORAGE_TOKEN_KEY) : null);
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (token) {
          headers['Authorization'] = `Bearer ${token}`;
        }
        const res = await fetch('/api/user/profile', {
          method: 'POST',
          headers,
          credentials: 'include',
          body: JSON.stringify({ userId: user?.id, ...updated }),
        });
        if (!res.ok) {
          if (res.status === 401) {
            clearLocalSessionState();
            setSessionStatus('unauthenticated');
          }
          const errData = await res.json().catch(() => ({}));
          const errMsg = errData.detail || errData.message || 'Failed to save profile changes.';
          return { success: false, error: errMsg };
        }
        const resData = await res.json();
        const savedProfile = resData.profile || updated;
        const finalProfile: UserProfile = { ...updated, ...savedProfile };
        setProfile(finalProfile);
        try {
          localStorage.setItem(LOCAL_STORAGE_PROFILE_KEY, JSON.stringify(finalProfile));
        } catch { }

        if (user) {
          const updatedUser: AuthUser = {
            ...user,
            displayName: finalProfile.displayName || user.displayName,
            avatarUrl: finalProfile.profilePictureUrl || user.avatarUrl,
            fullName: finalProfile.fullName || user.fullName,
            username: finalProfile.username || user.username,
            onboardingCompleted: finalProfile.onboardingCompleted,
          };
          setUser(updatedUser);
          try {
            localStorage.setItem(LOCAL_STORAGE_USER_KEY, JSON.stringify(updatedUser));
          } catch { }
        }
      } catch (e) {
        console.warn('Could not save profile to backend:', e);
      }

      return { success: true };
    },
    [profile, configured, user, sessionToken]
  );

  // Sign out cleanly with concurrent backend session revocation and Supabase signout
  const signOut = useCallback(async () => {
    setIsSigningOut(true);
    const startTime = performance.now();

    try {
      const currentToken =
        sessionToken ||
        (typeof window !== 'undefined' ? localStorage.getItem(LOCAL_STORAGE_TOKEN_KEY) : null);

      // 1. Backend session revocation with 3500ms timeout controller
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 3500);

      const logoutHeaders: Record<string, string> = {};
      if (currentToken) {
        logoutHeaders['Authorization'] = `Bearer ${currentToken}`;
      }

      const backendLogoutPromise = fetch('/api/auth/logout', {
        method: 'POST',
        headers: logoutHeaders,
        signal: controller.signal,
      })
        .catch((err) => {
          console.warn('[Sentinel Auth] Backend logout call notice:', err?.name === 'AbortError' ? 'timeout' : err);
          return null;
        })
        .finally(() => clearTimeout(timeoutId));

      // 2. Supabase signout promise (concurrent)
      const supabase = createClient();
      const supabaseLogoutPromise =
        supabase && configured
          ? supabase.auth.signOut().catch((err) => {
            console.warn('[Sentinel Auth] Supabase sign out notice:', err);
            return null;
          })
          : Promise.resolve(null);

      // Wait for both concurrently (neither blocks the other)
      await Promise.allSettled([backendLogoutPromise, supabaseLogoutPromise]);
    } catch (err) {
      console.warn('[Sentinel Auth] Sign out coordination notice:', err);
    } finally {
      // 3. Clear local storage and cookie unconditionally
      try {
        localStorage.removeItem(LOCAL_STORAGE_USER_KEY);
        localStorage.removeItem(LOCAL_STORAGE_PROFILE_KEY);
        localStorage.removeItem(LOCAL_STORAGE_TOKEN_KEY);
        document.cookie =
          'sentinel_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0; SameSite=Lax;';
      } catch { }

      // 4. Reset in-memory state
      clearLocalSessionState();
      setSessionStatus('unauthenticated');
      setIsSigningOut(false);

      const duration = performance.now() - startTime;
      console.info(`[Sentinel Performance] signOut completed in ${duration.toFixed(1)}ms`);

      router.replace('/login');
    }
  }, [configured, router, sessionToken]);

  // Account deletion
  const deleteAccount = useCallback(async (): Promise<{ success: boolean; error?: string }> => {
    if (!user) return { success: false, error: 'No active session' };

    try {
      const token =
        sessionToken ||
        (typeof window !== 'undefined' ? localStorage.getItem(LOCAL_STORAGE_TOKEN_KEY) : null);
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }
      await fetch('/api/user/account', {
        method: 'DELETE',
        headers,
        body: JSON.stringify({ userId: user.id }),
      });
    } catch (e) {
      console.warn('Backend account deletion error:', e);
    }

    await signOut();
    return { success: true };
  }, [user, signOut, sessionToken]);

  return (
    <AuthContext.Provider
      value={{
        user,
        profile,
        isLoading,
        sessionStatus,
        isConfigured: configured,
        isSigningOut,
        sessionToken,
        restoreSession,
        startSentinelAuth,
        confirmEmailGate,
        completeSession,
        signOut,
        updateProfile,
        deleteAccount,
        refreshProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = (): AuthContextType => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
