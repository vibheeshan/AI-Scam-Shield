import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut, type User } from 'firebase/auth';
import { auth, googleAuthProvider } from '../lib/firebase';
import { fetchAuthSessionApi, fetchHealthApi } from '../services/apiClient';
import {
  ensureUserDocuments,
  readDemoSettings,
  saveUserSettings,
  writeDemoSettings,
} from '../services/firestoreService';
import type { UserSettingsData } from '../types/scam';

interface AuthContextValue {
  user: User | null;
  authReady: boolean;
  signingIn: boolean;
  authError: string | null;
  settings: UserSettingsData;
  isDeveloper?: boolean;
  demoModeAvailable?: boolean;
  isDemoSession?: boolean;
  signInWithGoogle: () => Promise<void>;
  enterDemoSession?: () => void;
  logout: () => Promise<void>;
  getIdToken: () => Promise<string>;
  updateSettings: (next: Omit<UserSettingsData, 'userId' | 'updatedAt'>) => Promise<void>;
}

const DEFAULT_SETTINGS: UserSettingsData = {
  userId: '',
  preferredLanguage: 'en',
  region: 'IN',
  dataRetentionDays: 90,
  autoRedactSensitive: true,
  externalReputationEnabled: true,
};

const DEMO_USER = {
  uid: 'demo_evaluator',
  displayName: 'Demo Evaluator (Offline)',
  email: 'demo@aiscamshield.local',
  emailVerified: true,
  photoURL: null,
} as unknown as User;

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [signingIn, setSigningIn] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [settings, setSettings] = useState<UserSettingsData>(DEFAULT_SETTINGS);
  const [isDeveloper, setIsDeveloper] = useState(false);
  const [demoModeAvailable, setDemoModeAvailable] = useState<boolean>(
    import.meta.env.VITE_DEMO_MODE === 'true'
  );
  const [isDemoSession, setIsDemoSession] = useState(false);

  const syncDeveloperRole = useCallback(async (token: string) => {
    try {
      const session = await fetchAuthSessionApi(token);
      setIsDeveloper(Boolean(session.isDeveloper));
    } catch {
      setIsDeveloper(false);
    }
  }, []);

  useEffect(() => {
    fetchHealthApi()
      .then((health) => {
        if (health.demoMode) setDemoModeAvailable(true);
      })
      .catch(() => {});

    const unsub = onAuthStateChanged(auth, async (firebaseUser) => {
      if (firebaseUser) {
        setIsDemoSession(false);
        setUser(firebaseUser);
        try {
          const [loaded, token] = await Promise.all([
            ensureUserDocuments({
              uid: firebaseUser.uid,
              displayName: firebaseUser.displayName || firebaseUser.email?.split('@')[0] || 'Security Analyst',
              email: firebaseUser.email || 'user@example.com',
              photoURL: firebaseUser.photoURL,
            }),
            firebaseUser.getIdToken(),
          ]);
          setSettings(loaded);
          await syncDeveloperRole(token);
          setAuthError(null);
        } catch (err) {
          console.error('Failed to sync user profile:', err);
          setIsDeveloper(false);
        }
      } else {
        setUser((prev) => (prev?.uid === DEMO_USER.uid ? prev : null));
        if (!isDemoSession) {
          setSettings(DEFAULT_SETTINGS);
          setIsDeveloper(false);
        }
      }
      setAuthReady(true);
    });
    return unsub;
  }, [isDemoSession, syncDeveloperRole]);

  const signInWithGoogle = useCallback(async () => {
    setSigningIn(true);
    setAuthError(null);
    try {
      await signInWithPopup(auth, googleAuthProvider);
      setIsDemoSession(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Google Sign-In failed.';
      setAuthError(msg);
    } finally {
      setSigningIn(false);
    }
  }, []);

  const enterDemoSession = useCallback(() => {
    if (!demoModeAvailable) return;
    setIsDemoSession(true);
    setUser(DEMO_USER);
    setSettings(readDemoSettings());
    setAuthError(null);
    setAuthReady(true);
    void syncDeveloperRole('demo-offline-token');
  }, [demoModeAvailable, syncDeveloperRole]);

  const logout = useCallback(async () => {
    if (isDemoSession) {
      setIsDemoSession(false);
      setUser(null);
      setSettings(DEFAULT_SETTINGS);
      setIsDeveloper(false);
      return;
    }
    setIsDeveloper(false);
    await signOut(auth);
  }, [isDemoSession]);

  const getIdToken = useCallback(async () => {
    if (isDemoSession && demoModeAvailable) {
      return 'demo-offline-token';
    }
    if (!auth.currentUser) {
      throw new Error('Please sign in with Google to run security scans.');
    }
    return auth.currentUser.getIdToken();
  }, [demoModeAvailable, isDemoSession]);

  const updateSettings = useCallback(
    async (next: Omit<UserSettingsData, 'userId' | 'updatedAt'>) => {
      if (isDemoSession) {
        const updated = { userId: DEMO_USER.uid, ...next };
        writeDemoSettings(updated);
        setSettings(updated);
        return;
      }
      if (!auth.currentUser) {
        setSettings((prev) => ({ ...prev, ...next }));
        return;
      }
      await saveUserSettings(auth.currentUser.uid, next);
      setSettings({ userId: auth.currentUser.uid, ...next });
    },
    [isDemoSession]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        authReady,
        signingIn,
        authError,
        settings,
        isDeveloper,
        demoModeAvailable,
        isDemoSession,
        signInWithGoogle,
        enterDemoSession,
        logout,
        getIdToken,
        updateSettings,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}

