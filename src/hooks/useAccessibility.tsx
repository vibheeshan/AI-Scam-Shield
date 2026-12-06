import {
  createContext,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';

interface AccessibilitySettings {
  largeText: boolean;
  highContrast: boolean;
  simplifiedMode: boolean;
}

interface AccessibilityContextValue {
  a11y: AccessibilitySettings;
  setLargeText: (value: boolean) => void;
  setHighContrast: (value: boolean) => void;
  setSimplifiedMode: (value: boolean) => void;
}

const STORAGE_KEY = 'ai-scam-shield-accessibility';

const AccessibilityContext = createContext<AccessibilityContextValue | null>(null);

function readStoredSettings(): AccessibilitySettings {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) {
      return { ...{ largeText: false, highContrast: false, simplifiedMode: false }, ...JSON.parse(stored) };
    }
  } catch {
    // Use defaults if browser storage is unavailable or contains invalid data.
  }
  return { largeText: false, highContrast: false, simplifiedMode: false };
}

export function AccessibilityProvider({ children }: { children: ReactNode }) {
  const [a11y, setA11y] = useState<AccessibilitySettings>(readStoredSettings);

  useEffect(() => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(a11y));
    document.documentElement.classList.toggle('a11y-large-text', a11y.largeText);
    document.documentElement.classList.toggle('a11y-high-contrast', a11y.highContrast);
  }, [a11y]);

  const value: AccessibilityContextValue = {
    a11y,
    setLargeText: (largeText) => setA11y((current) => ({ ...current, largeText })),
    setHighContrast: (highContrast) => setA11y((current) => ({ ...current, highContrast })),
    setSimplifiedMode: (simplifiedMode) => setA11y((current) => ({ ...current, simplifiedMode })),
  };

  return (
    <AccessibilityContext.Provider value={value}>
      {children}
    </AccessibilityContext.Provider>
  );
}

export function useAccessibility(): AccessibilityContextValue {
  const context = useContext(AccessibilityContext);
  if (!context) {
    throw new Error('useAccessibility must be used within AccessibilityProvider');
  }
  return context;
}
