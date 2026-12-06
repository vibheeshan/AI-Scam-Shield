import { useEffect, useRef, useState } from 'react';
import { Loader2, MessageSquare, Mic, MicOff, Plus, Send, ShieldCheck, Volume2, VolumeX } from 'lucide-react';
import { AuthGateCard } from '../components/AuthGateCard';
import { useAuth } from '../hooks/useAuth';
import { sendAssistantMessageApi } from '../services/apiClient';
import {
  appendChatMessages,
  createOrLoadChatSession,
  startNewChatSession,
} from '../services/firestoreService';
import type { SupportedLanguage } from '../types/scam';

const QUICK_PROMPTS = [
  'Is an internship offer asking for a refundable laptop fee genuine?',
  'What should I do immediately if I shared my OTP or UPI PIN?',
  'How can I verify if a banking website link is real before clicking?',
  'Why do scammers tell me to scan a QR code to receive money?',
];

interface SpeechRecognitionAlternativeLike {
  transcript?: string;
}

interface SpeechRecognitionResultLike {
  0?: SpeechRecognitionAlternativeLike;
}

interface SpeechRecognitionEventLike {
  results?: ArrayLike<SpeechRecognitionResultLike>;
}

interface SpeechRecognitionLike {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((ev: SpeechRecognitionEventLike) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
}

function getSpeechRecognitionConstructor(): (new () => SpeechRecognitionLike) | null {
  if (typeof window === 'undefined') return null;
  const win = window as unknown as Record<string, unknown>;
  const ctor = win.SpeechRecognition || win.webkitSpeechRecognition;
  return typeof ctor === 'function' ? (ctor as new () => SpeechRecognitionLike) : null;
}

function mapLangToSpeechBcp47(lang: SupportedLanguage): string {
  if (lang === 'hi') return 'hi-IN';
  if (lang === 'ta') return 'ta-IN';
  return 'en-IN';
}

export function AssistantPage({
  language,
  attachedScanSummary,
  onClearAttachedScan,
}: {
  language: SupportedLanguage;
  attachedScanSummary: string | null;
  onClearAttachedScan: () => void;
}) {
  const { user, settings, getIdToken } = useAuth();
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [messages, setMessages] = useState<Array<{ id: string; role: 'user' | 'assistant'; content: string }>>([]);
  const [input, setInput] = useState('');
  const [loadingSession, setLoadingSession] = useState(true);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [listening, setListening] = useState(false);
  const [speakingMsgId, setSpeakingMsgId] = useState<string | null>(null);
  const recognitionRef = useRef<SpeechRecognitionLike | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  const SpeechRecognitionCtor = getSpeechRecognitionConstructor();
  const speechInputSupported = Boolean(SpeechRecognitionCtor);
  const speechOutputSupported = typeof window !== 'undefined' && 'speechSynthesis' in window;

  useEffect(() => {
    return () => {
      try {
        recognitionRef.current?.stop();
      } catch {
        // Ignore cleanup errors
      }
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
        window.speechSynthesis.cancel();
      }
    };
  }, []);

  useEffect(() => {
    if (!user) {
      setLoadingSession(false);
      return;
    }
    let cancelled = false;
    setLoadingSession(true);
    createOrLoadChatSession(user.uid, language)
      .then((res) => {
        if (!cancelled) {
          setSessionId(res.sessionId);
          setMessages(res.messages);
        }
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : 'Unable to load assistant history.');
      })
      .finally(() => {
        if (!cancelled) setLoadingSession(false);
      });
    return () => {
      cancelled = true;
    };
  }, [user, language]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages.length]);

  if (!user) {
    return <AuthGateCard language={language} />;
  }

  const handleToggleVoiceInput = () => {
    if (!SpeechRecognitionCtor) return;
    if (listening) {
      recognitionRef.current?.stop();
      setListening(false);
      return;
    }

    try {
      const recognition = new SpeechRecognitionCtor();
      recognition.lang = mapLangToSpeechBcp47(language);
      recognition.interimResults = false;
      recognition.maxAlternatives = 1;
      recognition.onresult = (event) => {
        const transcript = event.results?.[0]?.[0]?.transcript?.trim();
        if (transcript) {
          setInput((prev) => (prev ? `${prev} ${transcript}` : transcript));
        }
      };
      recognition.onerror = () => {
        setListening(false);
      };
      recognition.onend = () => {
        setListening(false);
      };
      recognitionRef.current = recognition;
      setListening(true);
      recognition.start();
    } catch {
      setListening(false);
    }
  };

  const handleToggleSpeakReply = (msgId: string, text: string) => {
    if (!speechOutputSupported) return;
    if (speakingMsgId === msgId) {
      window.speechSynthesis.cancel();
      setSpeakingMsgId(null);
      return;
    }
    window.speechSynthesis.cancel();
    const utterance = new SpeechSynthesisUtterance(text);
    utterance.lang = mapLangToSpeechBcp47(language);
    utterance.onend = () => setSpeakingMsgId(null);
    utterance.onerror = () => setSpeakingMsgId(null);
    setSpeakingMsgId(msgId);
    window.speechSynthesis.speak(utterance);
  };

  const handleSend = async (promptText?: string) => {
    const queryText = (promptText ?? input).trim();
    if (queryText.length < 2 || sending) return;

    setSending(true);
    setError(null);
    if (!promptText) setInput('');

    const optimisticId = `local_${Date.now()}`;
    const nextHistory = [...messages, { id: optimisticId, role: 'user' as const, content: queryText }];
    setMessages(nextHistory);

    try {
      const token = await getIdToken();
      const { reply } = await sendAssistantMessageApi(token, {
        message: queryText,
        history: messages.map(({ role, content }) => ({ role, content })).slice(-10),
        language,
        region: settings.region,
        attachedScanSummary: attachedScanSummary || undefined,
      });

      const assistantMsg = { id: `local_a_${Date.now()}`, role: 'assistant' as const, content: reply };
      setMessages([...nextHistory, assistantMsg]);

      if (sessionId) {
        await appendChatMessages(user.uid, sessionId, queryText, reply, language);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assistant request failed.');
    } finally {
      setSending(false);
    }
  };

  const handleNewSession = async () => {
    if (!user) return;
    try {
      const newId = await startNewChatSession(user.uid, language);
      setSessionId(newId);
      setMessages([]);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start new session.');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
            AI Safety Assistant
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Ask prevention, verification, and incident-recovery questions in English, Hindi, or Tamil via text or voice.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleNewSession()}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg border border-slate-700 hover:border-cyan-500/50 text-xs font-medium text-slate-200 transition-colors self-start cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
          New Conversation
        </button>
      </div>

      {attachedScanSummary && (
        <div className="bg-[#0B1222] border border-cyan-500/40 rounded-xl p-4 flex items-start justify-between gap-4 text-xs">
          <div className="space-y-1">
            <div className="font-semibold text-cyan-400">Attached Scan Context</div>
            <div className="text-slate-300">{attachedScanSummary}</div>
          </div>
          <button
            type="button"
            onClick={onClearAttachedScan}
            className="text-slate-400 hover:text-slate-100 shrink-0 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      <div className="bg-[#0B1222] border border-slate-800 rounded-xl flex flex-col h-[560px]">
        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {loadingSession ? (
            <div className="h-full flex items-center justify-center text-xs text-slate-400">
              <Loader2 className="w-4 h-4 animate-spin mr-2" />
              Loading conversation...
            </div>
          ) : messages.length === 0 ? (
            <div className="space-y-6 py-4">
              <div className="flex items-start gap-3">
                <ShieldCheck className="w-6 h-6 text-cyan-400 shrink-0 mt-0.5" />
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-slate-100">
                    Digital Safety & Recovery Guidance
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed max-w-2xl">
                    Paste any questionable situation or ask what to do if you clicked a link, shared an OTP, or sent a UPI payment. Quoted scam text is treated strictly as untrusted data.
                  </p>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {QUICK_PROMPTS.map((q) => (
                  <button
                    key={q}
                    type="button"
                    onClick={() => void handleSend(q)}
                    className="text-left p-3.5 rounded-lg bg-[#070C18] border border-slate-800 hover:border-cyan-500/40 text-xs text-slate-300 hover:text-cyan-200 transition-colors cursor-pointer"
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-[85%] rounded-xl px-4 py-3 text-sm leading-relaxed whitespace-pre-wrap ${
                    msg.role === 'user'
                      ? 'bg-cyan-500/15 border border-cyan-500/30 text-slate-100'
                      : 'bg-[#070C18] border border-slate-800 text-slate-200'
                  }`}
                >
                  <div className="text-xs font-medium text-slate-400 mb-1 flex items-center justify-between gap-3">
                    <span className="flex items-center gap-1.5">
                      {msg.role === 'assistant' && <MessageSquare className="w-3 h-3 text-cyan-400" />}
                      {msg.role === 'user' ? 'You' : 'AI Scam Shield Assistant'}
                    </span>
                    {msg.role === 'assistant' && speechOutputSupported && (
                      <button
                        type="button"
                        onClick={() => handleToggleSpeakReply(msg.id, msg.content)}
                        aria-label={speakingMsgId === msg.id ? 'Stop voice playback' : 'Listen to assistant response'}
                        className="inline-flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                      >
                        {speakingMsgId === msg.id ? (
                          <>
                            <VolumeX className="w-3.5 h-3.5" />
                            Stop
                          </>
                        ) : (
                          <>
                            <Volume2 className="w-3.5 h-3.5" />
                            Listen
                          </>
                        )}
                      </button>
                    )}
                  </div>
                  {msg.content}
                </div>
              </div>
            ))
          )}
          <div ref={bottomRef} />
        </div>

        {error && (
          <div className="mx-6 mb-2 text-xs text-red-300 bg-red-950/30 border border-red-500/40 rounded-lg px-3 py-2">
            {error}
          </div>
        )}

        <div className="px-4 pt-2 flex items-center justify-between text-[11px] text-slate-500 border-t border-slate-800/80">
          <span>
            {speechInputSupported
              ? `Voice dictation ready (${mapLangToSpeechBcp47(language)})`
              : 'Voice input unavailable in this browser — type normally.'}
          </span>
          {listening && <span className="text-cyan-400 font-mono">Listening...</span>}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void handleSend();
          }}
          className="p-4 pt-2 flex items-center gap-3"
        >
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            maxLength={4000}
            placeholder="Ask how to verify an offer, message, link, or recover from a scam..."
            className="flex-1 bg-[#070C18] border border-slate-800 focus:border-cyan-500 focus:outline-none rounded-lg px-4 py-2.5 text-sm text-slate-100 placeholder:text-slate-600"
          />
          {speechInputSupported && (
            <button
              type="button"
              onClick={handleToggleVoiceInput}
              aria-label={listening ? 'Stop voice input' : 'Start voice dictation'}
              className={`inline-flex items-center gap-1.5 px-3 py-2.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer shrink-0 ${
                listening
                  ? 'bg-red-950/40 border-red-500/50 text-red-300'
                  : 'bg-[#070C18] border-slate-700 hover:border-cyan-500/50 text-slate-200'
              }`}
            >
              {listening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4 text-cyan-400" />}
              {listening ? 'Stop' : 'Speak'}
            </button>
          )}
          <button
            type="submit"
            disabled={sending || input.trim().length < 2}
            className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition-colors cursor-pointer shrink-0"
          >
            {sending ? <Loader2 className="w-4 h-4 animate-spin" /> : <Send className="w-4 h-4" />}
            Send
          </button>
        </form>
      </div>
    </div>
  );
}
