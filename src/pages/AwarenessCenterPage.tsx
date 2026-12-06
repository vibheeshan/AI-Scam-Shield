import { useState } from 'react';
import { BookOpen, CheckCircle2, HelpCircle, PlayCircle, RotateCcw, ShieldCheck, XCircle } from 'lucide-react';

const AWARENESS_TOPICS = [
  {
    id: 'phishing',
    title: 'Phishing & Lookalike Domains',
    summary: 'Attackers register lookalike domains (e.g., paypa1-verify.xyz) and mimic bank or tax alerts to steal passwords.',
    redFlags: [
      'Urgent threats of account freeze within 2–24 hours',
      'Misspelled domains, extra hyphens, or high-abuse TLDs (.xyz, .top, .click)',
      'Login links inside SMS or unsolicited emails instead of official apps',
    ],
    defense: 'Always open your banking app or type the official domain manually instead of tapping message links.',
  },
  {
    id: 'jobs',
    title: 'Fake Job & Internship Offers',
    summary: 'Scammers target students and job seekers with high daily payouts or big-tech offers that demand upfront fees.',
    redFlags: [
      'Recruiters using @gmail.com or Telegram-only interviews',
      'Requests for "refundable laptop deposit", "training kit fee", or "document verification charges"',
      'Unrealistic salaries for simple tasks like liking videos or rating products',
    ],
    defense: 'Legitimate employers never ask candidates to pay money before receiving an offer or onboarding.',
  },
  {
    id: 'upi',
    title: 'Payment & Reverse-UPI Scams',
    summary: 'Fraudsters send payment-collect requests or QR codes claiming you must enter your UPI PIN to receive a refund or buyer advance.',
    redFlags: [
      'Buyer asks you to scan a QR code to "receive" money',
      'Instructions to enter your UPI PIN for cashback or prize claims',
      'Fake payment screenshots without verifying your actual bank balance',
    ],
    defense: 'You NEVER need to enter your UPI PIN or scan a QR code to receive funds—PIN entry only debits money.',
  },
  {
    id: 'otp',
    title: 'OTP & Remote Access Hijacking',
    summary: 'Callers posing as courier agents, bank officials, or tech support trick victims into sharing OTPs or installing AnyDesk.',
    redFlags: [
      'Courier delivery cancellation requiring a 6-digit OTP',
      'Requests to install AnyDesk, TeamViewer, or QuickSupport',
      'Call forwarding codes (*401* or *21*) disguised as parcel updates',
    ],
    defense: 'Never read OTPs aloud to anyone and never install remote-control apps requested by an inbound caller.',
  },
  {
    id: 'impersonation',
    title: 'Digital Arrest & Authority Impersonation',
    summary: 'Scammers impersonate Customs, CBI, TRAI, or Police over video calls claiming a parcel or Aadhaar is tied to crime.',
    redFlags: [
      'Threatening immediate arrest unless a "verification transfer" is paid',
      'Forbidding you from hanging up or speaking to family',
      'Fake police station backdrops or forged court notices on WhatsApp',
    ],
    defense: 'Indian law enforcement never conducts "digital arrests" or collects bail/clearance fees via UPI or video call.',
  },
  {
    id: 'shopping',
    title: 'Online Shopping & Reward Fraud',
    summary: 'Clone storefronts advertise flagship phones or branded goods at 90% off with prepaid-only checkout.',
    redFlags: [
      'Extreme discounts with countdown timers and no Cash-on-Delivery',
      'Newly created social media ads linking to unverified domains',
      'Fake lottery/KBC prizes requiring GST or processing charges upfront',
    ],
    defense: 'Verify seller reviews independently and avoid prepaid orders on unfamiliar single-page stores.',
  },
];

const QUIZ_QUESTIONS = [
  {
    question: 'An OLX buyer sends a QR code and says: "Scan this and enter your UPI PIN to receive Rs 10,000." What is happening?',
    options: [
      'Standard UPI verification required for amounts above Rs 5,000',
      'A reverse-UPI scam that will debit Rs 10,000 from your account',
      'An encrypted bank escrow hold',
    ],
    correctIndex: 1,
    explanation: 'Entering a UPI PIN ALWAYS authorizes an outgoing debit. Receiving money never requires scanning a QR code or entering a PIN.',
  },
  {
    question: 'You receive an email from "hr.google.india@gmail.com" offering a paid internship if you pay Rs 1,800 for a verification kit. What is the strongest red flag?',
    options: [
      'Both the @gmail.com sender address and upfront fee demand',
      'The internship is remote',
      'The email mentions an offer letter',
    ],
    correctIndex: 0,
    explanation: 'Major companies send recruiting emails from their verified corporate domain and never charge applicants onboarding or laptop fees.',
  },
  {
    question: 'Which URL is most likely a brand lookalike phishing site?',
    options: [
      'https://www.onlinesbi.sbi/',
      'http://sbi-kyc-update-alert.xyz/login',
      'https://www.rbi.org.in/',
    ],
    correctIndex: 1,
    explanation: 'It uses unencrypted HTTP, embeds the bank name inside a hyphenated lookalike host, and uses a high-abuse .xyz extension.',
  },
  {
    question: 'A courier caller asks you to share a 6-digit OTP to cancel a package you never ordered. What should you do?',
    options: [
      'Share the OTP quickly so the package is returned',
      'Refuse to share the OTP and disconnect the call',
      'Forward the SMS to their WhatsApp number',
    ],
    correctIndex: 1,
    explanation: 'That OTP can authorize a bank transaction, SIM swap, or WhatsApp account takeover. Never share OTPs with callers.',
  },
];

interface SimulatorScenario {
  id: string;
  title: string;
  channel: string;
  incomingPrompt: string;
  choices: Array<{
    label: string;
    isSafe: boolean;
    consequence: string;
    takeaway: string;
  }>;
}

const SIMULATOR_SCENARIOS: SimulatorScenario[] = [
  {
    id: 'sim_upi_qr',
    title: 'Scenario 1: Marketplace Buyer Sends QR Code',
    channel: 'WhatsApp / Classifieds Chat',
    incomingPrompt:
      'Buyer says: "I am in the army and paying your Rs 12,000 advance right now. Scan this QR code in Google Pay and enter your PIN to accept the payment."',
    choices: [
      {
        label: 'Scan the QR code and enter PIN to check if money arrives',
        isSafe: false,
        consequence: 'Risk Triggered: Scanning a UPI payment QR and entering your PIN immediately debits Rs 12,000 from your bank account.',
        takeaway: 'Never scan a QR code or enter a UPI PIN when someone claims to send you money.',
      },
      {
        label: 'Refuse QR scanning; insist on plain UPI ID or cash handover and report buyer',
        isSafe: true,
        consequence: 'Safe Outcome: You avoided a classic reverse-UPI collect trap and preserved your bank balance.',
        takeaway: 'Receiving money only requires sharing your public UPI ID—never PIN confirmation.',
      },
    ],
  },
  {
    id: 'sim_digital_arrest',
    title: 'Scenario 2: Fake TRAI / Customs "Digital Arrest" Call',
    channel: 'Voice + Skype Video Call',
    incomingPrompt:
      'Caller claims: "Your Aadhaar-linked parcel has illegal drugs. Stay on video call—do not tell your family—and transfer Rs 50,000 to RBI escrow to clear your warrant."',
    choices: [
      {
        label: 'Stay on the call and transfer money to avoid immediate police arrest',
        isSafe: false,
        consequence: 'Risk Triggered: Victims lose savings to impersonated RBI escrow mule accounts under artificial panic.',
        takeaway: 'Indian Police, CBI, and Customs never conduct "digital arrests" or demand money transfers over video calls.',
      },
      {
        label: 'Hang up immediately, verify with family, and report caller on 1930 / Chakshu',
        isSafe: true,
        consequence: 'Safe Outcome: Hanging up breaks psychological coercion and lets you verify safely.',
        takeaway: 'Legitimate agencies issue physical legal summonses, never Skype arrest demands.',
      },
    ],
  },
  {
    id: 'sim_ceo_giftcard',
    title: 'Scenario 3: Urgent Executive Gift-Card Email',
    channel: 'Email (ceo.office.urgent@gmail.com)',
    incomingPrompt:
      'Email reads: "In a confidential board meeting. Buy 5 Apple Gift Cards (Rs 5,000 each) and email the codes in 15 mins. Do not call me."',
    choices: [
      {
        label: 'Buy the gift cards right away to help the executive',
        isSafe: false,
        consequence: 'Risk Triggered: Gift card codes are untraceable once redeemed; attackers spoof executive names via free Gmail accounts.',
        takeaway: 'Always inspect the full sender address and verify unusual financial requests via an internal callback.',
      },
      {
        label: 'Verify via official company directory phone/Slack and ignore the Gmail request',
        isSafe: true,
        consequence: 'Safe Outcome: Out-of-band verification immediately exposes Business Email Compromise.',
        takeaway: 'Urgency plus secrecy ("do not call me") + gift cards is a textbook BEC signature.',
      },
    ],
  },
  {
    id: 'sim_task_job',
    title: 'Scenario 4: Telegram Prepaid Task Investment',
    channel: 'Telegram Group',
    incomingPrompt:
      'Mentor writes: "Great job earning Rs 300 liking YouTube videos! Now deposit Rs 5,000 into our VIP Merchant Task to unlock Rs 8,500 payout."',
    choices: [
      {
        label: 'Deposit Rs 5,000 since the earlier Rs 300 payout actually worked',
        isSafe: false,
        consequence: 'Risk Triggered: Initial small payouts are bait; larger prepaid "VIP tasks" trap victims into escalating top-up losses.',
        takeaway: 'Real employment pays salaries—it never asks workers to deposit capital to unlock earnings.',
      },
      {
        label: 'Stop engaging, freeze further payments, and scan chat links in AI Scam Shield',
        isSafe: true,
        consequence: 'Safe Outcome: Recognizing the sunk-cost prepaid task escalation stops financial damage early.',
        takeaway: 'Exit immediately whenever a side-gig asks you to recharge or pay a VIP deposit.',
      },
    ],
  },
];

export function AwarenessCenterPage() {
  const [activeTab, setActiveTab] = useState<'topics' | 'simulator'>('topics');
  const [selectedTopicId, setSelectedTopicId] = useState(AWARENESS_TOPICS[0].id);
  const [answers, setAnswers] = useState<Record<number, number>>({});
  const [submittedQuiz, setSubmittedQuiz] = useState(false);

  const [simChoices, setSimChoices] = useState<Record<string, number>>({});

  const activeTopic = AWARENESS_TOPICS.find((t) => t.id === selectedTopicId) || AWARENESS_TOPICS[0];
  const score = QUIZ_QUESTIONS.reduce(
    (acc, q, idx) => (answers[idx] === q.correctIndex ? acc + 1 : acc),
    0
  );

  const simAnsweredCount = Object.keys(simChoices).length;
  const simSafeCount = SIMULATOR_SCENARIOS.reduce((acc, scen) => {
    const pickedIdx = simChoices[scen.id];
    if (typeof pickedIdx === 'number' && scen.choices[pickedIdx]?.isSafe) return acc + 1;
    return acc;
  }, 0);

  return (
    <div className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl sm:text-3xl font-bold text-slate-100">
            Scam Awareness Center
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Learn how modern digital scams operate, test your recognition quiz score, and practice branching real-world scenarios.
          </p>
        </div>

        <div
          role="tablist"
          aria-label="Awareness learning modes"
          className="inline-flex items-center p-1 bg-[#0B1222] border border-slate-800 rounded-lg self-start"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'topics'}
            onClick={() => setActiveTab('topics')}
            className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              activeTab === 'topics'
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            Topics & Quiz
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'simulator'}
            onClick={() => setActiveTab('simulator')}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              activeTab === 'simulator'
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'text-slate-400 hover:text-slate-100'
            }`}
          >
            <PlayCircle className="w-3.5 h-3.5" />
            Interactive Simulator
          </button>
        </div>
      </div>

      {activeTab === 'topics' ? (
        <>
          {/* Topic Explorer */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-4 space-y-2">
              {AWARENESS_TOPICS.map((topic) => (
                <button
                  key={topic.id}
                  type="button"
                  onClick={() => setSelectedTopicId(topic.id)}
                  className={`w-full text-left px-4 py-3 rounded-xl border text-sm font-medium transition-colors cursor-pointer ${
                    topic.id === selectedTopicId
                      ? 'bg-cyan-500/12 border-cyan-500/40 text-cyan-300'
                      : 'bg-[#0B1222] border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  {topic.title}
                </button>
              ))}
            </div>

            <div className="lg:col-span-8 bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-5">
              <div className="flex items-center gap-2.5 text-cyan-400">
                <BookOpen className="w-5 h-5" />
                <h2 className="text-xl font-semibold text-slate-100">{activeTopic.title}</h2>
              </div>
              <p className="text-sm text-slate-300 leading-relaxed">{activeTopic.summary}</p>

              <div className="border-t border-slate-800/80 pt-4 space-y-2.5">
                <div className="text-xs font-semibold text-red-400">Warning Indicators</div>
                <ul className="space-y-2 text-sm text-slate-300">
                  {activeTopic.redFlags.map((flag, i) => (
                    <li key={i} className="flex items-start gap-2.5">
                      <span className="text-red-400 font-mono text-xs mt-1">0{i + 1}.</span>
                      <span>{flag}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="border-t border-slate-800/80 pt-4 space-y-1.5">
                <div className="text-xs font-semibold text-emerald-400">Safe Verification Rule</div>
                <p className="text-sm text-slate-200 leading-relaxed">{activeTopic.defense}</p>
              </div>
            </div>
          </div>

          {/* Interactive Quiz */}
          <div className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-6">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800/80 pb-4">
              <div className="flex items-center gap-2.5">
                <HelpCircle className="w-5 h-5 text-cyan-400" />
                <h2 className="text-lg font-semibold text-slate-100">
                  Scam Recognition Readiness Quiz
                </h2>
              </div>
              {submittedQuiz && (
                <div className="text-sm font-mono font-semibold text-cyan-400">
                  Score: {score} / {QUIZ_QUESTIONS.length}
                </div>
              )}
            </div>

            <div className="space-y-6">
              {QUIZ_QUESTIONS.map((q, qIdx) => {
                const chosen = answers[qIdx];
                return (
                  <div key={qIdx} className="space-y-3 border-b border-slate-800/60 pb-5 last:border-b-0 last:pb-0">
                    <div className="text-sm font-medium text-slate-100">
                      {qIdx + 1}. {q.question}
                    </div>
                    <div className="grid grid-cols-1 gap-2">
                      {q.options.map((opt, optIdx) => {
                        const isSelected = chosen === optIdx;
                        const isCorrect = optIdx === q.correctIndex;
                        let style = 'bg-[#070C18] border-slate-800 text-slate-300 hover:border-slate-700';
                        if (submittedQuiz) {
                          if (isCorrect) style = 'bg-emerald-950/30 border-emerald-500/50 text-emerald-200';
                          else if (isSelected && !isCorrect) style = 'bg-red-950/30 border-red-500/50 text-red-200';
                        } else if (isSelected) {
                          style = 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200';
                        }

                        return (
                          <button
                            key={optIdx}
                            type="button"
                            disabled={submittedQuiz}
                            onClick={() => setAnswers((prev) => ({ ...prev, [qIdx]: optIdx }))}
                            className={`text-left px-4 py-2.5 rounded-lg border text-xs transition-colors flex items-center justify-between gap-3 cursor-pointer ${style}`}
                          >
                            <span>{opt}</span>
                            {submittedQuiz && isCorrect && <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />}
                            {submittedQuiz && isSelected && !isCorrect && <XCircle className="w-4 h-4 text-red-400 shrink-0" />}
                          </button>
                        );
                      })}
                    </div>
                    {submittedQuiz && (
                      <div className="text-xs text-slate-400 bg-[#070C18] rounded-lg px-3.5 py-2.5">
                        {q.explanation}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            <div className="flex items-center gap-3 pt-2">
              {!submittedQuiz ? (
                <button
                  type="button"
                  disabled={Object.keys(answers).length < QUIZ_QUESTIONS.length}
                  onClick={() => setSubmittedQuiz(true)}
                  className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition-colors cursor-pointer"
                >
                  Submit Answers
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setAnswers({});
                    setSubmittedQuiz(false);
                  }}
                  className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg border border-slate-700 hover:border-slate-600 text-slate-200 text-sm transition-colors cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Retake Quiz
                </button>
              )}
            </div>
          </div>
        </>
      ) : (
        /* Interactive Scam Simulator (Feature 15) */
        <div className="space-y-6">
          <div className="bg-[#0B1222] border border-cyan-500/30 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <ShieldCheck className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-slate-100">
                  Interactive Scam Decision Simulator
                </h2>
                <p className="text-xs text-slate-400">
                  Practice responding safely to real-world social engineering traps without risking personal data or funds.
                </p>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <span className="text-xs font-mono text-cyan-300">
                Safe Decisions: {simSafeCount} / {SIMULATOR_SCENARIOS.length} ({simAnsweredCount} completed)
              </span>
              {simAnsweredCount > 0 && (
                <button
                  type="button"
                  onClick={() => setSimChoices({})}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 hover:border-slate-600 text-xs text-slate-200 cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                  Reset
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {SIMULATOR_SCENARIOS.map((scen) => {
              const chosenIdx = simChoices[scen.id];
              const chosenObj = typeof chosenIdx === 'number' ? scen.choices[chosenIdx] : null;
              return (
                <div
                  key={scen.id}
                  className="bg-[#0B1222] border border-slate-800 rounded-xl p-6 space-y-4 flex flex-col justify-between"
                >
                  <div className="space-y-3">
                    <div>
                      <div className="text-[11px] font-mono text-cyan-400 uppercase">{scen.channel}</div>
                      <h3 className="text-base font-semibold text-slate-100 mt-0.5">{scen.title}</h3>
                    </div>

                    <div className="bg-[#070C18] border border-slate-800 rounded-lg p-3.5 text-xs text-slate-200 leading-relaxed">
                      {scen.incomingPrompt}
                    </div>

                    <div className="space-y-2">
                      {scen.choices.map((choice, idx) => {
                        const isPicked = chosenIdx === idx;
                        let cls = 'bg-[#070C18] border-slate-800 text-slate-300 hover:border-cyan-500/40';
                        if (isPicked) {
                          cls = choice.isSafe
                            ? 'bg-emerald-950/30 border-emerald-500/50 text-emerald-200'
                            : 'bg-red-950/30 border-red-500/50 text-red-200';
                        }
                        return (
                          <button
                            key={idx}
                            type="button"
                            onClick={() =>
                              setSimChoices((prev) => ({ ...prev, [scen.id]: idx }))
                            }
                            className={`w-full text-left px-3.5 py-2.5 rounded-lg border text-xs transition-colors cursor-pointer flex items-center justify-between gap-2 ${cls}`}
                          >
                            <span>{choice.label}</span>
                            {isPicked &&
                              (choice.isSafe ? (
                                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                              ) : (
                                <XCircle className="w-4 h-4 text-red-400 shrink-0" />
                              ))}
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {chosenObj && (
                    <div
                      className={`rounded-lg border p-3.5 text-xs space-y-1.5 ${
                        chosenObj.isSafe
                          ? 'bg-emerald-950/20 border-emerald-500/40 text-emerald-200'
                          : 'bg-red-950/20 border-red-500/40 text-red-200'
                      }`}
                    >
                      <div className="font-semibold">{chosenObj.consequence}</div>
                      <div className="text-slate-300">{chosenObj.takeaway}</div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
