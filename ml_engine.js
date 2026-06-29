// PhishGuard Mobile - JavaScript Feature Extractor
// This perfectly mirrors the python extract_features logic from ml_engine.py

const SCRIPT_RANGES = {
  Tamil: [0x0b80, 0x0bff],
  Telugu: [0x0c00, 0x0c7f],
  Kannada: [0x0c80, 0x0cff],
  Malayalam: [0x0d00, 0x0d7f],
  Hindi: [0x0900, 0x097f],
};

const PHISHING_KEYWORDS = {
  English: [
    'otp', 'pin', 'password', 'account', 'blocked', 'suspended', 'verify',
    'click', 'link', 'urgent', 'immediately', 'expire', 'win', 'prize',
    'lottery', 'free', 'claim', 'kyc', 'update', 'hack', 'unauthorized',
    'freeze', 'debit', 'credit card', 'atm', 'cvv', 'netbanking', 'reward',
    'cashback', 'gift', 'congratulations', 'lucky', 'selected', 'bank',
    'refund', 'tax', 'income', 'irs', 'government', 'police', 'arrest'
  ],
  Tamil: [
    'otp', 'pin', 'கணக்கு', 'தடுக்கப்பட்டு', 'சரிபார்க்க', 'இணைப்பு',
    'உடனடியாக', 'காலாவதி', 'பரிசு', 'லாட்டரி', 'இலவச', 'வெற்றி',
    'வங்கி', 'கடவுச்சொல்', 'ஏடிஎம்', 'நெட்பேங்கிங்', 'மோசடி',
    'தொகை', 'அவசர', 'சேமிப்பு', 'திருட்டு'
  ],
  Hindi: [
    'otp', 'पिन', 'खाता', 'ब्लॉक', 'सत्यापित', 'लिंक', 'तुरंत',
    'समाप्त', 'जीत', 'पुरस्कार', 'लॉटरी', 'मुफ्त', 'दावा', 'केवाईसी',
    'अपडेट', 'हैक', 'फ्रीज', 'डेबिट', 'क्रेडिट', 'एटीएम', 'बैंक',
    'पासवर्ड', 'नेटबैंकिंग', 'गिफ्ट', 'बधाई', 'चुना', 'सरकार',
    'आधार', 'पैन', 'टैक्स'
  ],
  Hinglish: [
    'otp', 'pin', 'account', 'block', 'verify', 'link', 'abhi', 'expire',
    'prize', 'lottery', 'free', 'bank', 'password', 'netbanking', 'fraud',
    'aadhar', 'kyc', 'urgent', 'click', 'win', 'gift', 'lucky'
  ]
};

const URGENCY_PATTERNS = [
  /\b(urgent|immediately|now|abhi|tatkaal|turant|udanadi|vegam)\b/i,
  /\b(24 hours?|48 hours?|expire|expiry|deadline|last chance)\b/i,
  /(!!!|!!|\?\?\?)/i,
  /\b(act now|do not delay|don.?t wait|final notice)\b/i,
];

const SUSPICIOUS_URL_PATTERNS = [
  /https?:\/\/[^\s]*(\.tk|\.ml|\.ga|\.cf|\.gq|\.xyz|\.top|\.click|\.link)/i,
  /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i,
  /https?:\/\/[^\s]*-(verify|update|secure|login|kyc|otp)[^\s]*/i,
  /bit\.ly|tinyurl|t\.co\/[A-Za-z]{6,}/i,
  /https?:\/\/[a-z0-9\-]{2,8}\.(tk|ml|ga|cf|gq)/i,
];

const SENSITIVE_DATA_REQUESTS = [
  /\b(send|share|enter|type|provide|give).{0,30}(otp|pin|password|cvv|card number)\b/i,
  /\b(otp|pin|password).{0,20}(send|share|enter|type|provide|give)\b/i,
  /\b(bank|account).{0,20}(detail|number|info)\b/i,
  /\b(aadhar|aadhaar|pan card|passport).{0,20}(number|detail)\b/i,
];

const IMPERSONATION_PATTERNS = [
  /\b(sbi|hdfc|icici|axis|kotak|punjab national|canara|union bank)\b/i,
  /\b(paytm|phonepe|gpay|google pay|bhim|upi)\b/i,
  /\b(uidai|aadhar|income tax|gst|epfo|lic|irctc)\b/i,
  /\b(police|cbi|ed|itat|court|magistrate|government of india)\b/i,
  /\b(rbi|sebi|insurance|nabard)\b/i,
];

export function detectLanguage(text) {
  const counts = {};
  for (let i = 0; i < text.length; i++) {
    const cp = text.charCodeAt(i);
    for (const [lang, [lo, hi]] of Object.entries(SCRIPT_RANGES)) {
      if (cp >= lo && cp <= hi) {
        counts[lang] = (counts[lang] || 0) + 1;
      }
    }
  }

  if (Object.keys(counts).length === 0) {
    const hinglishWords = ['hai', 'hain', 'karo', 'mera', 'tera', 'aap', 'nahi', 'abhi', 'kyc', 'aadhar'];
    const lower = text.toLowerCase();
    if (hinglishWords.some(w => lower.includes(w))) {
      return 'Hinglish';
    }
    return 'English';
  }

  return Object.keys(counts).reduce((a, b) => counts[a] > counts[b] ? a : b);
}

export function extractFeatures(text) {
  const language = detectLanguage(text);
  const lower = text.toLowerCase();
  const words = lower.split(/\s+/).filter(w => w.length > 0);
  
  const word_count = Math.max(words.length, 1);
  const char_count = text.length;

  let upperCount = 0;
  let digitCount = 0;
  let specialCount = 0;

  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c >= 'A' && c <= 'Z') upperCount++;
    if (c >= '0' && c <= '9') digitCount++;
    if (!/[a-zA-Z0-9\s]/.test(c)) specialCount++;
  }

  const caps_ratio = upperCount / Math.max(char_count, 1);
  const digit_ratio = digitCount / Math.max(char_count, 1);
  const special_char_ratio = specialCount / Math.max(char_count, 1);

  const urlMatches = lower.match(/https?:\/\/\S+|www\.\S+/g) || [];
  const has_url = urlMatches.length > 0 ? 1.0 : 0.0;
  const url_count = urlMatches.length;
  
  const suspicious_url = SUSPICIOUS_URL_PATTERNS.some(p => p.test(lower)) ? 1.0 : 0.0;

  let keywords = PHISHING_KEYWORDS[language] || PHISHING_KEYWORDS['English'];
  const allKeywords = new Set([...keywords, ...PHISHING_KEYWORDS['English']]);
  let kw_hits = 0;
  allKeywords.forEach(kw => {
    if (lower.includes(kw)) kw_hits++;
  });
  
  const phishing_keyword_count = kw_hits;
  const phishing_keyword_density = kw_hits / word_count;

  const urgency_score = URGENCY_PATTERNS.filter(p => p.test(lower)).length;
  const sensitive_data_request = SENSITIVE_DATA_REQUESTS.filter(p => p.test(lower)).length;
  const impersonation_score = IMPERSONATION_PATTERNS.filter(p => p.test(lower)).length;

  const exclamation_count = (text.match(/!/g) || []).length;
  const question_count = (text.match(/\?/g) || []).length;
  
  const has_phone_number = /\b[6-9]\d{9}\b|\b\d{5}\s\d{5}\b/.test(text) ? 1.0 : 0.0;
  const has_amount = /₹\s?\d+|rs\.?\s?\d+|\$\d+|\d+\s*(rupees?|lakh|crore)/.test(lower) ? 1.0 : 0.0;

  let script_count = 0;
  for (const [lang, [lo, hi]] of Object.entries(SCRIPT_RANGES)) {
    for (let i = 0; i < text.length; i++) {
      const cp = text.charCodeAt(i);
      if (cp >= lo && cp <= hi) {
        script_count++;
        break;
      }
    }
  }
  const has_latin = /[a-zA-Z]/.test(text);
  const is_multilingual = script_count > 1 ? 1.0 : 0.0;
  const script_mixing = script_count + (has_latin && script_count > 0 ? 1 : 0);

  // Return exactly 19 features scaled just like the python version
  const features = [
    Math.min(char_count / 500.0, 1.0),
    Math.min(word_count / 100.0, 1.0),
    Math.min(caps_ratio, 1.0),
    Math.min(digit_ratio, 1.0),
    Math.min(special_char_ratio, 1.0),
    has_url,
    suspicious_url,
    Math.min(url_count / 5.0, 1.0),
    Math.min(phishing_keyword_count / 20.0, 1.0),
    Math.min(phishing_keyword_density, 1.0),
    Math.min(urgency_score / 4.0, 1.0),
    Math.min(sensitive_data_request / 4.0, 1.0),
    Math.min(impersonation_score / 5.0, 1.0),
    Math.min(exclamation_count / 5.0, 1.0),
    Math.min(question_count / 3.0, 1.0),
    has_phone_number,
    has_amount,
    is_multilingual,
    Math.min(script_mixing / 3.0, 1.0),
  ];

  return new Float32Array(features);
}
