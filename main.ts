/* =========================================================
   Cyber Learning Hub — Password Strength Checker
   Vanilla TypeScript. No frameworks. No password storage.
   ========================================================= */
import "./style.css";

/* ---------- Types ---------- */
interface Analysis {
  length: number;
  unique: number;
  types: { lower: boolean; upper: boolean; number: boolean; symbol: boolean };
  typeCount: number;
  poolSize: number;
  entropyBits: number;
  findings: Finding[];
  recommendations: string[];
  level: 0 | 1 | 2 | 3 | 4 | 5;
  score: number;
  offlineSeconds: number;
  onlineSeconds: number;
}

interface Finding {
  text: string;
  sev: "good" | "warn" | "bad";
}

/* ---------- Config (easy to change) ---------- */
const GENERATOR_URL = "https://cyberlearninghub.example/password-generator.html";
const FAQS: { q: string; a: string }[] = [
  {
    q: "How does the Password Strength Checker work?",
    a: "It analyzes the password you type entirely in your browser — looking at length, character variety, entropy, common patterns, keyboard sequences, and known weak passwords. It then estimates strength and how long an attack might take. No data is sent anywhere.",
  },
  {
    q: "Does this tool store my password?",
    a: "No. The password exists only in JavaScript memory while you use the tool. It is never written to localStorage, sessionStorage, cookies, IndexedDB, the URL, or history.",
  },
  {
    q: "Is my password sent to a server?",
    a: "No. All analysis is local. There are no network requests that contain your password, no analytics, and no breach-database lookups in this version.",
  },
  {
    q: "What makes a password strong?",
    a: "Length, randomness, and uniqueness. A long random password is far stronger than a short one full of symbols. Character variety helps, but length matters most.",
  },
  {
    q: "Is estimated crack time exact?",
    a: "No. It is an approximation based on an assumed attack model. Real results depend on hardware, hashing algorithm, rate limits, and attack strategy. Treat it as a rough guide, not a guarantee.",
  },
  {
    q: "Should I use a password manager?",
    a: "Yes. A password manager creates and stores strong, unique passwords for every account, so you only need to remember one master password. It is one of the most effective security habits you can adopt.",
  },
];

/* ---------- Weak password + pattern lists ---------- */
const COMMON_PASSWORDS = new Set([
  "password", "123456", "12345678", "123456789", "12345", "1234567", "111111",
  "123123", "qwerty", "abc123", "password1", "password123", "admin", "letmein",
  "welcome", "monkey", "dragon", "login", "iloveyou", "football", "baseball",
  "sunshine", "master", "superman", "hello", "freedom", "whatever", "trustno1",
  "000000", "666666", "654321", "1234", "987654321", "1q2w3e4r", "passw0rd",
  "p@ssw0rd", "admin123", "root", "toor", "qwerty123", "qwertyuiop", "asdfgh",
  "zxcvbn", "1qaz2wsx", "qazwsx", "starwars", "princess", "flower", "password!",
]);

// keyboard rows (lowercase) for adjacency / sequence detection
const KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"];

/* ---------- DOM helpers ---------- */
const $ = <T extends HTMLElement = HTMLElement>(sel: string, root: ParentNode = document): T =>
  root.querySelector<T>(sel)!;
const $$ = <T extends HTMLElement = HTMLElement>(sel: string, root: ParentNode = document): T[] =>
  Array.from(root.querySelectorAll<T>(sel));

function setText(el: HTMLElement, text: string): void {
  el.textContent = text;
}

/* ---------- Character classification ---------- */
function classify(pw: string) {
  const types = {
    lower: /[a-z]/.test(pw),
    upper: /[A-Z]/.test(pw),
    number: /[0-9]/.test(pw),
    symbol: /[^a-zA-Z0-9]/.test(pw),
  };
  return types;
}

/* ---------- Pattern detection ---------- */
function hasSequential(pw: string, seq: string, min = 4): boolean {
  for (let i = 0; i + min <= seq.length; i++) {
    const slice = seq.slice(i, i + min);
    if (pw.toLowerCase().includes(slice)) return true;
    if (pw.toLowerCase().includes(slice.split("").reverse().join(""))) return true;
  }
  return false;
}

function hasKeyboardPattern(pw: string, min = 4): boolean {
  const lower = pw.toLowerCase();
  for (const row of KEYBOARD_ROWS) {
    for (let i = 0; i + min <= row.length; i++) {
      const slice = row.slice(i, i + min);
      if (lower.includes(slice) || lower.includes(slice.split("").reverse().join(""))) return true;
    }
  }
  return false;
}

function hasRepeated(pw: string, min = 3): boolean {
  return new RegExp(`(.)\\1{${min - 1},}`).test(pw);
}

function hasYearOnly(pw: string): boolean {
  return /^(19|20)\d{2}$/.test(pw) || /(?:19|20)\d{2}$/.test(pw) && pw.length <= 6;
}

function isCommonPassword(pw: string): boolean {
  return COMMON_PASSWORDS.has(pw.toLowerCase());
}

function isCommonWithSuffix(pw: string): boolean {
  const lower = pw.toLowerCase();
  for (const c of COMMON_PASSWORDS) {
    if (lower.startsWith(c) && lower.length > c.length && /[\d!@#$%.*?_-]{1,4}$/.test(lower.slice(c.length))) {
      return true;
    }
  }
  return false;
}

function detectObviousSubstitution(pw: string): boolean {
  // e.g. p@ssw0rd
  const subs = pw.toLowerCase().replace(/@/g, "a").replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "e").replace(/5/g, "s").replace(/7/g, "t").replace(/\$/g, "s");
  return COMMON_PASSWORDS.has(subs);
}

/* ---------- Entropy ---------- */
function calcPoolSize(types: { lower: boolean; upper: boolean; number: boolean; symbol: boolean }): number {
  let pool = 0;
  if (types.lower) pool += 26;
  if (types.upper) pool += 26;
  if (types.number) pool += 10;
  if (types.symbol) pool += 33;
  return pool;
}

function calcEntropy(length: number, poolSize: number): number {
  if (length === 0 || poolSize === 0) return 0;
  return length * Math.log2(poolSize);
}

/* ---------- Crack time ---------- */
// Offline: assume fast hash ~ 10^10 guesses/sec
// Online: assume throttled ~ 10 guesses/sec (rate limits, lockouts)
const OFFLINE_GUESSES_PER_SEC = 1e10;
const ONLINE_GUESSES_PER_SEC = 10;

function guessesForEntropy(entropyBits: number): number {
  // average guesses to find = half the keyspace
  return Math.pow(2, entropyBits) / 2;
}

function formatTime(seconds: number): string {
  if (!isFinite(seconds) || seconds <= 0) return "Instantly";
  if (seconds < 1) return "Instantly";
  if (seconds < 60) return `${Math.round(seconds)} seconds`;
  const mins = seconds / 60;
  if (mins < 60) return `${Math.round(mins)} minutes`;
  const hours = mins / 60;
  if (hours < 24) return `${Math.round(hours)} hours`;
  const days = hours / 24;
  if (days < 365) return `${Math.round(days)} days`;
  const years = days / 365.25;
  if (years < 1000) return `${Math.round(years).toLocaleString()} years`;
  const centuries = years / 100;
  if (centuries < 1e6) return `${formatBig(centuries)} centuries`;
  return `${formatBig(seconds)} seconds`;
}

function formatBig(n: number): string {
  if (!isFinite(n)) return "∞";
  if (n < 1000) return Math.round(n).toLocaleString();
  const exp = Math.floor(Math.log10(n));
  const mantissa = n / Math.pow(10, exp);
  return `${mantissa.toFixed(1)} × 10^${exp}`;
}

/* ---------- Main analysis ---------- */
function analyze(pw: string): Analysis {
  const length = pw.length;
  const types = classify(pw);
  const typeCount = [types.lower, types.upper, types.number, types.symbol].filter(Boolean).length;
  const poolSize = calcPoolSize(types);
  const unique = new Set(pw).size;
  const entropyBits = calcEntropy(length, poolSize);

  const findings: Finding[] = [];
  const recommendations: string[] = [];
  let score = 0;

  /* --- length scoring (0-40) --- */
  if (length === 0) {
    /* nothing */
  } else if (length < 8) {
    score += 4;
    findings.push({ text: "Very short password. Length is the most important factor.", sev: "bad" });
    recommendations.push("Increase password length to at least 12–16 characters.");
  } else if (length < 12) {
    score += 16;
    findings.push({ text: "Short password. Longer passwords are exponentially harder to crack.", sev: "warn" });
    recommendations.push("Increase password length to at least 12–16 characters.");
  } else if (length < 16) {
    score += 28;
    findings.push({ text: "Reasonable length.", sev: "good" });
  } else if (length < 24) {
    score += 36;
    findings.push({ text: "Good length.", sev: "good" });
  } else {
    score += 40;
    findings.push({ text: "Excellent length.", sev: "good" });
  }

  /* --- character variety (0-20) --- */
  if (typeCount === 4) {
    score += 20;
    findings.push({ text: "All four character types present (lowercase, uppercase, numbers, symbols).", sev: "good" });
  } else if (typeCount === 3) {
    score += 14;
    recommendations.push("Add another character type (e.g. symbols or uppercase) for more variety.");
  } else if (typeCount === 2) {
    score += 8;
    recommendations.push("Use a mix of uppercase, lowercase, numbers, and symbols.");
  } else if (typeCount === 1 && length > 0) {
    score += 3;
    recommendations.push("Use a mix of uppercase, lowercase, numbers, and symbols.");
  }

  /* --- uniqueness (0-10) --- */
  if (length > 0) {
    const ratio = unique / length;
    if (ratio > 0.7) score += 10;
    else if (ratio > 0.5) score += 6;
    else {
      score += 2;
      findings.push({ text: "Many repeated characters reduce effective strength.", sev: "warn" });
      recommendations.push("Avoid repeating the same characters.");
    }
  }

  /* --- entropy bonus (0-30) --- */
  if (entropyBits >= 100) score += 30;
  else if (entropyBits >= 80) score += 24;
  else if (entropyBits >= 60) score += 16;
  else if (entropyBits >= 40) score += 10;
  else if (entropyBits >= 28) score += 5;

  /* --- pattern penalties --- */
  let penalty = 0;
  if (length > 0) {
    if (isCommonPassword(pw)) {
      penalty = Math.min(penalty + 45, 60);
      findings.push({ text: "Common password detected. This can be cracked almost instantly.", sev: "bad" });
      recommendations.push("Avoid common passwords — they are the first thing attackers try.");
    } else if (isCommonWithSuffix(pw)) {
      penalty += 30;
      findings.push({ text: "Common password with predictable suffix detected.", sev: "bad" });
      recommendations.push("Adding predictable numbers or symbols does not necessarily make a password strong.");
    } else if (detectObviousSubstitution(pw)) {
      penalty += 25;
      findings.push({ text: "Obvious character substitution detected (e.g. @ for a, 0 for o).", sev: "warn" });
      recommendations.push("Avoid obvious substitutions like @ for a or 0 for o — attackers know these too.");
    }

    if (hasRepeated(pw, 4)) {
      penalty += 12;
      findings.push({ text: "Long run of repeated characters detected.", sev: "warn" });
      recommendations.push("Avoid runs of repeated characters like 'aaaa' or '1111'.");
    }

    if (hasSequential(pw, "abcdefghijklmnopqrstuvwxyz", 4)) {
      penalty += 15;
      findings.push({ text: "Sequential letters detected (e.g. abcd).", sev: "warn" });
      recommendations.push("Avoid predictable sequences like abcde or qwerty.");
    }
    if (hasSequential(pw, "0123456789", 4)) {
      penalty += 15;
      findings.push({ text: "Sequential numbers detected (e.g. 1234).", sev: "warn" });
      recommendations.push("Avoid predictable number sequences like 12345.");
    }
    if (hasKeyboardPattern(pw, 4)) {
      penalty += 15;
      findings.push({ text: "Keyboard pattern detected (e.g. qwerty, asdf).", sev: "warn" });
      recommendations.push("Avoid keyboard patterns — they are well known to attackers.");
    }
    if (hasYearOnly(pw)) {
      penalty += 10;
      findings.push({ text: "Year-only or year-ending pattern detected.", sev: "warn" });
      recommendations.push("Avoid using years as passwords or suffixes.");
    }
  }

  score = Math.max(0, Math.min(100, score - penalty));

  /* --- level --- */
  let level: 0 | 1 | 2 | 3 | 4 | 5;
  if (length === 0) level = 0;
  else if (score < 20) level = 1;
  else if (score < 40) level = 2;
  else if (score < 60) level = 3;
  else if (score < 80) level = 4;
  else level = 5;

  /* --- general recs for weak-ish passwords --- */
  if (level <= 3 && length > 0) {
    if (!recommendations.some((r) => r.toLowerCase().includes("unique"))) {
      recommendations.push("Use a unique password for every account.");
    }
    recommendations.push("Consider using a password manager to generate and store strong passwords.");
    recommendations.push("Prefer randomly generated passwords for important accounts.");
  }
  if (level >= 4 && length > 0 && findings.length === 0) {
    findings.push({ text: "No obvious weak patterns detected.", sev: "good" });
  }

  const guesses = guessesForEntropy(entropyBits);
  const offlineSeconds = guesses / OFFLINE_GUESSES_PER_SEC;
  const onlineSeconds = guesses / ONLINE_GUESSES_PER_SEC;

  return {
    length,
    unique,
    types,
    typeCount,
    poolSize,
    entropyBits,
    findings,
    recommendations,
    level,
    score,
    offlineSeconds,
    onlineSeconds,
  };
}

/* ---------- Level labels ---------- */
const LEVEL_LABELS: Record<number, string> = {
  0: "—",
  1: "Very Weak",
  2: "Weak",
  3: "Fair",
  4: "Strong",
  5: "Very Strong",
};
const ENTROPY_LABEL = (bits: number): string => {
  if (bits === 0) return "—";
  if (bits < 28) return "Very Low";
  if (bits < 40) return "Low";
  if (bits < 60) return "Moderate";
  if (bits < 80) return "High";
  if (bits < 100) return "Very High";
  return "Excellent";
};

/* ---------- Rendering ---------- */
function render(a: Analysis): void {
  // strength label + meter
  const label = $("#strength-label");
  setText(label, LEVEL_LABELS[a.level]);
  label.setAttribute("data-level", String(a.level));

  const meter = $("#strength-meter");
  meter.setAttribute("data-fill", String(a.level));
  meter.setAttribute("aria-valuenow", String(a.score));

  const meterNote = $("#meter-note");
  if (a.length === 0) {
    setText(meterNote, "Start typing to see a strength estimate.");
  } else {
    setText(meterNote, `Strength score: ${a.score}/100. ${LEVEL_LABELS[a.level]}.`);
  }

  // status (screen-reader friendly)
  const status = $("#pwcheck-status");
  if (a.length === 0) {
    setText(status, "");
  } else {
    setText(status, `Password strength: ${LEVEL_LABELS[a.level]}. ${a.findings.length} findings.`);
  }

  // metrics
  setText($("#m-length"), `${a.length} ${a.length === 1 ? "character" : "characters"}`);
  setText($("#m-unique"), String(a.unique));
  setText($("#m-types"), `${a.typeCount} / 4`);
  setText($("#m-entropy"), a.entropyBits > 0 ? `${Math.round(a.entropyBits)} bits` : "— bits");
  setText($("#m-pattern"), a.length === 0 ? "—" : a.findings.some((f) => f.sev === "bad" || f.sev === "warn") ? "Weak patterns found" : "No obvious patterns");
  setText($("#m-level"), LEVEL_LABELS[a.level]);

  // chartype chips
  const chips = $$("[data-chip]");
  for (const chip of chips) {
    const key = chip.getAttribute("data-chip") as keyof typeof a.types;
    chip.setAttribute("data-on", String(a.types[key]));
  }

  // entropy + crack time
  setText($("#entropy-value"), a.entropyBits > 0 ? `${Math.round(a.entropyBits)} bits` : "— bits");
  setText($("#entropy-sub"), a.length === 0 ? "Based on character variety and length." : `${ENTROPY_LABEL(a.entropyBits)} entropy (${ENTROPY_LABEL(a.entropyBits)}).`);
  setText($("#offline-crack"), a.length === 0 ? "—" : formatTime(a.offlineSeconds));
  setText($("#online-crack"), a.length === 0 ? "—" : formatTime(a.onlineSeconds));

  // findings
  const findingsList = $("#findings-list");
  findingsList.innerHTML = "";
  if (a.length === 0) {
    const li = document.createElement("li");
    li.className = "clh-finding-empty";
    li.textContent = "No password entered yet.";
    findingsList.appendChild(li);
  } else if (a.findings.length === 0) {
    const li = document.createElement("li");
    li.className = "clh-finding";
    li.setAttribute("data-sev", "good");
    li.textContent = "No obvious weak patterns detected.";
    findingsList.appendChild(li);
  } else {
    for (const f of a.findings) {
      const li = document.createElement("li");
      li.className = "clh-finding";
      li.setAttribute("data-sev", f.sev);
      li.textContent = f.text;
      findingsList.appendChild(li);
    }
  }

  // recommendations
  const recsList = $("#recs-list");
  recsList.innerHTML = "";
  if (a.length === 0) {
    const li = document.createElement("li");
    li.className = "clh-rec-empty";
    li.textContent = "Enter a password to get tailored recommendations.";
    recsList.appendChild(li);
  } else if (a.recommendations.length === 0) {
    const li = document.createElement("li");
    li.className = "clh-rec";
    li.textContent = "Your password looks strong. Keep it unique and stored safely in a password manager.";
    recsList.appendChild(li);
  } else {
    for (const r of a.recommendations) {
      const li = document.createElement("li");
      li.className = "clh-rec";
      li.textContent = r;
      recsList.appendChild(li);
    }
  }
}

/* ---------- Theme ---------- */
function applyTheme(theme: "dark" | "light"): void {
  const root = $("#clh-pwcheck");
  root.setAttribute("data-theme", theme);
  try {
    localStorage.setItem("clh-theme", theme);
  } catch {
    /* storage may be blocked in iframe — ignore */
  }
}

function initTheme(): void {
  let theme: "dark" | "light" = "dark";
  try {
    const saved = localStorage.getItem("clh-theme");
    if (saved === "light" || saved === "dark") theme = saved;
    else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) theme = "light";
  } catch {
    /* iframe / blocked storage */
  }
  applyTheme(theme);
}

/* ---------- FAQ accordion ---------- */
function buildFaq(): void {
  const wrap = $("#faq");
  for (const item of FAQS) {
    const div = document.createElement("div");
    div.className = "clh-faq-item";
    div.setAttribute("data-open", "false");

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "clh-faq-q";
    btn.setAttribute("aria-expanded", "false");

    const span = document.createElement("span");
    span.textContent = item.q;
    const icon = document.createElement("span");
    icon.className = "clh-faq-icon";
    icon.setAttribute("aria-hidden", "true");
    icon.textContent = "+";

    btn.append(span, icon);

    const ans = document.createElement("div");
    ans.className = "clh-faq-a";
    const p = document.createElement("p");
    p.textContent = item.a;
    ans.appendChild(p);

    btn.addEventListener("click", () => {
      const open = div.getAttribute("data-open") === "true";
      div.setAttribute("data-open", String(!open));
      btn.setAttribute("aria-expanded", String(!open));
    });

    div.append(btn, ans);
    wrap.appendChild(div);
  }
}

/* ---------- Init ---------- */
function init(): void {
  initTheme();
  buildFaq();

  const input = $("#pwcheck-input") as HTMLInputElement;
  const wrap = $(".clh-input-wrap");
  const toggleBtn = $('[data-action="toggle"]');
  const clearBtn = $('[data-action="clear"]');
  const themeToggle = $('[data-theme-toggle]');
  const genLink = $("#gen-link") as HTMLAnchorElement;

  genLink.setAttribute("href", GENERATOR_URL);

  // live analysis
  const update = () => render(analyze(input.value));
  input.addEventListener("input", update);

  // show / hide
  toggleBtn.addEventListener("click", () => {
    const visible = input.type === "text";
    input.type = visible ? "password" : "text";
    wrap.classList.toggle("is-visible", !visible);
    toggleBtn.setAttribute("aria-pressed", String(!visible));
    toggleBtn.setAttribute("aria-label", visible ? "Show password" : "Hide password");
    toggleBtn.setAttribute("title", visible ? "Show password" : "Hide password");
    input.focus();
  });

  // clear
  clearBtn.addEventListener("click", () => {
    input.value = "";
    wrap.classList.remove("is-visible");
    input.type = "password";
    toggleBtn.setAttribute("aria-pressed", "false");
    toggleBtn.setAttribute("aria-label", "Show password");
    update();
    input.focus();
  });

  // theme toggle
  themeToggle.addEventListener("click", () => {
    const current = $("#clh-pwcheck").getAttribute("data-theme") as "dark" | "light";
    applyTheme(current === "dark" ? "light" : "dark");
  });

  // initial render
  update();
  input.focus({ preventScroll: true });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", init);
} else {
  init();
}
