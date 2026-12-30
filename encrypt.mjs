#!/usr/bin/env node
import { readFile, writeFile } from "node:fs/promises";
import { webcrypto } from "node:crypto";
import readline from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";

const subtle = webcrypto.subtle;
const ITERATIONS = 600_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;

function toBase64(bytes) {
  return Buffer.from(bytes).toString("base64");
}

function escapeJsonForScript(obj) {
  return JSON.stringify(obj).replace(/</g, "\\u003c");
}

async function encryptHtml(html, password) {
  const enc = new TextEncoder();
  const salt = webcrypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const iv = webcrypto.getRandomValues(new Uint8Array(IV_BYTES));

  const keyMaterial = await subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  const key = await subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: ITERATIONS,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );

  const ciphertext = new Uint8Array(
    await subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      enc.encode(html)
    )
  );

  return {
    v: 1,
    alg: "AES-GCM",
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    salt: toBase64(salt),
    iv: toBase64(iv),
    ct: toBase64(ciphertext),
  };
}

function buildPage(payload) {
  const payloadJson = escapeJsonForScript(payload);
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta name="theme-color" content="#140e16" />
<meta name="robots" content="noindex, nofollow" />
<title>for you</title>
<meta property="og:title" content="A little something for you" />
<meta property="og:description" content="Protected page — enter the password to open." />
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Ctext y='.9em' font-size='90'%3E%E2%99%A1%3C/text%3E%3C/svg%3E" />
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Fraunces:ital,opsz,wght@0,9..144,500;0,9..144,640;1,9..144,480&family=Outfit:wght@300;400;500;600&display=swap" rel="stylesheet" />
<style>
  :root {
    --ink: #140e16;
    --wine: #7a2e40;
    --rose: #f0b3bc;
    --gold: #e7c98a;
    --gold-2: #f3e2bc;
    --cream: #fbf6ee;
    --muted: rgba(251, 246, 238, 0.68);
    --line: rgba(231, 201, 138, 0.32);
    --shadow: 0 30px 70px rgba(0, 0, 0, 0.45);
    --serif: "Fraunces", "Iowan Old Style", Palatino, Georgia, serif;
    --sans: "Outfit", "Segoe UI", sans-serif;
  }

  * { box-sizing: border-box; }
  html, body { margin: 0; height: 100%; }
  body {
    min-height: 100dvh;
    background: var(--ink);
    color: var(--cream);
    font-family: var(--sans);
    font-weight: 300;
    letter-spacing: 0.01em;
    display: grid;
    place-items: center;
    padding:
      max(20px, env(safe-area-inset-top))
      max(20px, env(safe-area-inset-right))
      max(20px, env(safe-area-inset-bottom))
      max(20px, env(safe-area-inset-left));
    overflow: hidden;
  }

  #sky {
    position: fixed;
    inset: 0;
    z-index: 0;
    width: 100%;
    height: 100%;
    display: block;
  }

  .glow {
    position: fixed;
    z-index: 0;
    width: 70vw;
    height: 70vw;
    max-width: 640px;
    max-height: 640px;
    border-radius: 50%;
    filter: blur(30px);
    pointer-events: none;
    opacity: 0.55;
  }
  .glow.a { top: -18vh; right: -12vw; background: radial-gradient(circle, rgba(122,46,64,0.85), transparent 68%); }
  .glow.b { bottom: -22vh; left: -18vw; background: radial-gradient(circle, rgba(231,201,138,0.18), transparent 70%); }

  .vignette {
    position: fixed;
    inset: 0;
    z-index: 1;
    pointer-events: none;
    background: radial-gradient(ellipse at center, transparent 40%, rgba(8, 5, 10, 0.72) 100%);
  }

  .gate {
    position: relative;
    z-index: 2;
    width: min(410px, 100%);
    padding: 36px 28px 30px;
    border-radius: 24px;
    background: rgba(24, 16, 26, 0.72);
    border: 1px solid var(--line);
    box-shadow: var(--shadow);
    backdrop-filter: blur(16px);
    -webkit-backdrop-filter: blur(16px);
    text-align: center;
  }

  .gate.shake {
    animation: shake 0.42s cubic-bezier(0.36, 0.07, 0.19, 0.97);
  }
  @keyframes shake {
    10%, 90% { transform: translateX(-2px); }
    20%, 80% { transform: translateX(4px); }
    30%, 50%, 70% { transform: translateX(-6px); }
    40%, 60% { transform: translateX(6px); }
  }

  .crest {
    width: 56px;
    height: 56px;
    margin: 0 auto 18px;
    border-radius: 50%;
    border: 1px solid var(--line);
    background: radial-gradient(circle at 35% 30%, rgba(240,179,188,0.18), rgba(122,46,64,0.28));
    display: grid;
    place-items: center;
    color: var(--gold-2);
  }

  .eyebrow {
    letter-spacing: 0.28em;
    text-transform: uppercase;
    font-size: 0.7rem;
    color: var(--gold);
    margin: 0 0 10px;
  }

  h1 {
    font-family: var(--serif);
    font-weight: 560;
    font-size: clamp(1.9rem, 6vw, 2.35rem);
    letter-spacing: -0.025em;
    line-height: 1.08;
    margin: 0;
  }

  .lede {
    color: var(--muted);
    font-size: 0.96rem;
    line-height: 1.55;
    margin: 10px 0 24px;
  }

  form { display: grid; gap: 12px; }

  .field {
    position: relative;
    display: flex;
    align-items: center;
  }

  input[type="password"],
  input[type="text"] {
    width: 100%;
    font-family: inherit;
    font-size: 1rem;
    color: var(--cream);
    background: rgba(12, 8, 14, 0.58);
    border: 1px solid rgba(231, 201, 138, 0.28);
    border-radius: 999px;
    padding: 14px 48px 14px 20px;
    outline: none;
    transition: border-color 0.2s ease, box-shadow 0.2s ease;
  }
  input::placeholder { color: rgba(251, 246, 238, 0.42); }
  input:focus {
    border-color: var(--gold);
    box-shadow: 0 0 0 3px rgba(231, 201, 138, 0.16);
  }

  .toggle {
    position: absolute;
    right: 8px;
    width: 34px;
    height: 34px;
    border: 0;
    border-radius: 50%;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    display: grid;
    place-items: center;
    padding: 0;
  }
  .toggle:hover, .toggle:focus-visible { color: var(--gold-2); outline: none; }
  .toggle:focus-visible { box-shadow: 0 0 0 2px var(--gold); }

  .btn {
    border: 0;
    border-radius: 999px;
    padding: 14px 22px;
    background: linear-gradient(180deg, #f6e6c2, #e7c98a);
    color: var(--ink);
    font-family: inherit;
    font-weight: 500;
    font-size: 1rem;
    letter-spacing: 0.01em;
    cursor: pointer;
    transition: transform 0.15s ease, opacity 0.2s ease;
  }
  .btn:hover:not(:disabled) { transform: translateY(-1px); }
  .btn:active:not(:disabled) { transform: translateY(0); }
  .btn:disabled { opacity: 0.65; cursor: progress; }
  .btn:focus-visible { outline: 2px solid var(--gold-2); outline-offset: 3px; }

  .status {
    min-height: 1.35em;
    margin: 14px 0 0;
    font-size: 0.88rem;
    color: var(--rose);
    line-height: 1.4;
  }
  .status.info { color: var(--gold-2); }

  .fine {
    margin: 18px 0 0;
    font-size: 0.76rem;
    color: rgba(251, 246, 238, 0.38);
    letter-spacing: 0.02em;
  }

  @media (prefers-reduced-motion: reduce) {
    .gate.shake { animation: none; }
    input, .btn { transition: none; }
  }
</style>
</head>
<body>
<canvas id="sky" aria-hidden="true"></canvas>
<div class="glow a"></div>
<div class="glow b"></div>
<div class="vignette"></div>

<main class="gate" id="gate" aria-labelledby="gate-title">
  <div class="crest" aria-hidden="true">
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round">
      <rect x="4" y="11" width="16" height="10" rx="2.5"></rect>
      <path d="M8 11V7a4 4 0 0 1 8 0v4"></path>
    </svg>
  </div>
  <p class="eyebrow">Private page</p>
  <h1 id="gate-title">Just for you</h1>
  <p class="lede">Enter the password to unlock what’s inside.</p>

  <form id="unlock-form" novalidate>
    <div class="field">
      <input
        id="password"
        name="password"
        type="password"
        placeholder="Password"
        autocomplete="current-password"
        aria-label="Password"
        required
        autofocus
      />
      <button class="toggle" id="toggle-pw" type="button" aria-label="Show password" aria-pressed="false">
        <svg id="eye-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">
          <path d="M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7Z"></path>
          <circle cx="12" cy="12" r="3"></circle>
        </svg>
      </button>
    </div>
    <button class="btn" id="unlock-btn" type="submit">Unlock</button>
  </form>

  <p class="status" id="status" role="status" aria-live="polite"></p>
  <p class="fine">Protected with AES-256-GCM encryption</p>
</main>

<script type="application/json" id="encrypted-payload">${payloadJson}</script>
<script>
(() => {
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const canvas = document.getElementById("sky");
  const ctx = canvas.getContext("2d");
  const stars = Array.from({ length: 90 }, () => ({
    x: Math.random(),
    y: Math.random(),
    r: Math.random() * 1.4 + 0.3,
    p: Math.random() * Math.PI * 2,
  }));
  let rafId = null;
  let stopped = false;

  function paintSky(t) {
    if (stopped) return;
    const w = (canvas.width = window.innerWidth);
    const h = (canvas.height = window.innerHeight);
    const g = ctx.createLinearGradient(0, 0, 0, h);
    g.addColorStop(0, "#1b1220");
    g.addColorStop(1, "#09070c");
    ctx.fillStyle = g;
    ctx.fillRect(0, 0, w, h);
    for (const s of stars) {
      const tw = 0.45 + Math.sin(t / 700 + s.p) * 0.35;
      ctx.fillStyle = "rgba(255, 244, 226, " + tw + ")";
      ctx.beginPath();
      ctx.arc(s.x * w, s.y * h, s.r, 0, Math.PI * 2);
      ctx.fill();
    }
    if (!reduce) rafId = requestAnimationFrame(paintSky);
  }
  paintSky(0);

  const form = document.getElementById("unlock-form");
  const gate = document.getElementById("gate");
  const pwInput = document.getElementById("password");
  const toggleBtn = document.getElementById("toggle-pw");
  const eyeIcon = document.getElementById("eye-icon");
  const unlockBtn = document.getElementById("unlock-btn");
  const statusEl = document.getElementById("status");
  const payload = JSON.parse(document.getElementById("encrypted-payload").textContent);

  toggleBtn.addEventListener("click", () => {
    const showing = pwInput.type === "text";
    pwInput.type = showing ? "password" : "text";
    toggleBtn.setAttribute("aria-pressed", String(!showing));
    toggleBtn.setAttribute("aria-label", showing ? "Show password" : "Hide password");
    eyeIcon.innerHTML = showing
      ? '<path d="M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7Z"></path><circle cx="12" cy="12" r="3"></circle>'
      : '<path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c6.2 0 10 7 10 7a17.6 17.6 0 0 1-2.16 3.19"></path><path d="M6.61 6.61A17.7 17.7 0 0 0 2 12s3.8 7 10 7a9.74 9.74 0 0 0 5.39-1.61"></path><path d="M2 2l20 20"></path>';
    pwInput.focus();
  });

  function fromBase64(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function showError(msg) {
    statusEl.className = "status";
    statusEl.textContent = msg;
    gate.classList.remove("shake");
    void gate.offsetWidth;
    gate.classList.add("shake");
  }

  async function decryptContent(password) {
    const subtle = window.crypto && window.crypto.subtle;
    if (!subtle) {
      throw new Error("NO_CRYPTO");
    }
    const enc = new TextEncoder();
    const salt = fromBase64(payload.salt);
    const iv = fromBase64(payload.iv);
    const ct = fromBase64(payload.ct);

    const keyMaterial = await subtle.importKey(
      "raw",
      enc.encode(password),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    const key = await subtle.deriveKey(
      {
        name: "PBKDF2",
        salt,
        iterations: payload.iterations,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plainBytes = await subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      ct
    );
    return new TextDecoder().decode(plainBytes);
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const password = pwInput.value;
    if (!password) {
      showError("Please enter the password.");
      pwInput.focus();
      return;
    }

    unlockBtn.disabled = true;
    pwInput.disabled = true;
    statusEl.className = "status info";
    statusEl.textContent = "Unlocking…";

    try {
      const html = await decryptContent(password);
      stopped = true;
      if (rafId !== null) cancelAnimationFrame(rafId);
      document.open();
      document.write(html);
      document.close();
    } catch (err) {
      unlockBtn.disabled = false;
      pwInput.disabled = false;
      if (err && err.message === "NO_CRYPTO") {
        showError("Your browser blocked secure decryption here. Please open this page over HTTPS.");
      } else {
        showError("That password isn’t quite right. Try again.");
        pwInput.select();
        pwInput.focus();
      }
    }
  });
})();
</script>
</body>
</html>
`;
}

async function main() {
  const inputPath = process.argv[2] || "our-little-universe.html";
  const outputPath = process.argv[3] || "index.html";
  let password = process.env.SITE_PASSWORD || "";

  if (!password) {
    const rl = readline.createInterface({ input, output });
    password = await rl.question("Enter password to encrypt site: ");
    rl.close();
  }

  if (!password) {
    console.error("Password cannot be empty.");
    process.exit(1);
  }

  const html = await readFile(inputPath, "utf8");
  const payload = await encryptHtml(html, password);
  const page = buildPage(payload);
  await writeFile(outputPath, page, "utf8");
  console.log(`Encrypted ${inputPath} -> ${outputPath} (PBKDF2-SHA256 ${ITERATIONS} iterations, AES-256-GCM).`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
