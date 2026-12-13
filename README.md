# Password Security Analyzer – Have I Been Pwned Checker

A modern, frontend-only cybersecurity web application built with **HTML5**, **CSS3**, **Vanilla JavaScript**, the **Web Crypto API**, and the **Have I Been Pwned (HIBP) Pwned Passwords v3 API**. It lets users check whether a password has been exposed in known data breaches without ever transmitting, logging, or storing the password.

---

## Features

- **Privacy-Preserving Breach Scanner**: Checks passwords against the Have I Been Pwned Pwned Passwords dataset using client-side SHA-1 hashing and the k-anonymity range model.
- **Show / Hide Password Toggle**: Keeps passwords masked by default with an accessible visibility toggle.
- **Clear & Retry Controls**: Instant input clearing (with visibility reset) and one-click retry on network or API errors.
- **Real-Time Session Diagnostics**: Tracks session-only checks completed in memory and live HIBP API connection status (no invented statistics).
- **Cybersecurity Education Hub**: Explains data breaches, password entropy, Have I Been Pwned, unique credentials, two-factor authentication, and actionable password safety tips.
- **Dark & Light Themes**: Glassmorphic cybersecurity SaaS design with smooth theme switching and `prefers-reduced-motion` support.
- **Fully Responsive**: Designed for desktop (`1920px`), laptop (`1366px`), tablet (`768px`), and mobile (`375px` / `320px`) screens.

---

## Technology Stack

- **HTML5** — Semantic structure and accessible ARIA attributes
- **CSS3** — Custom properties, glassmorphism, gradients, animations, and responsive Grid/Flexbox layouts
- **Vanilla JavaScript (ES6+)** — `async/await`, `fetch` with `AbortController` timeouts, and XSS-safe DOM updates
- **Web Crypto API** (`crypto.subtle.digest("SHA-1", ...)`) — Browser-native SHA-1 hashing
- **Have I Been Pwned Pwned Passwords API v3** (`https://api.pwnedpasswords.com/range/{prefix}`)

No backend server, Node.js, or frontend framework is required.

---

## Project Structure

```text
Password-Security-Analyzer/
├── index.html   # Semantic layout, scanner UI, educational sections, and footer
├── style.css    # Theme variables, glassmorphism, animations, and responsive rules
├── script.js    # SHA-1 hashing, HIBP k-anonymity integration, validation, and UI state
└── README.md    # Documentation, security architecture, and setup guide
```

---

## How the HIBP Range API (k-Anonymity) Works

1. You enter a password into the scanner input.
2. Inside your browser, the **Web Crypto API** encodes the password as UTF-8 bytes and computes a 40-character uppercase hexadecimal **SHA-1** hash.
3. The hash is split into:
   - **Prefix**: First `5` characters
   - **Suffix**: Remaining `35` characters
4. Your browser sends an HTTPS `GET` request to:
   ```text
   https://api.pwnedpasswords.com/range/{first5CharactersOfSHA1Hash}
   ```
5. The HIBP API returns all SHA-1 hash suffixes (and breach occurrence counts) sharing that 5-character prefix.
6. Your browser searches the returned list locally for an exact match against the remaining 35 characters and displays whether the password was exposed and how many times it appeared.

---

## Security & Privacy Notes

- **Zero Password Transmission**: The plain-text password and complete SHA-1 hash never leave your browser.
- **No Storage or Console Logging**: Entered passwords are never saved in `localStorage`, `sessionStorage`, or cookies, and are never logged to the browser console. (`localStorage` is used only for the user's dark/light theme preference.)
- **Safe Exposure Disclaimer**: If no match is returned, it only means the password was not found in the HIBP Pwned Passwords dataset—not that it is guaranteed strong or unguessable.
- **Important Note on SHA-1**: SHA-1 is used here **only** because the HIBP Pwned Passwords dataset is indexed by SHA-1 hashes for k-anonymity lookups. SHA-1 is **not** suitable for securely storing passwords in authentication databases; production systems should use salted, memory-hard hashing algorithms such as **Argon2id** or **bcrypt**.

---

## How to Run Locally

### Option 1: VS Code Live Server (Recommended)
1. Open the `Password-Security-Analyzer` folder in **Visual Studio Code**.
2. Install the **Live Server** extension (by Ritwick Dey) if not already installed.
3. Right-click `index.html` and select **Open with Live Server**.
4. Your browser opens the app over `http://127.0.0.1:5500` (a secure context where `crypto.subtle` is enabled).

### Option 2: Direct Browser Open
- Double-click `index.html` to open it in a modern browser (Chrome, Edge, Firefox, or Safari). Note: Some strict browser setups restrict `crypto.subtle` on `file://` URLs, so serving via `localhost` (Live Server) or HTTPS is recommended.

---

## Deploying to GitHub Pages

1. Push the `Password-Security-Analyzer` files (`index.html`, `style.css`, `script.js`, `README.md`) to a GitHub repository.
2. Open the repository on GitHub and go to **Settings → Pages**.
3. Under **Build and deployment**, select **Deploy from a branch**.
4. Choose the `main` branch and `/ (root)` folder, then click **Save**.
5. After deployment finishes, access your live HTTPS site at `https://<your-username>.github.io/<repository-name>/`.
