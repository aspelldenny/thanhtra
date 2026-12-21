# Security report for the app owner: demo-vibe-app

*Report A, for the app owner; no code knowledge needed. The developer report is B, cross-referenced by `TT-…` IDs.*

- **Checked on:** 2026-12-21
- **Method:** AI-assisted static security review: deterministic scanner plus an AI reading the code against Thanh Tra's rules. No human security expert reads the code, nothing is attacked on the running app, and this is not a guarantee that the app is secure.

How we count: **7 technical items, grouped into 6 issues.** Report A counts issues; report B lists every item.

## Verdict

**Do not launch yet** while the Critical or High issues below remain.

**1 issues depend on configuration, 1 of them critical.** Whether they are real depends on settings outside the code (dashboard, environment, past builds); a developer must look to settle them.

**By severity (issues)**

| Severity | Issues |
|---|---:|
| 🔴 Critical | 4 |
| 🟠 High | 2 |
| 🟡 Medium | 0 |
| ⚪ Low | 0 |

**By confidence (issues)**

| Confidence | Issues |
|---|---:|
| Visible in the code | 5 |
| Depends on configuration | 1 |
| Needs owner confirmation | 0 |

**Do these three first:**

1. Config that runs commands on the developer's machine.
2. Secret key shipped to the browser.
3. Data tables not locked per user (visible in the code).

**Reading confidence and effort:**

- **Visible in the code:** The flaw is visible in the code and does not depend on outside settings.
- **Depends on configuration:** The code shows the risk; whether it is real depends on settings outside the repo (dashboard, environment) that Thanh Tra cannot see.
- Effort Small / Medium / Large is a relative estimate for the developer, not a delivery date. Full reasoning for every item is in report B.

---

## 🔴 Critical

### 1. Config that runs commands on the developer's machine
*Confidence: Visible in the code · Effort: Small · IDs: TT-9200a2, TT-804b38*

**What can happen:** When a developer opens the folder or installs packages, a command from the repo runs on their machine. If it is ever swapped for malware, that machine and its keys can be taken.

**What to fix:** Remove the autorun if it is not really needed; if it is, keep it short and review every change to it.

### 2. Secret key shipped to the browser
*Confidence: Visible in the code · Effort: Medium · IDs: TT-13b0d6*

**What can happen:** Anyone visiting the site can copy this key with the browser's built-in tools and use it as the app. If it is the database admin key, they can read, change and delete data without logging in.

**What to fix:** Issue a new key and revoke the old one (assume it is taken). Move the code that uses it to the server; the browser only calls the server.

### 3. Data tables not locked per user (visible in the code)
*Confidence: Visible in the code · Effort: Medium · IDs: TT-6e5959*

**What can happen:** Supabase lets anyone read data directly with the app's public key. A table without row-level security, or with a rule open to everyone, lets people read (and possibly change) data that is not theirs.

**What to fix:** Turn on row-level security (RLS) for these tables with a rule like 'each user sees only their own rows'. Test with two different accounts.

### 4. Data tables not locked per user (depends on configuration)
*Confidence: Depends on configuration · Effort: Medium · IDs: TT-14a7dd*

**What can happen:** Supabase lets anyone read data directly with the app's public key. A table without row-level security, or with a rule open to everyone, lets people read (and possibly change) data that is not theirs.

**What to fix:** Turn on row-level security (RLS) for these tables with a rule like 'each user sees only their own rows'. Test with two different accounts.

---

## 🟠 High

### 5. Other users' data can be viewed or changed
*Confidence: Visible in the code · Effort: Small · IDs: TT-d9222e*

**What can happen:** A logged-in user changes the number in a request and gets or edits someone else's record.

**What to fix:** Before returning or changing a record, compare its owner with the logged-in user.

### 6. A data-changing feature does not check who is calling
*Confidence: Visible in the code · Effort: Small · IDs: TT-08c1db*

**What can happen:** Someone who is not logged in can call this feature directly to write or change data.

**What to fix:** Require login inside that feature (not only in a shared front gate), then check the user may touch that data.

---

## Scope and limits

- **Commit checked:** `507e0fef8114` · **Thanh Tra version:** 1.5.0
- Files in scope: 10; processed: 10
- **Steps not done:** AI code reading (/thanhtra skill); Per-item review
- **Not checked:** Validation and Business Logic; Session Management; OAuth and OIDC; Secure Communication; WebRTC
