# Security report for the app owner

- **App:** demo-vibe-app
- **Checked on:** 2026-12-19
- **Version checked:** `2f702dedfd2d`

## Verdict

**Do not launch yet** while Critical or High findings remain unfixed: they let outsiders see or change data that is not theirs, or use the app's keys.

Some findings say 'Depends on configuration': someone must look at the dashboard to know whether they are real.

| Severity | Findings |
|---|---:|
| 🔴 Critical | 5 |
| 🟠 High | 2 |
| 🟡 Medium | 0 |
| ⚪ Low | 0 |

**Do these first:**

1. Config that runs commands on the developer's machine: Remove the autorun if it is not really needed; if it is, keep it short and review every change to it.
2. Secret key shipped to the browser: Issue a new key and revoke the old one (assume it is taken).
3. Data tables not locked per user: Turn on row-level security (RLS) for these tables with a rule like 'each user sees only their own rows'.

## 🔴 Critical

### Config that runs commands on the developer's machine (in 2 places)

- **Confidence:** Visible in the code
- **Effort:** Small

**What can happen:** When a developer opens the folder or installs packages, a command from the repo runs on their machine. If it is ever swapped for malware, that machine and its keys can be taken.

**What to fix:** Remove the autorun if it is not really needed; if it is, keep it short and review every change to it.

_IDs to look up in the technical report (B): `TT-9200a2`, `TT-804b38`_

### Secret key shipped to the browser (in 1 place)

- **Confidence:** Visible in the code
- **Effort:** Medium

**What can happen:** Anyone visiting the site can copy this key with the browser's built-in tools and use it as the app. If it is the database admin key, they can read, change and delete data without logging in.

**What to fix:** Issue a new key and revoke the old one (assume it is taken). Move the code that uses it to the server; the browser only calls the server.

_IDs to look up in the technical report (B): `TT-13b0d6`_

### Data tables not locked per user (in 1 place)

- **Confidence:** Visible in the code
- **Effort:** Medium

**What can happen:** Supabase lets anyone read data directly with the app's public key. A table without row-level security, or with a rule open to everyone, lets people read (and possibly change) data that is not theirs.

**What to fix:** Turn on row-level security (RLS) for these tables with a rule like 'each user sees only their own rows'. Test with two different accounts.

_IDs to look up in the technical report (B): `TT-6e5959`_

### Data tables not locked per user (depends on configuration) (in 1 place)

- **Confidence:** Depends on configuration
- **Effort:** Medium

**What can happen:** Supabase lets anyone read data directly with the app's public key. A table without row-level security, or with a rule open to everyone, lets people read (and possibly change) data that is not theirs.

**What to fix:** Turn on row-level security (RLS) for these tables with a rule like 'each user sees only their own rows'. Test with two different accounts.

_IDs to look up in the technical report (B): `TT-14a7dd`_

## 🟠 High

### Other users' data can be viewed or changed (in 1 place)

- **Confidence:** Visible in the code
- **Effort:** Small

**What can happen:** A logged-in user changes the number in a request and gets or edits someone else's record.

**What to fix:** Before returning or changing a record, compare its owner with the logged-in user.

_IDs to look up in the technical report (B): `TT-d9222e`_

### A data-changing feature does not check who is calling (in 1 place)

- **Confidence:** Visible in the code
- **Effort:** Small

**What can happen:** Someone who is not logged in can call this feature directly to write or change data.

**What to fix:** Require login inside that feature (not only in a shared front gate), then check the user may touch that data.

_IDs to look up in the technical report (B): `TT-08c1db`_

## Scope and limits

- AI-assisted static security review: deterministic scanner plus an AI reading the code against Thanh Tra's rules. No human security expert reads the code, nothing is attacked on the running app, and this is not a guarantee that the app is secure.
- Checked: the source code at the version above, including config and SQL files in the repo.
- Not checked: dashboard settings (Supabase, Vercel…), the running app, and: Validation and Business Logic, Session Management, OAuth and OIDC, Secure Communication, WebRTC.
- After fixing, send the new version: Thanh Tra compares it with this one and marks each finding fixed, partly fixed, not fixed or new (report C).

**What confidence means:**

- **Visible in the code:** The flaw is visible in the code and does not depend on outside settings.
- **Depends on configuration:** The code shows the risk; whether it is real depends on settings outside the repo (dashboard, environment) that Thanh Tra cannot see.
- **Needs owner confirmation:** There is a sign of it, but only the owner can tell if it is real (is the key still live, is the behaviour intended).
- **Recommendation:** Not a vulnerability: a habit worth changing to lower future risk. Not counted as a finding.
