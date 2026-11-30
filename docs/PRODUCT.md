# Product

<!-- impeccable:product-schema 1 -->

> Facts marked **(inferred)** come from the conversation, not a confirmed interview. Correct them and they become confirmed.

## Platform

android

## Stack

Confirmed by the user: native **Kotlin** Android app (Jetpack Compose); **Go** API with **PostgreSQL**. Compose and Material 3 are my recommendation under the Kotlin choice **(delegated)**.

## Users

- **Examiner (primary audience of the build):** a university instructor who checks that each control in the course's security specification exists, works, and can be traced. They read a report and watch a demo.
- **Member (primary end user) (inferred):** an individual who wants a simple personal to-do list on their phone, with an account.
- **Operators (inferred):** `admin`, `security_officer`, and `auditor` roles who manage accounts, review alerts and incidents, and inspect the audit log.

## Product Purpose

A personal task manager that doubles as a working demonstration of a full security programme (access control, audit trails, backups, secure development, incident response, governance). Success = every line of the assignment's security specification is traceable to working code, a script, or a written procedure, with evidence.

## Positioning

A to-do app where the security controls are the product: roles with two-person approval, a tamper-evident audit log, token theft detection, and a tested restore. A neighbouring to-do app would not truthfully claim these. **(inferred)**

## Operating Context

- Course: Computer System Security, Project One. Solo student project, due **2026-12-07**. Project title must be unique among students.
- Deliverables: APK, written report, demo (format not yet confirmed).
- Runs locally via Docker Compose (dev and staging profiles); no paid cloud assumed. Android emulator or device.
- Development uses AI coding agents (this assistant for spec, design, and security-critical work; DeepSeek V4.1 Flash via OpenCode and Gemini 3.8 Flash via Antigravity for bulk implementation).

## Capabilities and Constraints

- Online-only; tasks stored on the server; no offline sync (future work).
- Terminology: *member, admin, security officer, auditor, role request, approval, audit log, integrity check, containment*.
- Out of scope: SMS, commercial SIEM, hardware tokens, push-notification MFA, physical media destruction.
- Undecided: demo format, hosting beyond local, report template, final app name, CAPTCHA provider confirmation (hCaptcha proposed).
- Legal context: Ethiopia's Personal Data Protection Proclamation No. 1321/2024 to be checked against the primary text. **(inferred)**

## Brand Commitments

- Visual direction: the culturedcode.com design kit (Livery v1), applied as *values only* (colour, type scale, spacing, radii, motion), not assets.
- Must **not** copy or imitate Cultured Code's logo, icons, screenshots, or wording, and must not be named "Things".
- Project title: **Serein** (chosen by the user; must stay unique among students).

## Evidence on Hand

- `Project_I.docx`: the assignment (85 requirement lines; section 7 missing from its numbering).
- `livery-culturedcode-com-things-v1.zip`: landing-page design kit (light theme, 7 measured components, no app screens).
- No user research, no existing brand, no screenshots of the intended app. Do not fabricate testimonials or usage claims.

## Product Principles

1. **Security is visible and plain.** Show state (verified, locked, chain intact) in clear words with an icon; never alarm for effect.
2. **One next step.** Each screen has one primary action, marked by the single accent.
3. **Fail closed, speak generically.** Errors reveal nothing an attacker can use; blocked actions still tell the legitimate user why.
4. **Prove it.** Every claim maps to a requirement ID and a test, script, or document.
5. **Calm by default.** Quiet neutral surfaces, short sentences, fast (≤ 200 ms) feedback.

## Accessibility & Inclusion

Target **WCAG 2.2 AA** adapted to Android: 48 dp touch targets, contrast ≥ 4.5:1 for text and ≥ 3:1 for large text and UI boundaries (verified in `DESIGN.md`), `sp` type with system font scaling (test at 1.3× and 2.0×), TalkBack labels, status never conveyed by colour alone, honour Remove animations. Security flows (OTP, backup codes) must remain usable with a screen reader and autofill. **(inferred)**
