---
name: Serein
description: A calm, near-white task manager where a single blue accent marks the next step, and security screens stay clear and plain instead of alarming.
colors:
  primary: "#1466dc"
  on-primary: "#ffffff"
  primary-container: "#bed6ff"
  on-primary-container: "#123f80"
  secondary: "#55606e"
  on-secondary: "#ffffff"
  secondary-container: "#eceef0"
  on-secondary-container: "#44474b"
  background: "#f2f5f7"
  on-background: "#303336"
  surface: "#f2f5f7"
  on-surface: "#303336"
  on-surface-variant: "#44474b"
  card: "#ffffff"
  surface-container-low: "#f7f9fa"
  surface-container: "#eceef0"
  surface-container-high: "#e6e9ec"
  surface-container-highest: "#dfe3e8"
  outline: "#76828f"
  outline-variant: "#d5dbe2"
  error: "#b3261e"
  on-error: "#ffffff"
  error-container: "#fde7e6"
  on-error-container: "#7a1812"
  success: "#1e6f46"
  success-container: "#def5e8"
  on-success-container: "#124d30"
  warning: "#8a5300"
  warning-container: "#fdf0d5"
  on-warning-container: "#5c3700"
  dark-primary: "#7aadff"
  dark-on-primary: "#0a1f45"
  dark-primary-container: "#1f3f73"
  dark-on-primary-container: "#d6e4ff"
  dark-secondary: "#aab1b9"
  dark-secondary-container: "#2b3139"
  dark-on-secondary-container: "#c4ccd4"
  dark-background: "#111418"
  dark-on-background: "#e6e9ec"
  dark-card: "#1a1e23"
  dark-surface-container-high: "#232830"
  dark-surface-container-highest: "#2b3139"
  dark-outline: "#8a94a1"
  dark-outline-variant: "#343b44"
  dark-error: "#f2b8b5"
  dark-on-error: "#601410"
  dark-error-container: "#5c1a17"
  dark-on-error-container: "#f9d6d4"
  dark-success: "#7fd4a2"
  dark-success-container: "#17402b"
  dark-on-success-container: "#c9f0da"
  dark-on-success: "#00391d"
  dark-warning: "#f0c36a"
  dark-warning-container: "#4a3410"
  dark-on-warning-container: "#f8e2b0"
  dark-on-warning: "#452b00"
typography:
  headline-large:
    fontFamily: "system sans (FontFamily.Default)"
    fontSize: "36px"
    fontWeight: 700
    lineHeight: "40px"
  headline-medium:
    fontFamily: "system sans"
    fontSize: "24px"
    fontWeight: 400
    lineHeight: "30px"
  title-large:
    fontFamily: "system sans"
    fontSize: "20.5px"
    fontWeight: 400
    lineHeight: "27px"
  title-medium:
    fontFamily: "system sans"
    fontSize: "18px"
    fontWeight: 600
    lineHeight: "24px"
  title-small:
    fontFamily: "system sans"
    fontSize: "15.5px"
    fontWeight: 600
    lineHeight: "20px"
  body-large:
    fontFamily: "system sans"
    fontSize: "15px"
    fontWeight: 400
    lineHeight: "20px"
  body-medium:
    fontFamily: "system sans"
    fontSize: "14.5px"
    fontWeight: 400
    lineHeight: "19px"
  body-small:
    fontFamily: "system sans"
    fontSize: "13.5px"
    fontWeight: 400
    lineHeight: "18px"
  label-large:
    fontFamily: "system sans"
    fontSize: "14.5px"
    fontWeight: 600
    lineHeight: "20px"
  label-small:
    fontFamily: "system sans"
    fontSize: "13px"
    fontWeight: 700
    lineHeight: "16px"
rounded:
  xs: "3px"
  sm: "6px"
  md: "13px"
  lg: "18px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  xxl: "32px"
  xxxl: "40px"
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.label-large}"
    rounded: "{rounded.sm}"
    height: "48px"
    padding: "0 20px"
  button-tonal:
    backgroundColor: "{colors.secondary-container}"
    textColor: "{colors.on-secondary-container}"
    typography: "{typography.label-large}"
    rounded: "{rounded.sm}"
    height: "48px"
    padding: "0 20px"
  button-destructive:
    backgroundColor: "{colors.error}"
    textColor: "{colors.on-error}"
    typography: "{typography.label-large}"
    rounded: "{rounded.sm}"
    height: "48px"
    padding: "0 20px"
  text-field:
    backgroundColor: "{colors.card}"
    textColor: "{colors.on-surface}"
    typography: "{typography.body-large}"
    rounded: "{rounded.sm}"
    height: "56px"
    padding: "0 16px"
  card:
    backgroundColor: "{colors.card}"
    textColor: "{colors.on-surface}"
    rounded: "{rounded.md}"
    padding: "16px"
  badge:
    backgroundColor: "{colors.secondary-container}"
    textColor: "{colors.on-secondary-container}"
    typography: "{typography.label-small}"
    rounded: "{rounded.xs}"
    padding: "2px 6px"
  bottom-sheet:
    backgroundColor: "{colors.card}"
    textColor: "{colors.on-surface}"
    rounded: "{rounded.lg}"
    padding: "16px"
---

# Design System: Serein

> **Status: SEED, derived from a design kit** (Livery kit of culturedcode.com/things, Mode B: "its design, your ideas"). Re-run `/impeccable document` in scan mode once Compose code exists, so this file reflects what was actually built. **All `px` values in this file mean `dp` for sizes/spacing and `sp` for type.**
> Only measured *values* (colour, spacing, radii, easing) are taken from the kit. Its logo, icons, screenshots, copy and file assets are **not** used (see *Kit provenance*).

## Overview

**Mode: Operate.** Users come to finish tasks and to manage their security, not to be impressed. Scanability, consistency and native Android expectations outrank expression; the brand lives in precise details.

**Platform: Android, Material 3.** Material 3 governs structure, navigation and interaction. The kit's look is expressed *through* the Material theme (colour roles, type scale, shape, motion), never by inventing off-spec components.

**Personality: quiet, direct, trustworthy.** A near-white page, one blue accent that marks the next step, soft neutral depth, 6–18 dp corners, compact type anchored on 15 sp. Security surfaces are plain and informative (clear states, short sentences), not scary red walls.

## Colors

One saturated colour carries weight: **blue** (`primary`). Semantic status colours (error, success, warning) are *status only*, always paired with an icon and text, and are not accents. No other hues.

### Light theme (verified WCAG contrast)

| Role | Hex | Used for | Check |
|---|---|---|---|
| `background` / `surface` | `#f2f5f7` | screen background | `on-surface #303336` = 11.6:1 |
| `card` (`surfaceContainerLowest`) | `#ffffff` | cards, sheets, fields | text = 12.7:1 |
| `on-surface-variant` | `#44474b` | secondary text | 8.5:1 on background |
| `primary` | `#1466dc` | buttons, links, focus ring, checked state | white on it = **5.3:1**; on background 4.84:1 |
| `primary-container` / `on-…` | `#bed6ff` / `#123f80` | selected, info chips | 6.96:1 |
| `secondary` | `#55606e` | quiet labels | 5.84:1 on background |
| `secondary-container` / `on-…` | `#eceef0` / `#44474b` | badges, tonal buttons | 8.03:1 |
| `outline` | `#76828f` | **field and control boundaries** | 3.92:1 on white, 3.58:1 on background (≥3:1 for UI) |
| `outline-variant` | `#d5dbe2` | dividers (decorative only) | not for boundaries |
| `error` / `error-container` | `#b3261e` / `#fde7e6` (`on` `#7a1812`) | errors, destructive | 6.54:1; 9.02:1 |
| `success` / container | `#1e6f46` / `#def5e8` (`on` `#124d30`) | verified, healthy | 6.14:1; 8.61:1 |
| `warning` / container | `#8a5300` / `#fdf0d5` (`on` `#5c3700`) | caution, expiring | 6.33:1; 9.29:1 |

### Dark theme (derived; the kit has none; first-class, never an invert)

Neutral steps follow the kit's cool grey (hue ≈ 215°). Dark cards are *lighter* than the background, as in light.

| Role | Hex | Check |
|---|---|---|
| `background` / `surface` | `#111418` | text `#e6e9ec` = 15.2:1 |
| `card` (`surfaceContainer`) | `#1a1e23` | text 13.7:1 |
| `on-surface-variant` | `#aab1b9` | 7.7:1 on card |
| `primary` / `on-primary` | `#7aadff` / `#0a1f45` | 7.38:1 on card; 7.14:1 |
| `primary-container` / `on-…` | `#1f3f73` / `#d6e4ff` | 8.13:1 |
| `outline` | `#8a94a1` | 5.45:1 on card |
| `outline-variant` | `#343b44` | decorative only (1.48:1) |
| `error` / container | `#f2b8b5` / `#5c1a17` (`on` `#f9d6d4`) | 9.81:1; 9.66:1 |
| `success` / container | `#7fd4a2` / `#17402b` (`on` `#c9f0da`) | 9.44:1; 9.4:1 |
| `warning` / container | `#f0c36a` / `#4a3410` (`on` `#f8e2b0`) | 10.14:1; 9.22:1 |

### Complete `ColorScheme` map (every role; implement exactly this)

All pairs below were contrast-checked (text roles ≥ 4.5:1). `tertiary*` intentionally equals `secondary*`; `surfaceTint` is `Color.Transparent`.

| Compose role | Light | Dark |
|---|---|---|
| `primary` | `#1466dc` | `#7aadff` |
| `onPrimary` | `#ffffff` | `#0a1f45` |
| `primaryContainer` | `#bed6ff` | `#1f3f73` |
| `onPrimaryContainer` | `#123f80` | `#d6e4ff` |
| `inversePrimary` | `#7aadff` | `#1466dc` |
| `secondary` | `#55606e` | `#aab1b9` |
| `onSecondary` | `#ffffff` | `#111418` |
| `secondaryContainer` | `#eceef0` | `#2b3139` |
| `onSecondaryContainer` | `#44474b` | `#c4ccd4` |
| `tertiary` / `onTertiary` / `tertiaryContainer` / `onTertiaryContainer` | = secondary set | = secondary set |
| `error` | `#b3261e` | `#f2b8b5` |
| `onError` | `#ffffff` | `#601410` |
| `errorContainer` | `#fde7e6` | `#5c1a17` |
| `onErrorContainer` | `#7a1812` | `#f9d6d4` |
| `background` / `surface` | `#f2f5f7` | `#111418` |
| `onBackground` / `onSurface` | `#303336` | `#e6e9ec` |
| `surfaceVariant` | `#eceef0` | `#232830` |
| `onSurfaceVariant` | `#44474b` | `#aab1b9` |
| `surfaceDim` | `#e6e9ec` | `#0c0f12` |
| `surfaceBright` | `#ffffff` | `#2b3139` |
| `surfaceContainerLowest` (**card**, light) | `#ffffff` | `#0c0f12` |
| `surfaceContainerLow` | `#f7f9fa` | `#161a1e` |
| `surfaceContainer` (**card**, dark) | `#eceef0` | `#1a1e23` |
| `surfaceContainerHigh` | `#e6e9ec` | `#232830` |
| `surfaceContainerHighest` | `#dfe3e8` | `#2b3139` |
| `outline` | `#76828f` | `#8a94a1` |
| `outlineVariant` | `#d5dbe2` | `#343b44` |
| `inverseSurface` | `#303336` | `#e6e9ec` |
| `inverseOnSurface` | `#f2f5f7` | `#111418` |
| `scrim` | `#000000` | `#000000` |
| `surfaceTint` | transparent | transparent |

**Cards:** light cards use `surfaceContainerLowest` (white); dark cards use `surfaceContainer`. Expose this as a single helper (for example `MaterialTheme.colorScheme.card`) so screens never choose per theme.

**Status colours** (outside Material's roles; provide via a `SereinStatusColors` CompositionLocal): `success`, `successContainer`, `onSuccessContainer`, `warning`, `warningContainer`, `onWarningContainer` with the light/dark values in the tables above. Always show an icon and text with them.

**Compose theming rules**
- Override **every** `ColorScheme` role. Unset roles silently fall back to Material's default **purple** `tertiary`, the classic tell. Map `tertiary*` to the `secondary*` values.
- Set `surfaceTint` to `Color.Transparent` (the kit forbids tinted elevation); elevation comes from the neutral soft shadow plus the container steps above.
- **Dynamic Color (Material You) is OFF.** One accent is the brand; screenshots and the report stay consistent across devices. (Decision recorded in *Kit provenance*.)
- Never encode meaning in colour alone: errors/status always carry an icon and text.

> Added after T0.4 review: text on the dark success/warning fills is `#00391d` (7.39:1 on `#7fd4a2`) and `#452b00` (7.96:1 on `#f0c36a`). In light theme, text on success/warning fills is white (6.14:1 and 6.33:1).

## Typography

System sans-serif throughout (`FontFamily.Default`: Roboto/device font). **No second typeface.** Hierarchy comes from weight and spacing, not size jumps (largest size is 2.4× body).

| Role (Material) | Kit step | Size / line | Weight | Use |
|---|---|---|---|---|
| `headlineLarge` | h1 | 36 / 40 sp | 700 | Welcome / empty-state hero only |
| `headlineMedium` | h2 | 24 / 30 | 400 | Screen titles |
| `titleLarge` | h3 | 20.5 / 27 | 400 | Section titles |
| `titleMedium` | h4 | 18 / 24 | 600 | List-group headers |
| `titleSmall` | h5 | 15.5 / 20 | 600 | Row titles that must stand out |
| `bodyLarge` | body | **15 / 20** | 400 | Default text, task titles |
| `bodyMedium` | small | 14.5 / 19 | 400 | Secondary text |
| `bodySmall` | caption | 13.5 / 18 | 400 | Meta, helper text |
| `labelLarge` | button/nav | 14.5 / 20 | 600 | Buttons, tabs |
| `labelSmall` | micro | 13 / 16 | 700 | Badges, counters |

- Always `sp`, so type follows the system font-size setting; test at `font_scale 1.3` and `2.0`.
- Use tabular figures for timestamps and counts (audit log, OTP).
- Headings in **Title Case**; buttons and body in sentence case.

## Layout

- Spacing scale (dp): **4 · 8 · 12 · 16 · 20 · 24 · 32 · 40** (kit's 2/3 px are hairlines only). Screen horizontal padding **16**; section rhythm **24–32**.
- **Touch targets ≥ 48 × 48 dp** with ≥ 8 dp between (overrides the kit's 28–36 px web controls).
- **Edge-to-edge** with window insets (status/navigation bars, cutout, IME). The keyboard never hides the focused field.
- Navigation: **bottom navigation bar** on compact width (Tasks · Security · Admin when the role allows · Profile); **navigation rail** on expanded width. System Back and predictive Back always work.
- Top app bar is a *small* bar that scrolls away (the kit's header scrolls away); one **FAB** (New Task) on the task list only.
- Content max width **600 dp** on large screens, centred (the kit's 900 px container is a desktop value).

## Elevation & Depth

Soft, neutral, rare. Shadows mark only what floats above the page (sheets, menus, FAB, dialogs); lists use dividers, not cards. Use the kit's recipe: `0 2 8 rgba(0,0,0,.10)` + `0 0 2 rgba(0,0,0,.10)`, approximated by Compose elevation **2 dp** (cards that must lift) and **6 dp** (sheet/menu/FAB). **Never tinted, never coloured glow.**

## Shapes

One radius family so separate components feel like one product.

| Token | dp | Components |
|---|---|---|
| `extraSmall` | 3 | checkbox, badges |
| `small` | **6** (default) | buttons, text fields, nav items |
| `medium` | 13 | cards, FAB |
| `large` | 18 | bottom sheets, dialogs, large cards |

No pill-shaped buttons (Material's default) and no fully round FAB. Override the theme's shapes.

## Components

Material 3 components, themed with the tokens above. The kit only measured seven landing-page elements (card, nav link, badge, text input); everything an app needs beyond them is specified here and **must** use theme roles only (no raw hex, no per-screen sizes).

### From the kit (re-expressed)
- **Card:** `card` fill, 13 dp radius, 16 dp padding, soft shadow only if it floats. No hover change on touch.
- **Badge:** `secondary-container` fill, 3 dp radius, `labelSmall`. Pressed/selected: `primary-container` + `on-primary-container`.
- **Text field:** outlined, **56 dp tall**, 6 dp radius, 1 dp `outline`, **focus = 2 dp `primary` ring** (the kit's focus treatment), error = `error` border + icon + supporting text.
- **Nav item:** `labelLarge`, quiet colour until selected.

### Gap-filled for the app
| Component | Spec |
|---|---|
| **Buttons** | Filled (`primary`), tonal (`secondary-container`), outlined, text. 48 dp min height, 6 dp radius, `labelLarge`. **Destructive** (filled `error`) only for irreversible actions and always behind a confirm dialog. One primary button per screen. |
| **Task row** | 48 dp min height, `bodyLarge` title, `bodySmall` meta (due date, attachment icon). Checkbox below. Divider `outline-variant`. Done = `on-surface-variant` + strikethrough. |
| **Task checkbox** | 24 dp rounded square (3 dp radius) inside a 48 dp target; unchecked 1.5 dp `outline`; checked `primary` fill + check in `on-primary`; 100 ms ease-out. *Recreated shape, not Cultured Code's drawing.* |
| **FAB** | One only (*New Task*), 56 dp, 13 dp radius, `primary`. |
| **Bottom sheet** | New task, quick actions. 18 dp top radius, drag handle, scrim. |
| **Dialog** | Only for decisions that must interrupt (sign out everywhere, delete account). 18 dp radius; destructive label names the action ("Delete Account", not "OK"). |
| **Snackbar** | Transient feedback ("Task Deleted · Undo"). Never for errors the user must act on. |
| **Password field** | Show/hide toggle; **strength meter** = 4 segments *plus* a text label ("Weak / Fair / Good / Strong"); checklist (12+ chars, not breached, not your name) with ✓/✗ icons; breach warning inline. |
| **OTP input** | 6 cells, each ≥ 48 × 56 dp, auto-advance, paste-aware, one-time-code autofill, announced as one field to TalkBack. |
| **TOTP setup** | QR card + manual key with copy; *FLAG_SECURE* on the screen (no screenshots). |
| **Backup codes** | Grid of 10, copy/save, "Shown once" banner, *FLAG_SECURE*. |
| **Role request / approval card** | Requester, requested role, reason, age; **Approve / Reject**. When separation of duties blocks you, buttons are disabled with a visible reason: "You can't approve a request you made." |
| **Status badge** | Icon + text on `success/warning/error-container` (e.g. *Verified*, *Expires Soon*, *Locked*). |
| **Audit row** | Timestamp (tabular), actor, action, outcome badge, IP; tap to expand details. An **integrity banner** tops the screen: ✓ *Chain Verified* (success) or ✕ *Chain Broken at #1234* (error). |
| **Alert card** | Severity badge + title + time; **ack** button; escalation countdown ("Escalates in 11 min"). |
| **Lock screen** | Plain surface, app mark, one *Unlock* button that triggers `BiometricPrompt`; "Use password instead". |
| **Empty / loading / error** | Short sentence + one action ("Nothing here yet." / "Add Task"). Skeleton rows, never a spinner over a blank screen. Errors: generic and calm ("That didn't work. Try again."), never raw server text. |

### Motion
- State changes **100 ms**, sheets/dialogs/transitions **≤ 200 ms**, `ease-out` (the kit's measured values). Animate `transform`/`alpha`, not layout. Things change colour; they rarely move.
- Honour the system **Remove animations** setting: replace motion with an instant change or short crossfade.
- No decorative or looping animation.

## Do's and Don'ts

**Do**
- Use `MaterialTheme.colorScheme/typography/shapes` for everything.
- Design and screenshot **light, dark, font scale 1.3, and a small phone** for every screen.
- Keep one primary action per screen; keep security copy short and specific.
- Make every blocked action explain *why* in one sentence.
- Verify contrast whenever a colour changes (≥ 4.5:1 text, ≥ 3:1 large text and UI boundaries).

**Don't**
- Don't introduce a second accent colour or tinted/glowing shadows.
- Don't use a second display typeface, pill buttons, or Material's default purple.
- Don't animate longer than 200 ms or add decorative motion.
- Don't use red as a hero colour; error red is for errors and irreversible actions only.
- Don't encode status in colour alone, and don't show raw error text or stack traces.
- Don't port iOS patterns (bottom-only back, Cupertino switches) or invent non-Material controls.

## Voice (from the kit, adapted)

Concise, direct, plain; about 11 words per sentence; address the user as "you". Concrete over vague. Security copy never blames and never leaks: *"That didn't work. Try again."* for login failures (same message whether the email or password was wrong). Empty state: *"Nothing here yet."* Lockout: *"Too many attempts. Try again in 15 minutes."*

## Kit provenance & deviations

Source: `livery-culturedcode-com-things-v1` (extracted 2026-11-06 from a **marketing landing page**, light theme only, 7 measured components). Licence table: font = system (free); icons and photography = **style only**.

| # | Kit says | This project does | Why |
|---|---|---|---|
| 1 | Accent `#2576eb` | **`#1466dc`** (same hue, darker) | Kit value is 4.31:1 with white text and 3.94:1 on its own background: fails WCAG AA for normal text. Kit step 8 requires adjusting lightness. |
| 2 | Input border `#dfe3e8` | Kept as decorative `outline-variant`; **`outline #76828f`** for boundaries | 1.29:1 is invisible to many users (needs ≥ 3:1). |
| 3 | Badge hover text `#1b5dbd` on `#bed6ff` | `#123f80` on `#bed6ff` | Kit pair is 4.26:1; ours 6.96:1. |
| 4 | "Never introduce a second accent colour" | Status colours exist (error/success/warning) | A security product must signal state. They are *status*, icon-paired, never decorative. **Approved by the user (option A).** |
| 5 | "Never animate longer than 200 ms" | Honoured; Material transitions capped at 200 ms | Overrides Material's longer defaults. |
| 6 | Weights in use: 400 only | 400 / 600 / 700 | The kit's own scale and nav links measure 600–800. |
| 7 | Controls 28–36 px tall; 900 px container; px units | 48 dp targets; 56 dp fields; 600 dp max width; dp/sp | Android touch and accessibility rules. |
| 8 | Soft shadows everywhere | Soft shadow on floating surfaces only; `surfaceTint` off | Matches kit "shadows on ~8% of elements"; avoids Material's blue tint. |
| 9 | Light only | Dark theme derived and verified | Android users expect it; Impeccable requires it first-class. |
| 10 | n/a (no Dynamic Color) | **Dynamic Color off** | Single-accent brand and consistent report screenshots. |

**Not used (style only, owned by Cultured Code):** the Things logo and app icon, product screenshots, the 60+ symbol SVGs (inbox, today, checkbox drawings…), the 168 pictures, page copy. Icons come from **Material Symbols** or **Lucide** (open source). The app's own name, mark and copy are original; don't brand it "Things", and keep the kit credit in the report.

**Kit workflow notes:** the kit's `SKILL.md` asks for a branch `livery/culturedcode-com-things-v1` and one commit per area (`livery(culturedcode.com v1): <area>`): tokens → components → layout → motion → details → voice. We apply that when the Android project is scaffolded.
