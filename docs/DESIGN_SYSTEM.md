# Byakko Design System — Quiet Instrument

> Unified visual language for **Byakko Sentinel** and future **Byakko OS** desktop applications.

## 1. Visual Philosophy
- **Quiet Instrument + Expandable Rail**: Restrained, diagnostic desktop precision — zero SaaS dashboard clichés, zero decorative glows or gradients, zero floating card bloat.
- **Hairline architecture**: Edge-to-edge surfaces separated by `1px` `--byakko-border` hairlines, low border-radius (`4px–6px`), tabular numerals (`tabular-nums`), and monospace strictly for technical identifiers (rule IDs, paths, ports, packages, shell commands, raw evidence).
- **Navigation shell**:
  - `46px` top bar with `☰` hamburger toggle aligned directly above the `56px` left rail.
  - Left navigation rail starts **collapsed (`56px`, `20×20px` icons, `42px` hit targets)** and expands smoothly to **`204px`** with text labels on click.
  - Global **`KeyT`** hotkey toggles Light/Dark mode on any keyboard layout (EN/RU safe).
- **Color = signal only**: Neutral surfaces carry hierarchy; semantic colors (`success`, `warning`, `error`, `info`) are reserved strictly for status/severity signals.

---

## 2. CSS Variable Tokens (4 Palettes × Light & Dark = 8 WCAG AA Themes)

All 8 themes are defined in `src/styles/globals.css` under `:root[data-concept="..."][data-mode="..."]` and persisted in SQLite (`theme_concept`, `theme_mode`). No `color-mix()` is used — explicit `--byakko-*-soft` / `--byakko-*-border` tokens guarantee identical rendering in WebKitGTK, WebView2, and WebKit.

| Concept (`data-concept`) | Character | Dark BG / Surface / Accent | Light BG / Surface / Accent |
| :--- | :--- | :--- | :--- |
| **`soft-graphite`** *(default)* | Calm graphite & sage green | `#141817` / `#1B201E` / `#5EA685` | `#EEF2F0` / `#F9FBFA` / `#2D6D53` |
| **`warm-neutral`** | Warm stone & terracotta | `#1B1815` / `#24201C` / `#D47B52` | `#F3EDE4` / `#FAF7F2` / `#B04D27` |
| **`arctic-neutral`** | Cool slate & arctic teal | `#10171B` / `#172026` / `#49AAB0` | `#EBF2F4` / `#F8FBFC` / `#1C7077` |
| **`byakko-ink`** | Monochrome alabaster & ink | `#101113` / `#18191C` / `#E2E6EC` | `#F2F3F5` / `#FAFAFB` / `#1F2227` |

### Core Token List
- Surfaces: `--byakko-bg`, `--byakko-surface`, `--byakko-surface-elevated`, `--byakko-surface-hover`, `--byakko-code-bg`
- Text: `--byakko-text-primary`, `--byakko-text-secondary`, `--byakko-text-muted`
- Structure: `--byakko-border`, `--byakko-shadow`
- Accent: `--byakko-accent`, `--byakko-accent-hover`, `--byakko-accent-fg`, `--byakko-accent-soft`, `--byakko-accent-border`
- Semantic: `--byakko-success*`, `--byakko-warning*`, `--byakko-error*`, `--byakko-info*`
