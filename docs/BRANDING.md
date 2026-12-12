# ANVIKSHA — Visual Identity & Manuscript Design Specification

## 1. Official Brand Identity

- **Name:** ANVIKSHA (अन्वीक्षा)
- **Tagline:** THE EYE OF INTELLIGENCE
- **Motto:** ॥ सत्यस्य अन्वेषणम् ॥
- **Motto Translation:** *The Pursuit of Truth.*

---

## 2. Design Philosophy

ANVIKSHA's interface draws inspiration from classical Indian palm-leaf and parchment scholarly manuscripts (*Tadpatra* / archival folios), translated into a disciplined, high-contrast modern forensic intelligence dashboard.

Design guardrails:
1. **Clarity before ornament:** Every screen serves serious investigative analysis; decorative motifs never obscure tables, timestamps, hashes, or graph edges.
2. **Professional restraint:** No fantasy-game textures, glowing runes, heavy parchment noise, or illegible calligraphic body text.
3. **Strict epistemic legibility:** Findings must visually separate `VERIFIED`, `OBSERVED`, `NOT FOUND`, `RESTRICTED`, and `UNAVAILABLE` states alongside `PUBLIC` vs. `AUTHORIZED PRIVATE` data origin markers.
4. **Operational privacy (OPSEC):** Fonts and static assets are bundled locally within the frontend build—no runtime requests to external font or icon CDNs.

---

## 3. Color Palette

### Primary Theme: *Tadpatra Parchment* (Light Manuscript Default)

| Token | Hex | Role |
|---|---|---|
| `--parchment-canvas` | `#F4ECD8` | Primary page canvas (warm aged paper) |
| `--parchment-surface` | `#FAF4E6` | Elevated panels, folio cards, drawers |
| `--parchment-sunken` | `#EADEC4` | Recessed table headers, code/hash wells |
| `--ink-primary` | `#231914` | Primary iron-gall espresso text (high contrast) |
| `--ink-secondary` | `#5C4838` | Metadata, secondary labels, timestamps |
| `--bronze-border` | `#C2AC84` | Hairline 1px rules and folio dividers |
| `--bronze-accent` | `#8C6239` | Structural accents, focused outlines |
| `--antique-gold` | `#B6892B` | Active navigation markers, key highlights |

### Epistemic Status Seals

| Status | Hex | Meaning |
|---|---|---|
| `VERIFIED` | `#265C4B` | Authoritatively or cryptographically confirmed |
| `OBSERVED` | `#9E731D` | Publicly retrieved and recorded from source |
| `NOT FOUND` | `#6E6359` | Cleanly queried with no match (does not prove absence) |
| `RESTRICTED` | `#8B261D` | Gated by auth, paywall, privacy control, or anti-bot block |
| `UNAVAILABLE` | `#4E4842` | Source unreachable, timed out, or missing API key |

---

## 4. Typography

- **Display / Folio Headings:** Classic serif (`Cormorant Garamond` / `EB Garamond` planned for local bundling; safe system serif fallback during early setup). Used strictly for titles, headers, and motto display.
- **Body / Interface:** Neutral humanist sans-serif (`Inter` / `IBM Plex Sans` planned for local bundling) for dense analytical tables and forms.
- **Forensic / Monospace:** Tabular monospace (`JetBrains Mono` / system monospace) for SHA-256 digests, IP addresses, timestamps, CVEs, and URLs.
