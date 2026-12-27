# Changelog

## 1.2.0 - 2026-12-27

- Added `audit_html`, which returns the report of `inspect_html` as `AuditReport`, a frozen dataclass. `inspect_html` still returns the same dictionary. Contributed by KaranDev316.
- Documented every element in the built-in presets in the README. Contributed by KaranDev316.
- Kept `rowspan="0"` on table cells. In HTML it means the cell spans to the end of its row group; it was dropped before. `colspan="0"` is still dropped.

## 1.1.2 - 2026-12-24

The output changes for some inputs, so stored or compared results may differ from 1.1.1.

- Security: a link or `srcset` made of `&` characters is read about ten times faster. At the default limit of 512 KB one such link took more than half a minute, and a `srcset` about a minute.
- Security: with `allow_relative_urls=False`, `https:path` and `https:/path` are refused. A page served over https reads them as relative links.
- Paragraphs that leave out their end tag inside a list item, definition or table cell are closed with it, as in a browser. Before, the items were nested, and a list of 33 such items was refused as too deep. The same goes for `option` and `optgroup`, and more blocks close an open paragraph.
- A stray quote in a doctype, outside square brackets, no longer removes the whole page.
- A `style` whose character references are nested more than six deep is dropped, so sanitizing twice gives the same result.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.
- Pinned the publish workflow actions and hash-pinned its build tools.

## 1.1.0 - 2026-12-23

- Kept the page after a frame tag, and spaces and ampersands in links.
- Dropped styles with a broken string and handled long rel lists faster.

## 1.0.0 - 2026-11-26

Initial release.

- Allowlist HTML sanitization, plain-text extraction, strict URL and inline-style policy controls, audit inspection, and type information.
