# pyhtmlclean

pyhtmlclean takes HTML that somebody else wrote, such as a comment or a post, and returns only the tags, attributes and links you allow. Scripts, event handlers and `javascript:` links are removed.

It needs Python 3.9 or newer and nothing else. It covers the common uses of the deprecated Mozilla `bleach` package.

## Install

```bash
python3 -m pip install pyhtmlclean
```

For a source checkout, use `python3 -m pip install .`.

## Quick start

```python
from pyhtmlclean import sanitize, strip_html

print(sanitize('<p>Hello <strong>world</strong></p><script>alert(1)</script>'))
print(sanitize('<a href="javascript:alert(1)" onclick="alert(2)">x</a>'))
print(sanitize('<a href="/my file.pdf">report</a>'))
print(strip_html('<script>alert(1)</script><p>A &amp; B</p>'))
```

Output:

```text
<p>Hello <strong>world</strong></p>
<a>x</a>
<a href="/my%20file.pdf">report</a>
A & B
```

## Limits

- Cleaned HTML is safe to put in the body of a page. It is not safe inside a script, a style block or an unquoted attribute.
- Input over 512 KB, 100,000 tokens or 64 nested elements raises an error instead of being cut short. Catch `HtmlCleanError`, or raise the limits in a policy.
- `svg`, `math`, `iframe`, `video`, `audio` and form tags are not in any preset. `svg`, `math` and `iframe` cannot be turned on at all.
- `strip_html` adds no spaces between blocks, so `<p>a</p><p>b</p>` becomes `ab`.
- Plain web addresses in text are not turned into links.
- A long link or `srcset` full of `&` is the slowest input we know: a few seconds at the 512 KB limit. Lower `max_input_bytes` for short texts such as comments.
- The tests compare the output with what the HTML rules say. They do not run a real browser.

The default preset is `prose`. Choose another preset by name:

```python
sanitize('<img src="/x.png" alt="x">', policy='basic')
sanitize('<p>text</p>', policy='strict')
sanitize('<p>text</p>', policy='strip_all')
```

## Presets

| Preset | Purpose |
| --- | --- |
| `strict` | Small text-formatting allowlist for user comments and compact input. |
| `prose` | Default article, table and text structure. No images or embedded media. |
| `basic` | `prose` plus safe image and responsive image elements. |
| `strip_all` | No elements. Useful when only text should remain. |

Dangerous raw-text and embedded elements are never re-enabled by a custom policy. Their content is discarded completely: `script`, `style`, `iframe`, `object`, `embed`, `svg`, `math`, `noscript`, `template`, `textarea`, `title`, `xmp`, `noembed`, `noframes`, `plaintext`, and legacy frame or applet elements.

### Element reference

Each group lists only the elements added at that level. The `strip_all`
preset allows no elements. Attribute and URL restrictions still apply to
every allowed element.

#### strict, prose and basic

| Element | Example use |
| --- | --- |
| `a` | Link to a related article. |
| `abbr` | Identify an abbreviation such as HTML. |
| `b` | Draw attention to a keyword in a product description. |
| `blockquote` | Quote a paragraph from a review. |
| `br` | Separate lines of a postal address. |
| `code` | Show an inline function name. |
| `em` | Stress a word that changes a sentence's meaning. |
| `i` | Set a technical term apart from surrounding prose. |
| `li` | Mark one item in a list. |
| `ol` | List installation steps in order. |
| `p` | Group sentences into a paragraph. |
| `pre` | Preserve indentation in a code sample. |
| `q` | Quote a short phrase within a sentence. |
| `strong` | Flag an important warning. |
| `ul` | List ingredients in no particular order. |

#### prose and basic

| Element | Example use |
| --- | --- |
| `article` | Wrap a self-contained blog post. |
| `aside` | Add a related sidebar. |
| `caption` | Give a table a title. |
| `dd` | Provide the definition of a glossary term. |
| `del` | Mark wording removed in an edit. |
| `details` | Let readers expand a troubleshooting note. |
| `div` | Group related blocks without adding semantics. |
| `dl` | Group a set of terms and definitions. |
| `dt` | Identify a term in a glossary. |
| `figcaption` | Describe a figure. |
| `figure` | Group a code listing with its caption. |
| `footer` | Place author credits at the end of an article. |
| `h1` | Give the page its main heading. |
| `h2` | Introduce a chapter. |
| `h3` | Name a section within a chapter. |
| `h4` | Label a subsection. |
| `h5` | Name a topic under a fourth-level heading. |
| `h6` | Label a detail within a fifth-level topic. |
| `header` | Group a title with its introduction. |
| `hr` | Mark a change of scene in a story. |
| `ins` | Mark text added in a revision. |
| `kbd` | Show a keyboard shortcut. |
| `main` | Identify the primary content of a page. |
| `mark` | Highlight a matching search term. |
| `nav` | Group links in a table of contents. |
| `s` | Show an outdated price. |
| `samp` | Quote output from a command. |
| `section` | Group a chapter and its heading. |
| `small` | Present a copyright notice. |
| `span` | Mark a phrase in another language with lang. |
| `sub` | Write the subscript in a chemical formula. |
| `summary` | Label a collapsible details panel. |
| `sup` | Write the exponent in a power. |
| `table` | Present a comparison of plans. |
| `tbody` | Group the data rows of a table. |
| `td` | Show one value in a data row. |
| `tfoot` | Group summary rows at the bottom of a table. |
| `th` | Identify a row or column heading. |
| `thead` | Group column headings above the data. |
| `tr` | Group the cells in a single row. |
| `u` | Flag a misspelled word. |
| `var` | Identify a variable in a formula. |
| `wbr` | Suggest a line break within a long identifier. |

#### basic only

| Element | Example use |
| --- | --- |
| `img` | Display an illustration with alternative text. |
| `picture` | Group responsive image sources and a fallback image. |
| `source` | Offer an alternative image for a particular screen size inside picture. |

## Custom policies

```python
from pyhtmlclean import Policy, sanitize

policy = Policy(
    elements=['p', 'a', 'strong'],
    attributes={
        '*': ['title'],
        'a': ['href', 'target', 'rel'],
    },
    schemes=['https', 'mailto'],
    clobber_prefix='user-',
)

sanitize('<p><a href="https://example.com" target="_blank">safe</a></p>', policy)
```

Important policy fields:

| Field | Default | Meaning |
| --- | --- | --- |
| `elements` | required | Exact lowercase element allowlist. |
| `attributes` | `{}` | Per-element attribute allowlist. Key `*` applies to all elements. |
| `schemes` | `http`, `https`, `mailto`, `tel` | Allowed URL schemes. |
| `allow_relative_urls` | `True` | Allow relative paths, queries and fragments. When off, `http` and `https` links need `//`, because `https:path` is relative on an https page. |
| `allow_protocol_relative` | `False` | Convert `//host/path` to `https://host/path` only when explicitly enabled. |
| `allow_inline_styles` | `False` | Enable the strict inline CSS sanitizer. |
| `css_properties` | empty | Exact CSS property allowlist required when styles are enabled. |
| `clobber_prefix` | `None` | Prefix allowed `id` and `name` values to reduce DOM clobbering risk. |
| `rel_noopener` | `True` | Add `rel="noopener noreferrer"` to `target="_blank"` links. |
| `max_depth` | `64` | Maximum emitted element nesting depth. |
| `max_tokens` | `100000` | Maximum tokenizer tokens before a typed error. |
| `max_input_bytes` | `524288` | Maximum UTF-8 input size before a typed error. |

Attribute entries ending in `*` are prefix wildcards, so `data-*` can be enabled deliberately. Attribute names containing controls, quotes, `<`, `>`, `/`, `=` or noncharacters are dropped before policy matching, including under a full wildcard. Event handlers, `srcdoc` and `is` are hard-denied even when a broad custom attribute rule exists. URL-bearing attributes such as `formaction` and `xlink:href` are scheme-validated when a custom policy explicitly allows them.

## API

### `sanitize(html, policy='prose')`

Returns canonical sanitized HTML. Text and attribute values are decoded as a browser would decode them, validated, and then fully re-escaped. Non-void self-closing input such as `<div/>` is treated as an opening tag, matching browser behavior, and closed by the serializer. This preserves strict idempotency:

```python
once = sanitize(untrusted)
assert sanitize(once) == once
```

### `Policy` and `Sanitizer`

Reuse a normalized policy when sanitizing many values:

```python
from pyhtmlclean import Sanitizer

cleaner = Sanitizer('strict')
safe_comment = cleaner.sanitize(comment_html)
```

### `strip_html(html)`

Returns decoded plain text with all markup removed. Dangerous element content is discarded rather than unwrapped. Text order and original whitespace are preserved, but layout whitespace is not inferred where the input has none. The result is not HTML-safe. Escape it if it is inserted back into HTML.

### `inspect_html(html, policy='prose')`

Sanitizes once and returns a JSON-compatible audit dictionary:

```python
from pyhtmlclean import inspect_html

report = inspect_html('<p onclick="x">hello</p><!-- hidden -->')
assert report['output'] == '<p>hello</p>'
assert report['attributes_dropped'] == {'onclick': 1}
assert report['comments_removed'] == 1
```

The report includes input and output lengths, token count, allowed and stripped elements, dropped attributes, blocked URL attributes, comments, processing instructions, CDATA sections, doctypes, the count of raw NUL input bytes reported as `nul_bytes_removed`, and dropped raw-text character counts.

### `audit_html(html, policy='prose')`

Does the same and returns an `AuditReport`, a frozen dataclass, so that type checkers and editors know the fields:

```python
from pyhtmlclean import audit_html

report = audit_html('<p onclick="x">hello</p>')
assert report.output == '<p>hello</p>'
assert report.attributes_dropped == {'onclick': 1}
```

The fields have the names and types of the `inspect_html` dictionary, and `report.as_dict()` returns that dictionary.

## URL hardening

`href`, `src`, `action`, `poster`, `cite`, `background`, `formaction`, `longdesc`, `xlink:href`, `ping`, `attributionsrc`, `data`, `codebase`, `usemap`, `dynsrc`, `lowsrc` and `srcset` are URL-aware. Before the scheme is checked, values are entity-decoded with HTML attribute-value rules and ASCII controls, tabs, newlines and non-ASCII whitespace are removed. Plain spaces at the ends are trimmed, and a plain space inside a link is written as `%20`. This blocks direct and obfuscated forms of `javascript:`, `vbscript:`, `data:`, `file:`, `blob:` and every other scheme not in the explicit allowlist. The five dangerous schemes are hard-blocked even if a custom policy names them.

Examples that are blocked:

```text
javascript:alert(1)
jav&#x09;ascript:alert(1)
&#106;avascript:alert(1)
java\nscript:alert(1)
javascript&colon;alert(1)
```

`srcset` candidates are parsed after the single attribute decode performed by HTML parsing and are validated individually. Empty canonical URLs, trailing commas and descriptor promotion are rejected, and the serialized candidate list must reparse to exactly the validated list. One invalid or dangerous candidate causes the whole `srcset` attribute to be dropped, avoiding browser error-recovery differences. `ping` and `attributionsrc` are treated as ASCII-whitespace-separated URL lists, matching HTML token boundaries, and one invalid or dangerous URL causes the whole attribute to be dropped. URL lists are split after the same single attribute decode; deeper entity decoding is used only inside each token's URL security check, so nested references cannot create additional list entries. The attribute decoder preserves numeric references to U+000B and follows the HTML legacy named-reference rule for attribute values, so those references cannot erase a token or rewrite a query. Raw NULs in URL-list attribute input are replaced with U+FFFD before that decode, matching HTML attribute tokenization, and are never deleted into a synthetic separator. Each emitted URL value must be a fixed point of the same validation, so a canonical value that would change, become empty, or become unsafe on the next pass is rejected. For single URL attributes, that fixed point is checked against the exact spelling produced by the attribute serializer and read back on a later pass. Because an explicitly empty `formaction` submits to the document URL instead of the owning form's action, it is rejected when `allow_relative_urls` is false. A bare `#` placeholder is exempted from relative URL policy only for `href` on `<a>` or `<area>`. Protocol-relative rewrites are emitted as `https:` only when the `https` scheme itself is allowed.

## Inline CSS

Inline styles are always stripped unless both conditions are true:

1. `allow_inline_styles=True`
2. `css_properties` contains an exact property allowlist

The CSS sanitizer is conservative. It rejects `expression()`, `url()`, `@import`, `behavior`, `-moz-binding`, script URL schemes, CSS escapes, custom properties, `var()`, `env()`, malformed declarations and unknown properties. If any declaration is unsafe or disallowed, the entire `style` attribute is omitted.

```python
policy = Policy(
    elements=['p'],
    attributes={'p': ['style']},
    allow_inline_styles=True,
    css_properties={'color', 'text-align'},
)
```

## mXSS and parser hardening

The sanitizer removes HTML comments including `--!>` forms, processing instructions, CDATA sections and doctypes. NUL bytes are never deleted before tokenization, so they cannot fuse malformed character references. Raw NULs in text and attribute values are replaced with U+FFFD before validation and serialization, matching browser input handling, so serialized output contains no raw NUL bytes and needs no cleanup after validation. Foreign-content vectors in SVG and MathML, template breakout vectors, raw-text confusion and malformed markup cannot survive because output is serialized from scratch instead of copying input markup.

The tokenizer consumes raw-text regions in disjoint linear scans. It does not lowercase or rescan the whole document for each region. Resource limits raise typed errors:

- `InputTooLargeError` with code `INPUT_TOO_LARGE`
- `TokenLimitError` with code `TOKEN_LIMIT_EXCEEDED`
- `DepthLimitError` with code `MAX_DEPTH_EXCEEDED`

All are subclasses of `HtmlCleanError`.

## Migrating from bleach

Basic migration:

```python
# Before
# import bleach
# clean = bleach.clean(html, tags={'p', 'a', 'b'}, attributes={'a': {'href'}}, protocols={'https'})

from pyhtmlclean import Policy, sanitize

policy = Policy(
    elements={'p', 'a', 'b'},
    attributes={'a': {'href'}},
    schemes={'https'},
)
clean = sanitize(html, policy)
```

Mapping notes:

| bleach concept | pyhtmlclean equivalent |
| --- | --- |
| `tags` | `Policy(elements=...)` |
| `attributes` | `Policy(attributes=...)` with exact names or prefix entries such as `data-*` |
| `protocols` | `Policy(schemes=...)` without trailing colons |
| `strip=True` | Default behavior for ordinary disallowed elements: unwrap the tag and keep safe text |
| `strip_comments=True` | Always enabled |
| `css_sanitizer` | `allow_inline_styles=True` plus `css_properties` |
| `bleach.clean` | `sanitize` |
| text extraction | `strip_html` |

Important differences from bleach:

- Output is canonical and strictly idempotent.
- `target="_blank"` gains `noopener noreferrer` unless `rel_noopener=False`.
- `srcset` is URL-aware.
- `svg` and `math` content is always dropped because foreign-namespace mutation XSS is outside the safe subset.
- Protocol-relative URLs are blocked unless explicitly enabled, in which case they are canonicalized to `https:`.
- Linkification is not included. `pyhtmlclean` deliberately focuses on sanitization only.

## Framework examples

### FastAPI

```python
from fastapi import FastAPI
from pydantic import BaseModel
from pyhtmlclean import sanitize

app = FastAPI()

class CommentIn(BaseModel):
    body: str

@app.post('/comments')
def create_comment(comment: CommentIn):
    safe_body = sanitize(comment.body, 'prose')
    return {'body': safe_body}
```

### Django

```python
from django import forms
from pyhtmlclean import sanitize

class CommentForm(forms.Form):
    body = forms.CharField()

    def clean_body(self):
        return sanitize(self.cleaned_data['body'], 'prose')
```

Django templates autoescape variables. Store the sanitized HTML separately and mark it safe only after this sanitization boundary.

### Flask

```python
from flask import Flask, request, jsonify
from pyhtmlclean import sanitize

app = Flask(__name__)

@app.post('/comments')
def create_comment():
    body = request.get_json(force=True).get('body', '')
    return jsonify({'body': sanitize(body, 'prose')})
```

## Security boundary

Sanitized output is meant for insertion into an HTML body context. Do not place it inside a script, style block, event handler or unquoted attribute. Use a strict Content Security Policy as defense in depth. Keep custom policies narrow: every allowlisted element or attribute expands the attack surface.
