# Good first issues

Starter tasks for new contributors. Each is scoped to one file or one focused behavior.

1. **Add a typed `AuditReport` dataclass** beside `inspect_html` while keeping the dictionary API unchanged.
2. **Document every preset element** in the README with one short use case per element.
3. **Add a benchmark script** under `scripts/` using only stdlib `timeit` for repeated script-region input.
4. **Add mutation tests for list implied closes** covering nested formatting inside `li` elements.
5. **Add table structure tests** for `thead`, `tbody`, `tfoot`, missing `tr` closes and stray end tags.
6. **Add a `pyhtmlclean.__main__` command** that reads stdin, sanitizes with a named preset and writes stdout.
7. **Add tests for non-ASCII element and attribute names** to prove they never bypass the allowlist.
8. **Expand CSS tests for quoted semicolons** and parentheses inside safe declaration values.
9. **Add a policy serialization helper** that converts a `Policy` into plain JSON-compatible data.
10. **Write `docs/threat-model.md`** describing attacker capabilities, protected contexts and non-goals.
11. **Add fuzz seed corpus files** under `tests/corpus/` and a loader that checks idempotency without network access.
12. **Improve inspect counters** by separating hard-denied attributes from attributes missing from the allowlist.
13. **Add migration examples for Django templates and Flask view functions** to the README migration section.
14. **Expand `SECURITY.md`** with a coordinated disclosure timeline and accepted proof-of-concept formats.

All tasks must keep the zero dependency rule and the Python 3.9 syntax floor. Add tests with every change.
