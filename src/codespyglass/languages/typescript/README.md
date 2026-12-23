# TypeScript language pack

This pack uses `tree-sitter-typescript` 0.23.2 and Tree-sitter 0.25.2. Extensions
are `.ts`, `.mts`, `.cts`, and `.tsx`; `.tsx` selects the TSX grammar. Declaration
files (`.d.ts`, `.d.mts`, `.d.cts`) use the TypeScript grammar and are measured
like other TypeScript; their signatures have no executable body, so they add no
function metrics. File classification keeps them as `source_code` (their LOC is
counted: a hand-written declaration is part of the API surface) with a basis that
names them as declarations, and the cryptography review checks them only for
hard-coded key literals
([security analysis](../../../../docs/SECURITY_ANALYSIS.md#secrets-and-cryptography-review)). The pinned grammar (the newest
release on PyPI) cannot parse an import type query in some positions, such as
`importOriginal<typeof import("./x")>()`, `x as unknown as import("./x").T[]` or
`useQuery<import("./x").T[]>()`, nor a bare `&` in JSX text. Such small, bounded
gaps are measured as `recovered`: functions containing them are excluded and the
first unparsed line is reported ([parse status](../../../../docs/LANGUAGE_BUNDLE_SPEC.md#parse-status-and-recovered-files)). Other error-recovered input
is unavailable. No target code or project tooling runs.

`complexity.py` reuses the [JavaScript executable syntax profile](../javascript/README.md)
so the same control structures receive the same measurements. Type declarations,
conditional types, overload signatures, interface methods, and abstract
signatures have no executable body and are excluded. Typed functions, methods,
generators, arrows, and JSX expressions are measured. The parser does not
type-check or resolve project configuration; a parsed file is not a claim of
TypeScript compiler validity. Experimental syntax outside the pinned grammar
is unavailable.

`security.py` reuses the same three narrow JavaScript/Node API rules with
separate IDs `SEC-TS-EVAL-001`, `SEC-TS-FUNCTION-001`, and `SEC-TS-SHELL-001`.
Rules have the same syntax-only limits, static import/require support,
shadowing/reassignment gaps, and privacy guarantees documented in the JavaScript
pack. TypeScript types provide no proof of input safety. API candidates do not
establish exploitability or count as a security coverage percentage.

Synthetic examples and exact expectations are in
`tests/fixtures/languages/typescript/conformance.json`; focused tests are in
`tests/unit/test_language_javascript_typescript.py`. The TSX fixture verifies
grammar selection, and a separate fixture verifies declarations and conditional
types do not become executable function metrics.

References:

- [TypeScript/TSX grammar and MIT license](https://github.com/tree-sitter/tree-sitter-typescript)
- [TypeScript functions and overloads](https://www.typescriptlang.org/docs/handbook/2/functions.html)
- [TypeScript JSX syntax](https://www.typescriptlang.org/docs/handbook/jsx.html)
- [JavaScript pack rule references](../javascript/README.md)
