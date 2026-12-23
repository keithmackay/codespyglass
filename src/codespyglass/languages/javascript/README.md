# JavaScript language pack

This pack measures JavaScript and JSX syntax with `tree-sitter-javascript` 0.25.0
and Tree-sitter 0.25.2. Extensions are `.js`, `.mjs`, `.cjs`, and `.jsx`.
Files must parse completely; error recovery is rejected. No target code,
dependencies, package scripts, or build tools are executed.

`complexity.py` maps executable syntax to the shared complexity profile. It
measures functions, generators, methods, and arrow functions separately. Each
function begins at one; `if`, loops, `catch`, ternary expressions, nondefault
switch cases, and each `&&`/`||` add one. `??`, optional chaining, type syntax,
comments, and literal text add nothing. Nested function/class decisions do not
increase the enclosing function's result. An `else if` adds a decision at the
same control nesting depth. Switch statements increase nesting; case labels
do not. Function physical span includes its declaration and closing line.
Callbacks of the test-suite functions `describe`, `context` and `suite` (also
with `.only`, `.skip`, `.todo`, `.concurrent`, `.sequential` or `.each`) are
containers and are not measured or counted; the `it`/`test` callbacks and helpers
inside them are. The match is by name only.
This is a syntax profile, not a complete control-flow graph or a quality score.

`security.py` reports three API candidates:

| Rule | Recognized syntax | Limits |
|---|---|---|
| `SEC-JS-EVAL-001` | Direct `eval(...)` call | Aliases, properties, and indirect eval unsupported. |
| `SEC-JS-FUNCTION-001` | Direct `Function(...)` or `new Function(...)` | Aliases and property-based constructors unsupported. |
| `SEC-JS-SHELL-001` | `exec`/`execSync` bound by static ES imports or `require` from `child_process`/`node:child_process` | Named/default/namespace imports and simple require destructuring supported; dynamic imports, computed properties, re-exports, later aliases, and spawn options unsupported. |

Bindings are matched syntactically across the file. Lexical shadowing,
reassignment, runtime values, data flow, input trust, reachability, and
exploitability are not resolved. A reported API call is a review candidate,
not proof of a vulnerability. Reports contain rule IDs and line numbers, never
source excerpts, function names, command arguments, or literal values.

Synthetic examples and exact expectations are in
`tests/fixtures/languages/javascript/conformance.json`; focused tests are in
`tests/unit/test_language_javascript_typescript.py`. Grammar coverage follows
the pinned parser rather than guaranteeing support for every ECMAScript version.
Framework templates in `.vue`/`.svelte` and embedded HTML scripts are unsupported.

References:

- [JavaScript grammar and MIT license](https://github.com/tree-sitter/tree-sitter-javascript)
- [ECMAScript eval definition](https://tc39.es/ecma262/multipage/global-object.html#sec-eval-x)
- [ECMAScript Function constructor definition](https://tc39.es/ecma262/multipage/fundamental-objects.html#sec-function-constructor)
- [Node.js child process APIs](https://nodejs.org/api/child_process.html)
