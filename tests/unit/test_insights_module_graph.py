import json

import pytest

from codespyglass.insights.brief import structure_signals
from codespyglass.insights.module_graph import (
    _cycles,
    _expand_rust,
    _feedback_edges,
    assign_modules,
    build_module_graph,
    collect_imports,
)
from codespyglass.insights.path_roles import source_role

STRUCTURE = {"projects": [{"id": "root", "path": "."}]}


def _project(tmp_path, sources):
    files = []
    for path, text in sources.items():
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        files.append(
            {
                "path": path,
                "loc": text.count("\n") + 1,
                "language": "x",
                "is_binary": False,
                "file_category": "dependency_metadata"
                if path.endswith(("Cargo.toml", "package.json"))
                else "source_code",
            }
        )
    return files


def _edges(graph):
    return {(edge["source"], edge["target"]): edge for edge in graph["edges"]}


def test_python_imports_connect_modules_and_report_cycles_with_a_cut_candidate(tmp_path):
    files = _project(
        tmp_path,
        {
            "app/api/routes.py": "from app.core import models\nfrom app.core.models import X\n"
            "import app.db.store\nimport os\n",
            "app/core/models.py": "from ..db import store\n",
            "app/db/store.py": "from app.core.models import X  # back reference\n",
            "app/db/__init__.py": "",
            "tests/test_api.py": "from app.api import routes\n",
        },
    )
    graph = build_module_graph(tmp_path, files, STRUCTURE)
    edges = _edges(graph)

    assert graph["status"] == "completed"
    assert ("app/api", "app/core") in edges and ("app/api", "app/db") in edges
    assert graph["cycles"] == [["app/core", "app/db"]]
    assert edges[("app/core", "app/db")]["in_cycle"] and edges[("app/db", "app/core")]["in_cycle"]
    # Exactly one of the two opposing edges is proposed as the dependency to remove.
    assert edges[("app/core", "app/db")]["feedback"] != edges[("app/db", "app/core")]["feedback"]
    assert not edges[("app/api", "app/core")]["in_cycle"]
    tests = next(module for module in graph["modules"] if module["id"] == "tests")
    assert tests["is_test"] and tests["fan_out"] == 1
    assert graph["coverage"]["imports_external_or_unresolved"] == 1  # `import os`


def test_rust_typescript_and_csharp_imports_resolve_inside_the_project(tmp_path):
    files = _project(
        tmp_path,
        {
            "Cargo.toml": '[package]\nname = "my-crate"\n',
            "src/main.rs": "use crate::db::{pool::Pool, self};\nuse serde::Serialize;\n",
            "src/db/mod.rs": "pub mod pool;\n",
            "src/db/pool.rs": "use super::super::config::Settings;\n",
            "src/config.rs": "pub struct Settings;\n",
            "tests/it.rs": "use my_crate::db::pool::Pool;\n",
            "web/package.json": '{"name": "web"}',
            "web/src/pages/home.tsx": "import { Button } from '../ui/button';\n"
            "import x from '@/lib/api';\nimport React from 'react';\n",
            "web/src/ui/button.tsx": "export const Button = 1;\n",
            "web/src/lib/api.ts": "export default 1;\n",
            "svc/Api/Controller.cs": "using Company.Domain;\nusing System.Text;\n"
            "namespace Company.Api;\n",
            "svc/Domain/Order.cs": "namespace Company.Domain\n{\n}\n",
        },
    )
    edges = _edges(build_module_graph(tmp_path, files, STRUCTURE))

    assert ("src", "src/db") in edges
    assert ("src/db", "src") in edges  # pool.rs -> config.rs via super::super
    assert ("tests", "src/db") in edges  # crate name with hyphen resolves to its own source
    assert ("web/src/pages", "web/src/ui") in edges and ("web/src/pages", "web/src/lib") in edges
    assert ("svc/Api", "svc/Domain") in edges


def test_graph_records_paths_and_counts_but_never_source_text(tmp_path):
    files = _project(
        tmp_path,
        {
            "a/one.py": "from b import two\nAPI_KEY = 'super-secret-value'\n",
            "b/two.py": "VALUE = 'another-private-literal'\n",
        },
    )
    text = json.dumps(build_module_graph(tmp_path, files, STRUCTURE))

    assert "super-secret-value" not in text and "another-private-literal" not in text
    assert '"from": "a/one.py"' in text


def test_missing_unsupported_and_empty_inputs_degrade_without_raising(tmp_path):
    files = _project(
        tmp_path, {"a/one.py": "import b.two\n", "b/two.py": "", "c/q.sql": "select 1"}
    )
    files.append(
        {"path": "gone/x.py", "loc": 1, "is_binary": False, "file_category": "source_code"}
    )
    files.append({"path": "../escape.py", "loc": 1, "is_binary": False,
                  "file_category": "source_code"})  # fmt: skip

    graph = build_module_graph(tmp_path, files, STRUCTURE)
    empty = build_module_graph(tmp_path, [], STRUCTURE)

    assert graph["status"] == "partial"
    assert graph["coverage"]["files_unreadable"] == 2
    assert graph["coverage"]["files_unsupported_language"] == 1
    assert ("a", "b") in _edges(graph)
    assert empty["status"] == "unavailable" and empty["modules"] == []


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("crate::a::b", ["crate::a::b"]),
        ("crate::a::{b, c::{d as e, f}, g::*}", ["crate::a::b", "crate::a::c::d", "crate::a::c::f",
                                                 "crate::a::g::*"]),
        ("std::io::Read as _", ["std::io::Read"]),
    ],
)  # fmt: skip
def test_rust_use_trees_expand_to_plain_paths(spec, expected):
    assert _expand_rust(spec) == expected


def test_feedback_edges_prefer_cutting_the_lightest_dependency():
    weights = {("a", "b"): 9, ("b", "c"): 7, ("c", "a"): 1}

    assert _feedback_edges(["a", "b", "c"], weights) == {("c", "a")}


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("app/src/server.ts", "production"),
        ("web/src/lib/a.test.ts", "test"),
        ("tests/test_x.py", "test"),
        ("web/vite.config.ts", "build-config"),
        ("web/vitest.config.mts", "build-config"),
        ("next.config.js", "build-config"),
        ("rollup.config.mjs", "build-config"),
        ("scripts/gen.ts", "tooling"),
        ("web/scripts/check.ts", "tooling"),
        ("app/tools/lib/x.py", "tooling"),
        ("app/src/scriptsy/x.ts", "production"),
    ],
)
def test_source_role_classifies_each_importing_file(path, role):
    assert source_role(path) == role


MONOREPO = {
    "app/src/core/a.ts": "import { b } from '../feature/b';\n",
    "app/src/feature/b.ts": "export const b = 1;\n",
    "web/src/view/page.ts": "import { b } from '../../../app/src/feature/b';\n",
    "web/src/view/page.test.ts": "import { slug } from '../../../scripts/lib/slug.mjs';\n",
    "web/vite.config.ts": "import { slug } from '../scripts/lib/slug.mjs';\n",
    "scripts/lib/slug.mjs": "import { page } from '../../web/src/view/page';\n"
    "export const slug = 1;\n",
    "scripts/gen.ts": "import { a } from '../app/src/core/a';\n"
    "import { page } from '../web/src/view/page';\n",
}


def test_tests_and_build_scripts_alone_do_not_close_a_production_cycle(tmp_path):
    files = _project(tmp_path, MONOREPO)
    graph = build_module_graph(tmp_path, files, STRUCTURE)
    edges = _edges(graph)
    module_of = {module["id"] for module in graph["modules"]}

    # Without the role filter the test file and the tooling script would close a loop.
    assert edges[("web/src/view", "scripts/lib")]["roles"] == {"test": 1}
    assert edges[("scripts/lib", "web/src/view")]["roles"] == {"tooling": 1}
    every_edge = [(edge["source"], edge["target"]) for edge in graph["edges"]]
    assert _cycles(sorted(module_of), every_edge) == [["scripts/lib", "web/src/view"]]
    assert graph["cycles"] == []
    assert not any(edge["in_cycle"] or edge["feedback"] for edge in graph["edges"])
    non_production = graph["non_production_edges"]
    assert non_production["count"] >= 3
    assert non_production["by_role"]["tooling"] >= 1
    assert non_production["by_role"]["test"] + non_production["by_role"]["build-config"] >= 1
    tooling_edges = [edge for edge in graph["edges"] if not edge["production"]]
    assert all(example["role"] != "production" for e in tooling_edges for example in e["examples"])
    assert "(root)" not in module_of

    signals = structure_signals(graph, [], None, [])
    flow = next(s for s in signals if s.area == "architecture")
    assert flow.title == "Module dependencies flow one way" and flow.level == 5
    assert (
        f"{non_production['count']} further edges from tests, build configuration and tooling "
        "scripts join these modules; not graded." in flow.detail
    )


def test_a_real_production_cycle_is_still_reported_and_graded(tmp_path):
    files = _project(
        tmp_path,
        {
            **MONOREPO,
            "app/src/feature/b.ts": "import { a } from '../core/a';\nexport const b = 1;\n",
        },
    )
    graph = build_module_graph(tmp_path, files, STRUCTURE)
    edges = _edges(graph)

    assert graph["cycles"] == [["app/src/core", "app/src/feature"]]
    assert edges[("app/src/core", "app/src/feature")]["in_cycle"]
    assert edges[("app/src/core", "app/src/feature")]["roles"] == {"production": 1}
    signals = structure_signals(graph, [], None, [])
    cycle = next(s for s in signals if s.area == "architecture")
    assert cycle.title == "Modules depend on each other in a cycle" and cycle.level == 3
    assert "not graded" in cycle.detail


def test_files_in_a_top_level_folder_take_that_folder_as_their_module(tmp_path):
    # Over 40 files, so a folder this small is kept with its parent instead of splitting.
    sources = {f"app/src/m{index}.py": "x = 1\n" * 50 for index in range(45)}
    sources |= {"scripts/x.ts": "export const x = 1;\n", "setup.py": "y = 1\n"}
    graph = build_module_graph(tmp_path, _project(tmp_path, sources), STRUCTURE)
    assignments = assign_modules(_project(tmp_path, sources), STRUCTURE)

    assert assignments["scripts/x.ts"][0] == "scripts"
    assert assignments["setup.py"][0] == "(root)"
    assert {"scripts", "(root)"} <= {module["id"] for module in graph["modules"]}


def test_production_imports_of_a_tooling_folder_are_a_layering_note_not_a_cycle(tmp_path):
    files = _project(
        tmp_path,
        {
            "app/src/services/tree.ts": "import { walk } from '../../../scripts/lib/walk.mjs';\n",
            "app/src/main.ts": "import { tree } from './services/tree';\n",
            "scripts/lib/walk.mjs": "export const walk = 1;\n",
            "scripts/build.ts": "import { tree } from '../app/src/services/tree';\n",
        },
    )
    graph = build_module_graph(tmp_path, files, STRUCTURE)

    assert graph["cycles"] == []
    [note] = graph["layering_notes"]
    assert note["target"].startswith("scripts") and note["imports"] == 1
    assert note["examples"] == [{"from": "app/src/services/tree.ts", "to": "scripts/lib/walk.mjs"}]
    signals = structure_signals(graph, [], None, [])
    flow = next(s for s in signals if s.area == "architecture")
    assert "layering note, not graded" in flow.detail
    assert any("layering note" in example["detail"] for example in flow.examples)


def test_c_includes_resolve_against_include_roots_and_link_their_modules(tmp_path):
    files = _project(
        tmp_path,
        {
            "include/linux/proc_fs.h": "#include <linux/types.h>\n",
            "include/linux/types.h": "",
            "include/uapi/linux/types.h": "",
            "include/uapi/linux/magic.h": "",
            "fs/super.c": "#include <linux/magic.h>\n",
            "vendor/include/stdio.h": "",
            "tools/include/linux/types.h": "",
            "fs/proc/internal.h": "#include <linux/proc_fs.h>\n",
            "fs/proc/generic.c": '#include <linux/proc_fs.h>\n#  include "internal.h"\n'
            "#include <stdio.h>\n",
            "tools/perf/main.c": "#include <linux/types.h>\n",
            "lib/util.cpp": '#include "src/core.hpp"\n',
            "src/core.hpp": "",
        },
    )
    files.append({"path": "b/q.sql", "loc": 1, "language": "x", "is_binary": False,
                  "file_category": "source_code"})  # fmt: skip
    (tmp_path / "b/q.sql").parent.mkdir()
    (tmp_path / "b/q.sql").write_text("select 1", encoding="utf-8")
    structure = {"projects": [{"id": "root", "path": "."}]}
    assigned = assign_modules(files[:-1], structure)
    modules = {path: module for path, (module, _, _) in assigned.items()}

    graph = build_module_graph(tmp_path, files, structure)
    examples = {
        (example["from"], example["to"]) for edge in graph["edges"] for example in edge["examples"]
    }

    assert ("fs/proc/generic.c", "include/linux/proc_fs.h") in examples
    assert ("fs/proc/internal.h", "include/linux/proc_fs.h") in examples
    # The nearest include root wins: `tools/include` for a file under `tools/`.
    assert ("tools/perf/main.c", "tools/include/linux/types.h") in examples
    # `include` is shallower than `include/uapi`, so it holds `<linux/types.h>`.
    scan = collect_imports(tmp_path, files, structure)
    assert scan.targets["include/linux/proc_fs.h"] == ["include/linux/types.h"]
    assert ("lib/util.cpp", "src/core.hpp") in examples
    # `include/uapi` is a root too, for headers that exist only there.
    assert scan.targets["fs/super.c"] == ["include/uapi/linux/magic.h"]
    # Another subtree's include folder never serves this file: <stdio.h> stays external.
    assert scan.targets["fs/proc/generic.c"] == ["include/linux/proc_fs.h", "fs/proc/internal.h"]
    assert graph["coverage"]["files_unsupported_language"] == 1  # only the SQL file
    assert graph["coverage"]["imports_external_or_unresolved"] == 1  # <stdio.h>
    assert (modules["fs/proc/generic.c"], modules["include/linux/proc_fs.h"]) in _edges(graph)


def test_c_include_uses_only_include_folders_that_serve_the_including_file(tmp_path):
    files = _project(
        tmp_path,
        {
            "arch/x86/include/asm/io.h": "",
            "arch/arm/include/asm/io.h": "",
            "arch/x86/include/asm/only_x86.h": "",
            "include/asm/io.h": "",
            "include/linux/a.h": "#include <linux/a.h>\n",
            "tools/include/linux/a.h": "",
            "kernel/core.c": "#include <asm/io.h>\n#include <asm/only_x86.h>\n",
            "src/include/postgres.h": "",
            "src/include/stdio.h": "",
            "third_party/include/zlib.h": "",
            "contrib/foo/foo.c": '#include "postgres.h"\n#include <zlib.h>\n',
            "src/backend/x.c": "#include <stdio.h>\n",
            "tools/include/asm/barrier.h": "",
            "arch/x86/include/asm/barrier.h": "",
            "tools/include/linux/only_tools.h": "",
            "kernel/sched/core.c": "#include <asm/barrier.h>\n#include <linux/only_tools.h>\n",
            "arch/x86/boot/setup.c": "#include <asm/io.h>\n",
        },
    )

    scan = collect_imports(tmp_path, files, STRUCTURE)

    # A top-level `include` serves every file; `arch/x86/include` only `arch/x86/...`.
    assert scan.targets["kernel/core.c"] == ["include/asm/io.h"]
    assert scan.external_counts["kernel/core.c"] == 1  # only_x86.h is not its header
    assert scan.targets["arch/x86/boot/setup.c"] == ["arch/x86/include/asm/io.h"]
    # A lone top-level folder's include root serves the rest of the tree; a vendored one does not.
    assert scan.targets["contrib/foo/foo.c"] == ["src/include/postgres.h"]
    assert scan.targets["src/backend/x.c"] == ["src/include/stdio.h"]
    # Tooling roots never serve other code, and an arch-specific header is not guessed.
    assert scan.targets["kernel/sched/core.c"] == []
    # A header that includes its own path is not linked to another tree's copy.
    assert scan.targets["include/linux/a.h"] == []


def test_c_include_prefers_an_own_root_even_when_a_fallback_root_is_indexed_first(tmp_path):
    files = _project(
        tmp_path,
        {
            "bench/include/linux/bitops.h": "",
            "include/linux/bitops.h": "",
            "tools/include/linux/bitops.h": "",
            "kernel/x.c": "#include <linux/bitops.h>\n",
        },
    )

    scan = collect_imports(tmp_path, files, STRUCTURE)

    # `bench/include` sorts first and a tooling copy exists, but the top-level `include`
    # serves `kernel/` directly, so it still wins.
    assert scan.targets["kernel/x.c"] == ["include/linux/bitops.h"]
