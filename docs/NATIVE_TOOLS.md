# Reviewed native optional tools

The guided setup and `codespyglass tools available PATH` offer the reviewed native
subset, not every candidate in the broader tool catalog. The older container
proposal stays inert. No catalog entry alone authorizes execution.

`codespyglass tools prepare ID...` is an explicit download/installation step.
`codespyglass scan PATH --extra-tool ID` runs only already prepared tools and never
downloads a missing executable. Missing, unsupported, invalid or incomplete
tools yield visible status records while core analysis continues. With
`CODESPYGLASS_OFFLINE=1`, preparation reuses verified cached tools and never downloads
missing ones. Advisory/license network choices remain explicit scan options.

## Pins and profiles

`src/codespyglass/data/native-tools-v1.json` records exact versions, platform-specific
official asset URLs/SHA-256 digests and upstream license references. Reviewed
profiles currently use OSV-Scanner 2.7.1, Gitleaks 8.30.1, scc 4.1.0, Ruff 0.17.6,
Hadolint 2.15.1 and Bandit 1.9.4. Bandit uses an isolated environment with the full
hashed wheel lock in `bandit-1.9.4-requirements.lock`; source builds are disabled.
The bootstrap pins uv 0.13.10 and Python 3.12.12 separately.

Only enumerated platform assets are installed. Native archive hashes are verified
before extraction; subsequent use checks the executable/cache integrity marker.
Bandit also checks its environment tree and the trusted CodeSpyglass interpreter
reference. Neither versions nor architectures are silently substituted. Upstream
license metadata is provenance, not legal approval of every component/rule.

| Profile | Managed static command policy |
|---|---|
| Ruff | Isolated settings, no cache/fixes, selected E4/E7/E9/F correctness rules, JSON output |
| Bandit | Fresh pinned environment, isolated Python, owned YAML/INI settings, ignore source suppression pragmas, JSON output |
| Gitleaks | Current-file snapshot only, owned default-rules config and ignore policy, 100% output redaction, no archive/recursive decoding or credential verification |
| scc | Owned snapshot, project ignore/config discovery disabled; independent scoped counts with built-in exclusions disclosed |
| Hadolint | Owned settings, no suppression pragmas, JSON output; original Dockerfile/ShellCheck rule references retained |
| OSV | Existing CodeSpyglass advisory/license adapter and original coverage; no duplicate external findings |

The profile does not execute target packages, builds, tests, templates or plugins.
Inputs are bounded regular text copies with relative paths; symlinks, oversized
files, tool config/ignore policy and credential-file inputs outside the reviewed
profile are not passed through. Each omission remains explicit. The copy holds at
most `--tool-max-files` files (default 50,000) and `--tool-max-bytes` bytes (default
512 MiB), and no file over `--tool-max-file-bytes` (default 2 MiB; 64 KiB to 256 MiB,
no larger than `--tool-max-bytes`). A raised per-file cap copies larger files, which
uses more memory while each is read and more temporary disk. Files are copied
first-party first (source, configuration and metadata; then tests, documentation
and assets; then generated; then declared-vendored and third-party), by the same
path classification as the inventory's file categories. Target working
files are never modified. Tool environments and output/temporary files are owned
by CodeSpyglass outside the selected folder.

Native processes retain host privileges. Clean environments, input copies and
wall-time/output bounds (plus CPU/file-size bounds on POSIX) reduce exposure but
do not establish an OS sandbox or network denial. The current profiles intend offline static analysis; only the
explicit metadata profile uses the network during scanning. Runtime/license/data
download behavior must remain visible and reproducible.

## Result contract

JSON adds `external_tool_contract_version: "1.0"` and `external_tool_runs`.
Each normalized run retains tool/version/license, status/reason, original rule
and severity, safe relative file/line, overview references, descriptive metrics,
elapsed time, matched/supplied/omitted file counts, configuration and adapter
provenance, execution/network boundary and limitations. Snapshot runs also record
`snapshot_limits` (the `max_files`, `max_file_bytes` and `max_snapshot_bytes` caps
used), `snapshot_bytes`, `omitted_by_limit` (`files`, `file_bytes`,
`snapshot_bytes`), `omitted_by_policy`, `unreadable_files`,
`first_party_eligible_files`, `first_party_scanned_files`,
`first_party_omitted_files`, `first_party_omitted_by_limit`,
`first_party_coverage_percent` (scanned over eligible first-party text files; binary
and policy-omitted files are not eligible) and `snapshot_priority` (tier order with
matched and scanned counts). A run that hit a limit is partial and its `reason`
names each limit with its count. A secret-scanning run (Gitleaks) that omitted
first-party files carries `coverage_limitation`, listed first in its limitations and
shown in the Security area of the brief. Supplied files are not a
claim that every tool parsed every file. Unsupported upstream records and safety
limits cause partial coverage.

Adapters drop secret matches, source snippets, raw logs, private executable paths
and arbitrary interpolated diagnostic messages. Shareable descriptions come from
owned rule/profile explanations. Complete normalized records remain available in
the report evidence browser; previews are explicitly bounded. Original tool
severities do not become CodeSpyglass metric grades, and overlapping tools do not
silently inflate a blended score.

## SonarQube Community Build (opt-in)

`codespyglass tools prepare sonarqube` and `codespyglass scan PATH --extra-tool
sonarqube` add SonarQube's own metrics as a separate report section. It is never
part of the default scan, and the guided setup lists it as opt-in only: it is not
pre-selected and answering "yes" to the tool question does not include it.

**Cost.** Preparation downloads about 0.9 GB (SonarQube Community Build
26.12.0.136340, 880,082,796 bytes, plus SonarScanner CLI 8.3.1.16491, 10,247,193
bytes) and unpacks about 1 GB into the tool cache. Each scan starts a Java server
(about 4 GB of memory: SonarQube's default heaps are 1 GB web, 1.5 GB compute
engine and 512 MB search, plus 1.5 GB for the scanner), needs about 3 GB free in
the temporary folder and usually takes several minutes. Time limits: 10 minutes for
server start, 30 for the scanner, 20 for the compute engine.

**Pins.** `src/codespyglass/data/sonarqube-v1.json` holds the URLs, exact sizes and
SHA-256 digests copied from SonarSource's published `.sha256` files on
binaries.sonarsource.com (the archives were not downloaded to compute them). The
archives are platform-independent; downloads must come from that host over HTTPS,
match the pinned size and digest, and unpack without links, escapes or oversize
members. Each scan re-checks a digest of every installed file and refuses an
installation with changed or extra files (only SonarQube's `data`, `temp` and
`logs` folders are ignored; a run never uses them).

**Java.** SonarQube Community Build needs Java 21 or 25. The pinned archive ships
Eclipse Temurin 21 JREs under `jres/` for macOS (arm64, x64), Linux (glibc arm64,
x64) and Windows x64; preparation unpacks the one for this platform, covered by
the same archive digest, so no separate Java download or administrator access is
needed. Without a bundled JRE (other platforms) CodeSpyglass uses `JAVA_HOME`, then
`java` on PATH. A missing or older Java is an explicit "not run" state such as
"SonarQube not run: Java 21 or newer not found", never a silent skip. A user-folder
JDK unpacked from a zip works without administrator rights.

**Ephemeral server.** Each run:

1. copies the selected files (the same scope, excludes and snapshot caps as the
   other tools, `--tool-max-files`, `--tool-max-bytes` and `--tool-max-file-bytes`)
   into a read-only owned copy, leaving out `sonar-project.properties`, `.sonarcloud.properties` and
   `sonar-scanner.properties` so the project cannot configure the analysis, and the
   C#/VB.NET files that would need a build;
2. picks free loopback ports (checking nothing already answers on them) and starts
   `sonar-application` with `sonar.web.host=127.0.0.1`, `sonar.search.host=127.0.0.1`,
   `sonar.telemetry.enable=false`, `sonar.updatecenter.activate=false` and data,
   temporary and log folders inside a fresh workspace in the system temporary
   folder; if the server exits during startup it retries on new ports (three tries);
3. waits for `/api/system/status` to report `UP` with the pinned version (any other
   answer stops the run before credentials are sent), replaces the default
   `admin/admin` password with a random one-time value, creates an analysis token
   and the snapshot project. Both secrets stay in memory, the token reaches the
   scanner only through its `SONAR_TOKEN` environment variable, and every record is
   scrubbed for them before it is returned;
4. runs SonarScanner CLI with `sonar.scm.disabled=true` (no Git blame or authors),
   `sonar.scanner.skipJreProvisioning=true`, `sonar.filesize.limit` raised to cover
   `--tool-max-file-bytes` (never below SonarQube's default of 20 MB), an owned user
   home and working folder, and a clean environment;
5. polls the compute-engine task, then reads results with GET requests only:
   server version, measures, quality gate, quality profiles, issue totals and
   facets, the most severe issues (at most 100 rows) and rule names;
6. stops the server process group (terminate, then kill after two minutes; on
   Windows `taskkill /T /F`) and deletes the workspace, including SonarQube's data
   folder. The report records `cleanup: deleted` or `failed`.

**No build.** CodeSpyglass never runs the project's build, tests or scripts.
Python, JavaScript, TypeScript, Go, PHP, Kotlin, HTML, CSS, XML, Terraform, Flex,
Docker and the IaC formats are analysed from source. Java is analysed without
compiled classes (`sonar.java.binaries` points to an empty folder), so rules that
need bytecode or full type information are reduced; the run is marked partial and
says so. C# and VB.NET need SonarScanner for .NET plus a build and are listed as
"Skipped: needs a build". Languages outside Community Build (C, C++, Objective-C,
Swift, Ruby, Rust, Scala, shell, PL/SQL, T-SQL, Apex, COBOL, ABAP and others) are
listed as "Not in Community Build". A build-first mode that compiles the project
before analysis is deliberately not implemented; it would execute project code and
needs its own reviewed, explicit opt-in (future work).

**Coverage.** Coverage is reported only when a coverage report (`lcov.info`,
`coverage.xml`, `jacoco.xml`, `coverage.out`, `clover.xml`) is among the selected
files and SonarQube imported it; otherwise it is "not available", not zero.

**Licensing and edition limits.** The SonarQube platform and SonarScanner CLI are
LGPL-3.0; the bundled language analyzers are under the SONAR Source-Available
License v1.0. CodeSpyglass does not redistribute either: the user's own
`tools prepare` fetches the unmodified release from SonarSource for local use.
Community Build analyses one main branch only (no branch or pull-request analysis),
lacks injection (taint) detection, advanced Java rules, Advanced SAST and SCA, and
omits the languages above. The section states these limits so missing coverage is
not read as a clean result.

**Keeping grades apart.** SonarQube's quality gate and A to E ratings are shown as
SonarQube's, labelled with the SonarQube version and quality profiles. They are
never merged with CodeSpyglass's five-point ratings, priorities or findings
(`findings` stays empty in the run record). Where both measure complexity,
duplication or security rules, the section adds a short note that the definitions
and scope differ, without calling either one correct.

**Status.** `completed`, `partial` (snapshot limits, skipped languages, Java
without classes, a failed read or cleanup), `skipped` (not prepared, no suitable
Java, running as root, which the embedded Elasticsearch refuses, or too little
disk) or `failed` (server start, scanner, compute engine or result reads failed or
timed out). No live run was recorded for the first implementation; the fake-server
tests cover the protocol, failures, cleanup and privacy.

## Maintenance and verification

Updating a tool requires exact official release hashes or a regenerated full
wheel lock, platform/member checks, upstream license/rule/data references and
recorded positive/negative/malformed/oversized/redaction fixtures. Verify no
target config/plugin execution, no target writes, no run-time auto-install,
bounded process failures and truthful skipped/partial states. Run host smoke
tests with synthetic code only; normal tests do not download or install tools.

The CI managed-launcher job exercises first and cached/offline startup from a
different working directory on Windows, macOS and Linux. The [verified matrix](https://github.com/keithmackay/codespyglass/actions/runs/47002930953)
passes all three operating systems, six tool preparations and five static scans.
Additional architectures/configurations still require actual execution evidence;
a manifest entry alone is not proof of platform support. CI does not download or
run SonarQube (its size and runtime would cost too much of the Actions allowance);
updating its pin means copying the new published `.sha256` values and running one
manual live check.
