# SemVerSupplyGuard — Dual-Registry npm & jsDelivr Package Provenance Primitive for GenLayer

`SemVerSupplyGuard` is a standalone, reusable **GenLayer Intelligent Contract** primitive that pins open-source npm package releases on-chain using **dual-registry cross-verification** (npm Registry + jsDelivr CDN file manifests), runs deterministic static RCE hook scans plus conditional multi-validator risk audits, and exposes pure policy gates for lockfile verification, dependency bundle allow/deny checks, and inter-version security diffs.

Built for autonomous AI coding agents, CI/CD release gates, and on-chain software registries that need tamper-evident package provenance before installing or executing third-party dependencies.

---

## Two-Stage Hybrid Consensus Architecture

`SemVerSupplyGuard` separates objective cryptographic provenance from nuanced security judgment so validators only invoke LLMs when a package actually contains lifecycle scripts or deprecation notices:

1. **Stage 1 — Dual-Registry Strict Provenance (`gl.eq_principle.strict_eq`)**:
   - Independently fetches official npm Registry version metadata (`https://registry.npmjs.org/{pkg}/{ver}`) and the jsDelivr CDN recursive file manifest (`https://data.jsdelivr.com/v1/packages/npm/{pkg}@{ver}`).
   - Verifies exact package name & SemVer identity across both sources, enforces presence of SRI `sha512-...` integrity and 40-char SHA-1 `shasum`, recursively flattens & sorts every file entry (`path`, `hash`, `size`), and computes a canonical SHA-256 `file_manifest_digest` and `provenance_digest`.
   - **Anti-Tamper Immutability Guard**: Re-pinning an already sealed `npm:<pkg>@<ver>` verifies that the live registry `integrity` hash still matches the sealed pin; if a registry mutation/tampering is detected, it reverts with `TAMPER_ALERT`.
2. **Stage 2 — Static RCE Precheck + Conditional LLM Audit (`gl.eq_principle.prompt_non_comparative`)**:
   - **Deterministic Fast-Path `BLOCKED`**: Regex scan immediately blocks known shell-pipe / encoded RCE patterns in `preinstall`/`install`/`postinstall`/`prepare` hooks (e.g., `curl ... | sh`, `wget ... | bash`, `powershell -enc`, `base64 -d | sh`, `node -e ... child_process`) without calling an LLM.
   - **Deterministic Fast-Path `SAFE`**: Packages with zero lifecycle hooks and no deprecation notice immediately receive `SAFE` without calling an LLM.
   - **Conditional Multi-Validator Audit**: Only packages with lifecycle hooks or deprecation messages invoke `gl.eq_principle.prompt_non_comparative`, with fail-closed normalization (`CAUTION` on malformed JSON, and deprecated packages can never be downgraded to `SAFE`).

---

## Live GenLayer StudioNet Deployment & Verification

Deployed and verified live on **GenLayer StudioNet (Chain ID `61999`)**:

| Field | Value |
| --- | --- |
| **Contract Address** | `0x8fC2b8200B6F5BB39C4fB06C1Bcb433ea90BBEa7` |
| **Deployer** | `0x8c3c935021346ea3683a5Fc032533978E79c98AE` |
| **Runner Pin** | `py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6` |
| **Deploy TX** | `0xcc5ab139a580364dfcca1108729f1fc70c58973d6efc5ec535d4c4c23d293b7a` (`MAJORITY_AGREE`, `SUCCESS`) |

### Verified Live Consensus Transactions

| Package Version | Consensus Path Exercised | Consensus Result | Transaction Hash |
| --- | --- | --- | --- |
| `genlayer-js@0.18.0` | Dual-registry `strict_eq` + deterministic `SAFE` fast path | `MAJORITY_AGREE` / `SUCCESS` (`SAFE`) | `0xff7a61617465d898487c0699d3cb70e359ec88fa0d9eb7b72c94b9565d7231aa` |
| `genlayer-js@2.1.0` | Dual-registry `strict_eq` + `prompt_non_comparative` (`prepare: npm run build` hook detected) | `MAJORITY_AGREE` / `SUCCESS` (`CAUTION`, `install_hook_prepare`) | `0x3ba1089479145fdd8b4bcf665adf54efdd78076e27c24840a80d884ed92dc486` |
| `request@2.88.2` | Dual-registry `strict_eq` + `prompt_non_comparative` (deprecated package audit) | `MAJORITY_AGREE` / `SUCCESS` (`CAUTION`, `deprecated`, `package_version_deprecated`) | `0xf0a62919c50316d4be3090c7c6d219e30c6fa37da67dbfd6c9bd6b1838f9f105` |

### Verified Live Read Outputs (StudioNet)

- **Pinned Record `npm:genlayer-js@2.1.0`**:
  - `integrity`: `sha512-mKyV4ZIsQU5mrs55JZXfKmJYK/bwQpnkHl8YA287MjaB0RWgc967INiuBTxIUyspaM7GZvWW9jwEM+3fjbrUCA==`
  - `npm_file_count`: `27` | `jsdelivr_file_count`: `27` | `manifest_bytes`: `1888833`
  - `file_manifest_digest`: `6db2ccdd3a22e464a12fb25e484652f95b89d57c8583a476af65af6b636ad9ef`
  - `install_hooks`: `{"prepare": "npm run build"}`
  - `risk_tier`: `CAUTION` — *"Package contains an install hook: prepare runs npm run build."*
- **Lockfile Policy Checks (`verify_lockfile_entry`)**:
  - Real SRI hash with strict `max_risk_tier="SAFE"` on `genlayer-js@2.1.0`: `allowed: false`, `reasons: ["RISK_EXCEEDED"]`
  - Tampered SRI hash on `genlayer-js@2.1.0`: `allowed: false`, `reasons: ["INTEGRITY_MISMATCH", "RISK_EXCEEDED"]`
- **Dependency Bundle Gate (`evaluate_dependency_bundle` with `max_risk_tier="CAUTION"`, `allow_deprecated=False`)**:
  - Bundle `[genlayer-js@2.1.0, request@2.88.2]` -> `decision: "DENY"` (`genlayer-js@2.1.0` `allowed: true`, `request@2.88.2` `allowed: false` with `reasons: ["DEPRECATED"]`)
- **Inter-Version Security Diff (`compare_versions("genlayer-js", "0.18.0", "2.1.0")`)**:
  - `added_install_hooks`: `["prepare"]`
  - `file_count_delta`: `-54`, `manifest_bytes_delta`: `+778846`, `license_changed`: `false` (`MIT`)
  - `risk_tier_shift`: `"SAFE->CAUTION"`

---

## Contract API

### Write Methods (Consensus)
- `pin_package_version(package_name: str, version: str) -> str` — Validates npm name & SemVer, cross-verifies npm + jsDelivr under `strict_eq`, runs anti-tamper check if already pinned, audits lifecycle hooks/deprecations, stores immutable pin, and returns `npm:<pkg>@<ver>`.

### View Methods (Deterministic Policy Gates)
- `get_overview() -> dict` — Returns contract owner, `pin_count`, and authoritative registry URLs.
- `get_pin(package_name: str, version: str) -> dict` — Returns the full pinned provenance & risk audit record.
- `list_pins() -> list[str]` — Lists all pinned `npm:<pkg>@<ver>` keys.
- `verify_lockfile_entry(package_name: str, version: str, expected_integrity: str, max_risk_tier: str = "CAUTION", allow_deprecated: bool = False) -> dict` — Verifies a lockfile entry against on-chain consensus pin; returns `allowed` plus structured denial reasons (`UNPINNED`, `INTEGRITY_MISMATCH`, `DEPRECATED`, `RISK_EXCEEDED`).
- `evaluate_dependency_bundle(bundle_json: str, max_risk_tier: str = "CAUTION", allow_deprecated: bool = False) -> dict` — Batch policy gate over 1–25 dependencies; returns `"ALLOW"` only if every entry passes.
- `compare_versions(package_name: str, version_a: str, version_b: str) -> dict` — Deterministic supply-chain diff reporting integrity changes, license changes, file count/byte deltas, added/removed install hooks, and `risk_tier_shift`.

---

## Repository Layout & Running Local Tests

```text
genlayer-semver-supply-guard/
├── contracts/
│   └── semver_supply_guard.py       # GenLayer Intelligent Contract
├── tests/
│   └── test_semver_supply_guard.py  # 10 deterministic unit & negative-case tests
├── LICENSE                          # MIT
└── README.md
```

Run the zero-dependency test suite locally with Python 3 (also pytest-compatible):

```bash
python3 tests/test_semver_supply_guard.py
```

Covers: npm/SemVer input validation, recursive jsDelivr file-tree canonicalization, dual-registry identity & missing-SRI rejection, deterministic `SAFE` fast-path vs deterministic `BLOCKED` RCE hook detection (`curl | sh`), conditional LLM audit normalization + fail-closed invalid JSON handling, deprecated non-downgrade invariant, anti-tamper integrity-mismatch revert (`TAMPER_ALERT`), lockfile/bundle policy gates, and inter-version diffing.

---

## Scope & Limitations

- **Metadata & Manifest Scope**: `SemVerSupplyGuard` verifies published npm version metadata, SRI `sha512` hashes, lifecycle scripts, deprecation notices, and the jsDelivr CDN file tree. It does not download/decompile tarballs or perform deep JavaScript AST/transitive dependency analysis.
- **Public Unscoped/Scoped npm Packages Only**: Requires the package version to be publicly accessible on both `registry.npmjs.org` and `data.jsdelivr.com` (private registries and unpublished pre-releases are out of scope).
- **Bundle Size Cap**: `evaluate_dependency_bundle` caps batch calls at 25 entries per view call to stay well within deterministic execution budgets.

## License

MIT — see [LICENSE](./LICENSE).
