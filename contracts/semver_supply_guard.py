# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

from genlayer import *
import hashlib
import json
import re
import typing

NPM_REGISTRY_BASE = "https://registry.npmjs.org"
JSDELIVR_API_BASE = "https://data.jsdelivr.com/v1/packages/npm"

LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare")
RISK_RANK = {"SAFE": 0, "CAUTION": 1, "BLOCKED": 2}
DANGEROUS_HOOK_PATTERNS = (
    r"curl\s+[^|]+\|\s*(?:ba)?sh",
    r"wget\s+[^|]+\|\s*(?:ba)?sh",
    r"powershell\s+-e(?:nc|ncodedcommand)",
    r"base64\s+-d\s*\|\s*(?:ba)?sh",
    r"node\s+-e\s+['\"].*child_process",
)


def canonical_json(data: typing.Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate_npm_name(package_name: str) -> str:
    cleaned = package_name.strip()
    if not cleaned or len(cleaned) > 120:
        raise ValueError("package_name must be 1-120 characters")
    if not re.match(r"^(?:@[a-z0-9._-]+/)?[a-z0-9._-]+$", cleaned):
        raise ValueError(f"Invalid npm package name: {package_name}")
    return cleaned


def validate_semver(version: str) -> str:
    cleaned = version.strip()
    if not cleaned or len(cleaned) > 60:
        raise ValueError("version must be 1-60 characters")
    if not re.match(r"^\d+\.\d+\.\d+(?:-[A-Za-z0-9.\-]+)?(?:\+[A-Za-z0-9.\-]+)?$", cleaned):
        raise ValueError(f"Invalid SemVer string: {version}")
    return cleaned


def make_pin_key(package_name: str, version: str) -> str:
    return f"npm:{validate_npm_name(package_name)}@{validate_semver(version)}"


def flatten_jsdelivr_files(nodes: typing.Any, prefix: str = "") -> list:
    """Recursively flatten a jsDelivr package file tree into sorted canonical entries."""
    out = []
    if not isinstance(nodes, list):
        return out
    for entry in nodes:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        if not name:
            continue
        full_path = f"{prefix}/{name}" if prefix else name
        entry_type = str(entry.get("type", "")).lower()
        if entry_type == "directory":
            out.extend(flatten_jsdelivr_files(entry.get("files", []), full_path))
        elif entry_type == "file":
            out.append(
                {
                    "path": full_path,
                    "hash": str(entry.get("hash", "")).strip(),
                    "size": int(entry.get("size") or 0),
                }
            )
    out.sort(key=lambda x: x["path"])
    return out


def parse_dual_registry_provenance(
    package_name: str,
    version: str,
    npm_body: str,
    jsdelivr_body: str,
) -> dict:
    """Parse and cross-verify npm Registry metadata against jsDelivr CDN file manifest."""
    try:
        npm_data = json.loads(npm_body)
    except Exception as exc:
        raise ValueError(f"npm registry returned invalid JSON: {type(exc).__name__}")
    try:
        jsd_data = json.loads(jsdelivr_body)
    except Exception as exc:
        raise ValueError(f"jsDelivr returned invalid JSON: {type(exc).__name__}")

    if not isinstance(npm_data, dict) or not isinstance(jsd_data, dict):
        raise ValueError("Registry payloads must be JSON objects")

    npm_name = str(npm_data.get("name", "")).strip()
    npm_ver = str(npm_data.get("version", "")).strip()
    jsd_name = str(jsd_data.get("name", "")).strip()
    jsd_ver = str(jsd_data.get("version", "")).strip()

    if npm_name != package_name or npm_ver != version:
        raise ValueError(
            f"npm identity mismatch: expected {package_name}@{version}, got {npm_name}@{npm_ver}"
        )
    if jsd_name != package_name or jsd_ver != version:
        raise ValueError(
            f"jsDelivr mirror mismatch: expected {package_name}@{version}, got {jsd_name}@{jsd_ver}"
        )

    dist = npm_data.get("dist") if isinstance(npm_data.get("dist"), dict) else {}
    integrity = str(dist.get("integrity", "")).strip()
    shasum = str(dist.get("shasum", "")).strip()
    tarball = str(dist.get("tarball", "")).strip()
    if not integrity.startswith("sha512-") or len(shasum) != 40:
        raise ValueError("npm dist metadata missing required sha512 integrity or 40-char shasum")

    raw_license = npm_data.get("license", "UNKNOWN")
    if isinstance(raw_license, dict):
        license_id = str(raw_license.get("type") or "UNKNOWN").strip()
    else:
        license_id = str(raw_license or "UNKNOWN").strip()

    deprecated_raw = npm_data.get("deprecated")
    deprecated = bool(deprecated_raw)
    deprecated_message = str(deprecated_raw).strip()[:300] if deprecated else ""

    raw_scripts = npm_data.get("scripts") if isinstance(npm_data.get("scripts"), dict) else {}
    install_hooks = {}
    for hook in LIFECYCLE_HOOKS:
        cmd = raw_scripts.get(hook)
        if isinstance(cmd, str) and cmd.strip():
            install_hooks[hook] = cmd.strip()[:250]

    deps = npm_data.get("dependencies") if isinstance(npm_data.get("dependencies"), dict) else {}
    flat_files = flatten_jsdelivr_files(jsd_data.get("files", []))
    if len(flat_files) == 0:
        raise ValueError("jsDelivr file manifest is empty")

    manifest_digest = sha256_hex(canonical_json(flat_files))
    total_manifest_bytes = sum(item["size"] for item in flat_files)

    record = {
        "pin_key": make_pin_key(package_name, version),
        "package_name": package_name,
        "version": version,
        "license": license_id[:80],
        "integrity": integrity,
        "shasum": shasum,
        "tarball": tarball[:300],
        "npm_file_count": int(dist.get("fileCount") or len(flat_files)),
        "jsdelivr_file_count": len(flat_files),
        "unpacked_size": int(dist.get("unpackedSize") or total_manifest_bytes),
        "manifest_bytes": total_manifest_bytes,
        "file_manifest_digest": manifest_digest,
        "dependency_count": len(deps),
        "deprecated": deprecated,
        "deprecated_message": deprecated_message,
        "install_hooks": install_hooks,
    }
    record["provenance_digest"] = sha256_hex(canonical_json(record))
    return record


def deterministic_hook_precheck(record: dict) -> dict:
    """Deterministic static scan of install lifecycle hooks and deprecation state."""
    hooks = record.get("install_hooks", {})
    flags = []
    hard_block = False

    for hook_name, cmd in sorted(hooks.items()):
        for pat in DANGEROUS_HOOK_PATTERNS:
            if re.search(pat, cmd, flags=re.IGNORECASE):
                flags.append(f"dangerous_shell_pattern_in_{hook_name}")
                hard_block = True
                break

    if record.get("deprecated"):
        flags.append("package_version_deprecated")

    if hard_block:
        return {
            "needs_llm": False,
            "risk_tier": "BLOCKED",
            "flags": sorted(set(flags)),
            "summary": "Deterministically blocked due to high-risk shell execution pattern in lifecycle install hook.",
        }

    if not hooks and not record.get("deprecated"):
        return {
            "needs_llm": False,
            "risk_tier": "SAFE",
            "flags": [],
            "summary": "Clean dual-registry provenance with zero install lifecycle hooks and no deprecation notice.",
        }

    return {
        "needs_llm": True,
        "risk_tier": "CAUTION",
        "flags": sorted(set(flags)),
        "summary": "",
    }


def normalize_risk_audit(raw_llm: str, precheck: dict) -> dict:
    """Normalize validator supply-chain audit output with fail-closed fallback to CAUTION."""
    if not precheck["needs_llm"]:
        return {
            "risk_tier": precheck["risk_tier"],
            "flags": precheck["flags"],
            "summary": precheck["summary"],
        }

    cleaned = (raw_llm or "").strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)

    try:
        parsed = json.loads(cleaned)
    except Exception:
        return {
            "risk_tier": "CAUTION",
            "flags": sorted(set(precheck["flags"] + ["validator_audit_unparseable"])),
            "summary": "Fail-closed: lifecycle hook or deprecation audit response was not valid JSON.",
        }

    if not isinstance(parsed, dict):
        return {
            "risk_tier": "CAUTION",
            "flags": sorted(set(precheck["flags"] + ["validator_audit_non_object"])),
            "summary": "Fail-closed: validator audit response must be a JSON object.",
        }

    tier = str(parsed.get("risk_tier", "CAUTION")).strip().upper()
    if tier not in RISK_RANK:
        tier = "CAUTION"

    # Never downgrade a deprecated package below CAUTION
    if "package_version_deprecated" in precheck["flags"] and tier == "SAFE":
        tier = "CAUTION"

    raw_flags = parsed.get("flags", [])
    merged_flags = list(precheck["flags"])
    if isinstance(raw_flags, list):
        for f in raw_flags[:8]:
            s = str(f).strip()[:80]
            if s:
                merged_flags.append(s)

    summary = str(parsed.get("summary", "")).strip()[:320]
    if not summary:
        summary = "Evaluated package lifecycle hooks and deprecation notices via multi-validator consensus."

    return {
        "risk_tier": tier,
        "flags": sorted(set(merged_flags)),
        "summary": summary,
    }


def evaluate_lockfile_pin(
    record: dict,
    expected_integrity: str,
    max_risk_tier: str = "CAUTION",
    allow_deprecated: bool = False,
) -> dict:
    """Pure deterministic verification of a caller's lockfile entry against a consensus pin."""
    max_tier = (max_risk_tier or "CAUTION").strip().upper()
    if max_tier not in RISK_RANK:
        raise ValueError(f"Invalid max_risk_tier: {max_risk_tier}")

    reasons = []
    if expected_integrity.strip() != record["integrity"]:
        reasons.append("INTEGRITY_MISMATCH")
    if record.get("deprecated") and not allow_deprecated:
        reasons.append("DEPRECATED")
    if RISK_RANK[record["risk_tier"]] > RISK_RANK[max_tier]:
        reasons.append("RISK_EXCEEDED")

    return {
        "pin_key": record["pin_key"],
        "allowed": len(reasons) == 0,
        "reasons": reasons,
        "pinned_integrity": record["integrity"],
        "risk_tier": record["risk_tier"],
        "file_manifest_digest": record["file_manifest_digest"],
    }


def diff_pinned_versions(rec_a: dict, rec_b: dict) -> dict:
    """Deterministic supply-chain diff between two pinned versions of the same package."""
    hooks_a = set(rec_a.get("install_hooks", {}).keys())
    hooks_b = set(rec_b.get("install_hooks", {}).keys())
    return {
        "package_name": rec_a["package_name"],
        "from_version": rec_a["version"],
        "to_version": rec_b["version"],
        "integrity_changed": rec_a["integrity"] != rec_b["integrity"],
        "license_changed": rec_a["license"] != rec_b["license"],
        "from_license": rec_a["license"],
        "to_license": rec_b["license"],
        "file_count_delta": int(rec_b["jsdelivr_file_count"]) - int(rec_a["jsdelivr_file_count"]),
        "manifest_bytes_delta": int(rec_b["manifest_bytes"]) - int(rec_a["manifest_bytes"]),
        "dependency_count_delta": int(rec_b["dependency_count"]) - int(rec_a["dependency_count"]),
        "added_install_hooks": sorted(hooks_b - hooks_a),
        "removed_install_hooks": sorted(hooks_a - hooks_b),
        "risk_tier_shift": f"{rec_a['risk_tier']}->{rec_b['risk_tier']}",
    }


class SemVerSupplyGuard(gl.Contract):
    """
    Dual-Registry Open-Source Package Provenance & Supply-Chain Policy Gate Primitive.

    - Cross-verifies npm Registry metadata against jsDelivr CDN file manifests under
      `gl.eq_principle.strict_eq`, pinning immutable SRI `sha512` hashes and file-tree digests.
    - Runs deterministic static RCE hook scans + conditional `gl.eq_principle.prompt_non_comparative`
      risk classification only when lifecycle hooks or deprecation warnings exist.
    - Exposes reusable consumer primitives (`verify_lockfile_entry`, `evaluate_dependency_bundle`,
      `compare_versions`) for AI agents, CI pipelines, and on-chain package registries.
    """

    owner: Address
    pin_count: u256
    pins: TreeMap[str, str]
    pin_keys: DynArray[str]

    def __init__(self):
        self.owner = gl.message.sender_address
        self.pin_count = u256(0)

    @gl.public.write
    def pin_package_version(self, package_name: str, version: str) -> str:
        """Independently fetch npm + jsDelivr metadata, cross-verify integrity, audit hooks, and pin."""
        clean_pkg = validate_npm_name(package_name)
        clean_ver = validate_semver(version)
        key = make_pin_key(clean_pkg, clean_ver)

        npm_url = f"{NPM_REGISTRY_BASE}/{clean_pkg}/{clean_ver}"
        jsd_url = f"{JSDELIVR_API_BASE}/{clean_pkg}@{clean_ver}"

        # Stage 1: Dual-source strict consensus on immutable package provenance & file tree
        def fetch_dual_provenance() -> str:
            npm_resp = gl.nondet.web.get(npm_url)
            npm_status = getattr(npm_resp, "status", getattr(npm_resp, "status_code", 0))
            if npm_status != 200:
                raise ValueError(f"npm registry fetch failed with HTTP {npm_status} for {clean_pkg}@{clean_ver}")
            npm_raw = npm_resp.body
            npm_text = npm_raw.decode("utf-8") if isinstance(npm_raw, (bytes, bytearray)) else str(npm_raw)

            jsd_resp = gl.nondet.web.get(jsd_url)
            jsd_status = getattr(jsd_resp, "status", getattr(jsd_resp, "status_code", 0))
            if jsd_status != 200:
                raise ValueError(f"jsDelivr mirror fetch failed with HTTP {jsd_status} for {clean_pkg}@{clean_ver}")
            jsd_raw = jsd_resp.body
            jsd_text = jsd_raw.decode("utf-8") if isinstance(jsd_raw, (bytes, bytearray)) else str(jsd_raw)

            provenance = parse_dual_registry_provenance(clean_pkg, clean_ver, npm_text, jsd_text)
            return canonical_json(provenance)

        provenance_json = gl.eq_principle.strict_eq(fetch_dual_provenance)
        record = json.loads(provenance_json)

        # Anti-tamper immutability check if key was already pinned
        existing_raw = self.pins.get(key, "")
        if existing_raw:
            existing = json.loads(existing_raw)
            if existing["integrity"] != record["integrity"]:
                raise ValueError(
                    f"TAMPER_ALERT: {key} integrity mismatch vs sealed pin ({existing['integrity']})"
                )
            return key

        # Stage 2: Deterministic scan + conditional LLM audit for hooks / deprecations
        precheck = deterministic_hook_precheck(record)
        if precheck["needs_llm"]:
            def build_audit_input() -> str:
                return canonical_json(
                    {
                        "package_name": record["package_name"],
                        "version": record["version"],
                        "license": record["license"],
                        "deprecated": record["deprecated"],
                        "deprecated_message": record["deprecated_message"],
                        "install_hooks": record["install_hooks"],
                    }
                )

            task = (
                "Audit the npm package lifecycle install hooks and/or deprecation notice for supply-chain "
                "security risk. Return ONLY a strict JSON object with keys: "
                "risk_tier ('SAFE' | 'CAUTION' | 'BLOCKED'), "
                "flags (array of short snake_case risk tags), "
                "and summary (concise factual justification under 260 chars). "
                "Mark BLOCKED for remote code execution, credential exfiltration, or critical security deprecation; "
                "mark CAUTION for benign build/compile hooks or non-critical deprecation."
            )
            criteria = (
                "- Output MUST be valid JSON with keys risk_tier, flags, summary.\n"
                "- risk_tier MUST be SAFE, CAUTION, or BLOCKED.\n"
                "- Deprecated versions MUST NOT be classified SAFE.\n"
                "- Summary MUST cite only observed install_hooks or deprecated_message."
            )
            raw_llm = gl.eq_principle.prompt_non_comparative(
                fn=build_audit_input,
                task=task,
                criteria=criteria,
            )
            audit = normalize_risk_audit(raw_llm, precheck)
        else:
            audit = normalize_risk_audit("", precheck)

        record["risk_tier"] = audit["risk_tier"]
        record["risk_flags"] = audit["flags"]
        record["risk_summary"] = audit["summary"]
        record["pinned_by"] = str(gl.message.sender_address)
        record["record_digest"] = sha256_hex(canonical_json(record))

        self.pins[key] = canonical_json(record)
        self.pin_keys.append(key)
        self.pin_count = u256(int(self.pin_count) + 1)
        return key

    @gl.public.view
    def get_pin(self, package_name: str, version: str) -> typing.Any:
        key = make_pin_key(package_name, version)
        raw = self.pins.get(key, "")
        return json.loads(raw) if raw else {}

    @gl.public.view
    def list_pins(self) -> typing.Any:
        return list(self.pin_keys)

    @gl.public.view
    def get_overview(self) -> typing.Any:
        return {
            "owner": str(self.owner),
            "pin_count": int(self.pin_count),
            "registries": [NPM_REGISTRY_BASE, JSDELIVR_API_BASE],
        }

    @gl.public.view
    def verify_lockfile_entry(
        self,
        package_name: str,
        version: str,
        expected_integrity: str,
        max_risk_tier: str = "CAUTION",
        allow_deprecated: bool = False,
    ) -> typing.Any:
        key = make_pin_key(package_name, version)
        raw = self.pins.get(key, "")
        if not raw:
            return {
                "pin_key": key,
                "allowed": False,
                "reasons": ["UNPINNED"],
                "pinned_integrity": "",
                "risk_tier": "UNKNOWN",
                "file_manifest_digest": "",
            }
        record = json.loads(raw)
        return evaluate_lockfile_pin(record, expected_integrity, max_risk_tier, allow_deprecated)

    @gl.public.view
    def evaluate_dependency_bundle(
        self,
        bundle_json: str,
        max_risk_tier: str = "CAUTION",
        allow_deprecated: bool = False,
    ) -> typing.Any:
        try:
            entries = json.loads(bundle_json)
        except Exception:
            raise ValueError("bundle_json must be a valid JSON array")
        if not isinstance(entries, list) or len(entries) == 0 or len(entries) > 25:
            raise ValueError("bundle_json must contain 1-25 package objects")

        results = []
        all_allowed = True
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError("Each bundle entry must be an object with name, version, integrity")
            res = self.verify_lockfile_entry(
                str(item.get("name", "")),
                str(item.get("version", "")),
                str(item.get("integrity", "")),
                max_risk_tier,
                allow_deprecated,
            )
            if not res["allowed"]:
                all_allowed = False
            results.append(res)

        return {
            "decision": "ALLOW" if all_allowed else "DENY",
            "checked": len(results),
            "results": results,
        }

    @gl.public.view
    def compare_versions(
        self,
        package_name: str,
        version_a: str,
        version_b: str,
    ) -> typing.Any:
        key_a = make_pin_key(package_name, version_a)
        key_b = make_pin_key(package_name, version_b)
        raw_a = self.pins.get(key_a, "")
        raw_b = self.pins.get(key_b, "")
        if not raw_a or not raw_b:
            raise ValueError(f"Both {key_a} and {key_b} must be pinned before comparison")
        return diff_pinned_versions(json.loads(raw_a), json.loads(raw_b))
