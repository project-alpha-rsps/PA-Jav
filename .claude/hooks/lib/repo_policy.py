"""Loader for `.claude/hooks/policy.json`, the per-repository slots of the template.

The generic hooks are byte-identical in every repository that adopts the
template; everything a repository tunes lives in this one file, so the hooks
never have to be forked again. That is the whole point of the split, and the
drift check in agent-platform enforces it.

Fail-closed is the contract. A hook that cannot read or cannot understand its
policy has no basis to allow the action, so `load` raises `PolicyError` and
every caller turns that into exit 2.

Shape, with the defaults applied when a key is absent:

    {
      "repository": "",                 # one line naming what the repository holds
      "blockedCommands": {},            # executable -> why it is blocked
      "taskIdentifiers": {
        "prefixes": ["SHOC", "PRO", "MUL"],
        "paths": ["**"]                 # where the identifier rule applies
      },
      "comments": {
        "paths": [],                    # where added `#` commentary is blocked
        "suffixes": [".yaml", ".yml", ".toml", ".ini", ".conf",
                     ".tf", ".tfvars", ".hcl"],
        "directives": ["yaml-language-server:", "renovate:"],
        "guidance": ""                  # the repository's own wording
      },
      "validation": {
        "commandPattern": "",           # regex; empty disables the commit gate
        "hint": ""                      # what to run, named in the denial
      },
      "branchPolicy": {                    # optional strict shared-ref profile
        "profile": "project-alpha-v1",
        "integrationBranch": "dev",
        "stableBranch": "main",
        "protectedPaths": [".claude/**", ".github/workflows/**", "scripts/**"],
        "featureIntegrationBranches": []   # optional exact long-lived feature branch names
      },
      "ciDispatch": {                      # optional; only these may be dispatched
        "workflows": ["validate.yaml"]     # exact file names, no paths or globs
      }
    }

`paths` entries are gitignore-shaped globs matched against the repository-
relative POSIX path: `*` and `?` stop at a separator, `**` crosses them, and a
wildcard-free entry covers everything beneath it, so `kubernetes` matches
`kubernetes/apps/x.yaml`.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path, PurePosixPath
from typing import Any

POLICY_FILENAME = "policy.json"
DEFAULT_TASK_PREFIXES = ("SHOC", "PRO", "MUL")
DEFAULT_COMMENT_SUFFIXES = (
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".conf",
    ".tf",
    ".tfvars",
    ".hcl",
)
DEFAULT_DIRECTIVES = ("yaml-language-server:", "renovate:")
BRANCH_PROFILE = "project-alpha-v1"
BRANCH_POLICY_GUARDS = (
    ".claude/settings.json",
    ".claude/hooks/policy.json",
    ".claude/hooks/block-config-commentary.sh",
    ".claude/hooks/pre-bash.sh",
    ".claude/hooks/pre-bash.py",
    ".claude/hooks/lib/git_unsafe_rule.py",
    ".claude/hooks/lib/gh_unsafe_rule.py",
    ".claude/hooks/lib/branch_policy.py",
    ".claude/hooks/lib/repo_policy.py",
    ".claude/hooks/lib/git_command.py",
    ".claude/hooks/lib/shell_command.py",
    "scripts/check-agent-policy.py",
    "scripts/check-trusted-branch-policy.py",
    ".github/workflows/validate.yaml",
)

_GLOB_SPECIAL = "\\^$.|+()[]{}"


class PolicyError(Exception):
    """The repository policy could not be read or was not the expected shape."""


def _branch_name(value: Any, field: str, source: Path) -> str:
    if not isinstance(value, str) or not value or value == "@" or value.startswith("-"):
        raise PolicyError(f"{source}: branchPolicy.{field} must be a safe Git branch name")
    if (
        value.startswith("/")
        or value.endswith(("/", "."))
        or "//" in value
        or ".." in value
        or "@{" in value
        or any(char in value for char in " ~^:?*[\\")
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
        or any(part.startswith(".") or part.endswith(".lock") for part in value.split("/"))
    ):
        raise PolicyError(f"{source}: branchPolicy.{field} must be a safe Git branch name")
    return value


def _branch_policy(value: Any, source: Path) -> dict[str, Any] | None:
    """Validate the opt-in branch profile. Unknown keys fail closed as well."""
    if value is None:
        return None
    if not isinstance(value, dict):
        raise PolicyError(f"{source}: `branchPolicy` must be an object")
    allowed = {
        "profile", "integrationBranch", "stableBranch", "protectedPaths",
        "featureIntegrationBranches",
    }
    unknown = sorted(set(value) - allowed)
    if unknown:
        raise PolicyError(f"{source}: branchPolicy has unknown key(s): {', '.join(unknown)}")
    profile = value.get("profile")
    if profile != BRANCH_PROFILE:
        raise PolicyError(
            f"{source}: unknown branchPolicy.profile {profile!r}; expected {BRANCH_PROFILE!r}"
        )
    integration = _branch_name(value.get("integrationBranch"), "integrationBranch", source)
    stable = _branch_name(value.get("stableBranch"), "stableBranch", source)
    if integration == stable:
        raise PolicyError(f"{source}: branchPolicy integrationBranch and stableBranch must differ")
    features = _feature_branches(value.get("featureIntegrationBranches"), integration, stable, source)
    paths = value.get("protectedPaths", [])
    if not isinstance(paths, list) or any(not isinstance(path, str) or not path.strip() for path in paths):
        raise PolicyError(
            f"{source}: branchPolicy.protectedPaths must be a list of non-empty path patterns"
        )
    if any(path.startswith("/") or ".." in PurePosixPath(path).parts for path in paths):
        raise PolicyError(f"{source}: branchPolicy.protectedPaths entries must be repository-relative")
    try:
        for path in paths:
            re.compile(_translate(path))
    except re.error as exc:
        raise PolicyError(f"{source}: branchPolicy.protectedPaths contains an invalid pattern: {exc}") from exc
    missing = [
        target
        for target in BRANCH_POLICY_GUARDS
        if not any(branch_policy_matches(pattern, target) for pattern in paths)
    ]
    if missing:
        raise PolicyError(
            f"{source}: branchPolicy.protectedPaths must protect the policy and guards: {', '.join(missing)}"
        )
    return {
        "profile": profile,
        "integrationBranch": integration,
        "stableBranch": stable,
        "protectedPaths": tuple(paths),
        "featureIntegrationBranches": features,
    }


def _feature_branches(value: Any, integration: str, stable: str, source: Path) -> tuple[str, ...]:
    """Validate the optional exact-name list of feature integration branches."""
    if value is None:
        return ()
    field = "featureIntegrationBranches"
    if not isinstance(value, list):
        raise PolicyError(f"{source}: branchPolicy.{field} must be a list of exact branch names")
    seen: set[str] = set()
    for entry in value:
        if not isinstance(entry, str) or not entry:
            raise PolicyError(f"{source}: branchPolicy.{field} entries must be non-empty strings")
        if any(char in entry for char in "*?[]"):
            raise PolicyError(f"{source}: branchPolicy.{field} entries must be exact names, not globs")
        _branch_name(entry, field, source)
        if entry in (integration, stable):
            raise PolicyError(
                f"{source}: branchPolicy.{field} must not repeat integrationBranch or stableBranch"
            )
        if "main" in entry:
            raise PolicyError(f"{source}: branchPolicy.{field} entries must not contain `main`")
        if entry in seen:
            raise PolicyError(f"{source}: branchPolicy.{field} entries must be distinct")
        seen.add(entry)
    return tuple(value)


def _ci_dispatch(value: Any, source: Path) -> tuple[str, ...]:
    """Validate the optional exact workflow-file allowlist for `gh workflow run`."""
    if value is None:
        return ()
    if not isinstance(value, dict):
        raise PolicyError(f"{source}: `ciDispatch` must be an object")
    unknown = sorted(set(value) - {"workflows"})
    if unknown:
        raise PolicyError(f"{source}: ciDispatch has unknown key(s): {', '.join(unknown)}")
    workflows = value.get("workflows", [])
    if not isinstance(workflows, list):
        raise PolicyError(f"{source}: ciDispatch.workflows must be a list of workflow file names")
    seen: set[str] = set()
    for entry in workflows:
        if not isinstance(entry, str) or not entry:
            raise PolicyError(f"{source}: ciDispatch.workflows entries must be non-empty strings")
        if any(char in entry for char in "*?[]/") or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]*", entry
        ):
            raise PolicyError(
                f"{source}: ciDispatch.workflows entries must be exact workflow file names, "
                "not paths or globs"
            )
        if entry in seen:
            raise PolicyError(f"{source}: ciDispatch.workflows entries must be distinct")
        seen.add(entry)
    return tuple(workflows)


def _translate(pattern: str) -> str:
    """Glob to regex. `**` crosses separators, `*` and `?` do not."""
    out: list[str] = []
    index = 0
    length = len(pattern)
    while index < length:
        char = pattern[index]
        if char == "*":
            if pattern.startswith("**", index):
                index += 2
                # `a/**/b` also matches `a/b`.
                if out and out[-1] == "/" and pattern.startswith("/", index):
                    out.pop()
                    out.append("(?:/.*)?/")
                    index += 1
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
            index += 1
            continue
        if char == "?":
            out.append("[^/]")
            index += 1
            continue
        if char == "[":
            end = pattern.find("]", index + 1)
            if end > index + 1:
                body = pattern[index + 1 : end].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = f"^{body[1:]}"
                out.append(f"[{body}]")
                index = end + 1
                continue
        out.append(f"\\{char}" if char in _GLOB_SPECIAL else char)
        index += 1
    return "".join(out)


def matches(pattern: str, relative_path: str) -> bool:
    """True when a repository-relative POSIX path falls under `pattern`."""
    # Preserve the historical generic matcher exactly; branch-policy matching
    # has its own normalized path handling so opting in cannot change defaults.
    pattern = pattern.strip().lstrip("./").rstrip("/")
    return _matches_normalized(pattern, relative_path)


def branch_policy_matches(pattern: str, relative_path: str) -> bool:
    """Match protected paths without the legacy generic matcher's dot stripping."""
    pattern = pattern.strip()
    while pattern.startswith("./"):
        pattern = pattern[2:]
    pattern = pattern.rstrip("/")
    return _matches_normalized(pattern, relative_path)


def _matches_normalized(pattern: str, relative_path: str) -> bool:
    if not pattern or not relative_path:
        return False
    if re.fullmatch(_translate(pattern), relative_path) is not None:
        return True
    if not any(char in pattern for char in "*?["):
        # A wildcard-free entry names a file or a directory; a directory covers
        # everything beneath it.
        return relative_path.startswith(f"{pattern}/")
    if pattern.endswith("/**"):
        # `a/**` written without a trailing slash still covers `a` itself.
        return re.fullmatch(_translate(pattern[:-3]), relative_path) is not None
    return False


def matches_any(patterns: tuple[str, ...], relative_path: str) -> bool:
    return any(matches(pattern, relative_path) for pattern in patterns)


class Policy:
    """The repository's tuned slots, with the template's defaults filled in."""

    def __init__(self, data: dict[str, Any], source: Path) -> None:
        self.source = source
        self.repository: str = _text(data, "repository", "")
        self.blocked_commands: dict[str, str] = _blocked(data.get("blockedCommands"))
        if "branchPolicy" in data and data["branchPolicy"] is None:
            raise PolicyError(f"{source}: `branchPolicy` must be omitted or be an object")
        self.branch_policy = _branch_policy(data.get("branchPolicy"), source)
        self.ci_dispatch_workflows: tuple[str, ...] = _ci_dispatch(data.get("ciDispatch"), source)

        identifiers = _section(data, "taskIdentifiers")
        self.task_prefixes: tuple[str, ...] = _strings(
            identifiers, "prefixes", DEFAULT_TASK_PREFIXES
        )
        self.task_paths: tuple[str, ...] = _strings(identifiers, "paths", ("**",))

        comments = _section(data, "comments")
        self.comment_paths: tuple[str, ...] = _strings(comments, "paths", ())
        self.comment_suffixes: tuple[str, ...] = _strings(
            comments, "suffixes", DEFAULT_COMMENT_SUFFIXES
        )
        self.comment_directives: tuple[str, ...] = _strings(
            comments, "directives", DEFAULT_DIRECTIVES
        )
        self.comment_guidance: str = _text(comments, "guidance", "")
        self.excluded_paths: tuple[str, ...] = _strings(comments, "excludedPaths", ())

        validation = _section(data, "validation")
        self.validation_pattern_source: str = _text(validation, "commandPattern", "")
        self.validation_hint: str = _text(validation, "hint", "")
        try:
            self.validation_pattern = (
                re.compile(self.validation_pattern_source)
                if self.validation_pattern_source
                else None
            )
        except re.error as exc:
            raise PolicyError(
                f"{source}: validation.commandPattern is not a valid regular expression: {exc}"
            ) from exc

    @property
    def task_identifier(self) -> re.Pattern[str] | None:
        if not self.task_prefixes:
            return None
        alternatives = "|".join(re.escape(prefix) for prefix in self.task_prefixes)
        return re.compile(rf"\b(?:{alternatives})-\d+\b")

    def checks_task_identifiers(self, relative_path: str) -> bool:
        if matches_any(self.excluded_paths, relative_path):
            return False
        return matches_any(self.task_paths, relative_path)

    def checks_comments(self, relative_path: str) -> bool:
        if matches_any(self.excluded_paths, relative_path):
            return False
        if PurePosixPath(relative_path).suffix not in self.comment_suffixes:
            return False
        return matches_any(self.comment_paths, relative_path)


def _section(data: dict[str, Any], key: str) -> dict[str, Any]:
    value = data.get(key)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError(f"`{key}` must be an object")
    return value


def _text(data: dict[str, Any], key: str, default: str) -> str:
    value = data.get(key, default)
    if not isinstance(value, str):
        raise PolicyError(f"`{key}` must be a string")
    return value


def _strings(data: dict[str, Any], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    value = data.get(key)
    if value is None:
        return tuple(default)
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise PolicyError(f"`{key}` must be a list of strings")
    return tuple(value)


def _blocked(value: Any) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise PolicyError("`blockedCommands` must be an object of executable -> reason")
    for name, reason in value.items():
        if not isinstance(name, str) or not name:
            raise PolicyError("`blockedCommands` keys must be non-empty strings")
        if not isinstance(reason, str) or not reason.strip():
            raise PolicyError(f"`blockedCommands.{name}` must be a non-empty reason")
    return dict(value)


def policy_path(hooks_dir: Path | None = None) -> Path:
    """Where the policy lives, next to the hooks that read it."""
    if hooks_dir is None:
        hooks_dir = Path(__file__).resolve().parent.parent
    return hooks_dir / POLICY_FILENAME


def load(hooks_dir: Path | None = None) -> Policy:
    """The repository policy, or `PolicyError` when it cannot be trusted.

    The dispatcher pins policy from the default branch and points the hooks at
    that cache, so the policy read here is the merged one, not the working tree
    the agent can edit. `MULTICA_POLICY_DIR` names that authoritative cache when
    set; a missing pinned policy is an error and never falls back to the local
    working-tree policy.
    """
    candidates: list[Path] = []
    pinned = os.environ.get("MULTICA_POLICY_DIR")
    if pinned:
        candidates.append(Path(pinned) / ".claude" / "hooks" / POLICY_FILENAME)
    else:
        candidates.append(policy_path(hooks_dir))

    for candidate in candidates:
        if not candidate.is_file():
            continue
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, UnicodeError) as exc:
            raise PolicyError(f"cannot read {candidate}: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise PolicyError(f"{candidate} is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise PolicyError(f"{candidate} must hold a JSON object")
        data.pop("$schema", None)
        try:
            return Policy(data, candidate)
        except PolicyError as exc:
            raise PolicyError(f"{candidate}: {exc}") from exc

    raise PolicyError(
        f"no {POLICY_FILENAME} beside the hooks ({candidates[-1]}); the repository policy "
        "template requires one, and a hook with no policy cannot judge the action"
    )
