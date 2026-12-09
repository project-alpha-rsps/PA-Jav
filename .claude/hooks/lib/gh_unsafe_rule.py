"""Block unsafe ``gh`` commands, including merges reached through shell files.

Only this rule follows script operands, sourced and directly invoked paths, and
files passed to a shell on stdin (by redirect or a cat pipeline).
"""

# `Bash(gh *)` is `ask`, which a Multica agent run auto-approves, so nothing
# stood between an agent and `gh pr merge --admin`, `gh secret set` or
# `gh api -X DELETE`. Reads and the ordinary pull-request flow stay open;
# wrappers are inspected through lib/shell_command.py, the same walker the
# other Bash hooks use.
#
# Rule module for pre-bash.py: `run(payload_text)` applies the rule to one
# PreToolUse payload. It returns normally to allow and calls sys.exit(2) with a
# message on stderr to deny; pre-bash.py treats anything else as a deny.


def _script_paths(text, directory):
    """Yield literal file operands and their execution directories."""
    import os
    import re

    from shell_command import Denial, SHELLS, command_index, script_file_tokens

    tokens = script_file_tokens(text)
    stage = []
    cat_files = []
    for token in [*tokens, ";"]:
        if getattr(token, "literal", False) or not token or not all(c in ";&|()" for c in token):
            stage.append(token)
            continue
        previous_cat = cat_files
        cat_files = []
        # Strip redirects separately so neither filenames nor redirect tokens
        # can become shell script operands. Track the last stdin redirect.
        words = []
        stdin = None
        redirected = False
        it = iter(stage)
        for word in it:
            if not getattr(word, "literal", False) and re.fullmatch(r"\d*(?:<<<|<<|>>|<>|[<>]&|[<>])", word):
                target = next(it, "")
                if word in ("<", "0<", "<&", "0<&", "<>", "0<>", "<<<", "0<<<"):
                    redirected = True
                    stdin = target if word in ("<", "0<") else None
            else:
                words.append(word)
        stage = []
        try:
            index = command_index(words)
        except Denial:
            continue
        if index < 0:
            continue
        word = words[index]
        executable = word.rsplit("/", 1)[-1]
        arguments = words[index + 1:]
        files = []
        if executable == "cd" and "/" not in word:
            if len(arguments) == 1 and arguments[0] not in ("", "-") and "$" not in arguments[0]:
                directory = os.path.abspath(os.path.join(directory or ".", arguments[0]))
            else:
                directory = None
        elif executable in SHELLS:
            options = iter(arguments)
            reads_stdin = False
            from_stdin = [stdin] if redirected else previous_cat
            for arg in options:
                if arg == "--":
                    arg = next(options, "-")
                    files = from_stdin if reads_stdin or arg == "-" else [arg]
                    break
                if arg == "-" or not arg.startswith(("-", "+")):
                    files = from_stdin if reads_stdin or arg == "-" else [arg]
                    break
                if arg.startswith("-") and not arg.startswith("--"):
                    if "c" in arg[1:]:
                        break
                    if "s" in arg[1:]:
                        reads_stdin = True
                if arg in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                    next(options, None)
            else:
                files = from_stdin
        elif executable in ("source", ".") and arguments:
            files = arguments[1:2] if arguments[0] == "--" else arguments[:1]
        elif "/" in word:
            files = [word]
        if executable == "cat" and token in ("|", "|&"):
            cat_files = [arg for arg in arguments if not arg.startswith("-")]
        for path in files:
            if not path or path == "-" or any(c in path for c in "$`\0"):
                continue
            if os.path.isabs(path) or directory is not None:
                yield os.path.abspath(os.path.join(directory or ".", path)), directory


def _script_merge_path(command, directory, operands):
    """Return the first script path with evidence of a gh merge, if any."""
    import os
    import re
    import stat

    from itertools import chain

    from shell_command import Denial, LITERAL_SENTINEL, SHELLS, mask_literals, strip_heredocs, walk_script

    names = "|".join(sorted(SHELLS | {"source"}))
    candidate = re.compile(rf"/|\b(?:{names})\b|(?:^|[\s;&|()])\.(?=\s)")
    if not candidate.search(command):
        return None

    endpoint = re.compile(r"/pulls/[0-9]+/merge(?:$|[?#])")
    # Anchor at shell command positions; a comment, echo argument, or gh pr
    # create body mentioning a merge should not itself imply an invocation.
    merge_line = re.compile(
        r"(?:^|[;&|])[ \t]*(?:(?:if|then|else|do|exec|command)[ \t]+)*"
        r"(?P<command>gh|\"?\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})\"?)[ \t]+"
        r"(?:pr[ \t]+merge(?=$|[ \t;&|])|api[ \t]+[^\n;|#]*?/merge(?=$|[ \t\"';&|?#]))",
        re.MULTILINE,
    )
    seen = {}

    def text_has_merge(text):
        matches = merge_line.finditer(text)
        first = next(matches, None)
        if first is None:
            return False
        masked = mask_literals(text)
        return any(masked[m.start("command")] != LITERAL_SENTINEL for m in chain((first,), matches))

    def scan(text, cwd, depth):
        if not depth or not candidate.search(text):
            return None
        shell_bodies = []
        bodies = []
        code, _ = strip_heredocs(text, shell_bodies, bodies)
        code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith("#"))
        missing_has_merge = any(text_has_merge(body) for body in bodies if body not in shell_bodies)
        try:
            for path, effective_cwd in _script_paths(code, cwd):
                key = (os.path.realpath(path), effective_cwd)
                if seen.get(key, 0) >= depth:
                    continue
                seen[key] = depth
                try:
                    if not stat.S_ISREG(os.stat(path).st_mode):
                        continue
                    # Recheck after opening, without blocking if the path was
                    # replaced with a FIFO between stat and open.
                    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as script:
                        if not stat.S_ISREG(os.fstat(script.fileno()).st_mode):
                            continue
                        prefix = script.read(4096)
                        if b"\0" in prefix:
                            continue
                        source = (prefix + script.read(256 * 1024 - len(prefix))).decode("utf-8", errors="replace")
                except FileNotFoundError:
                    if missing_has_merge:
                        return path
                    continue
                except OSError:
                    continue

                found_merge = False

                def visit(executable, arguments):
                    nonlocal found_merge
                    if executable == "gh":
                        words = operands(arguments)
                        found_merge |= words[:2] == ["pr", "merge"] or (
                            len(words) >= 2 and words[0] == "api" and bool(endpoint.search(words[1]))
                        )

                try:
                    walk_script(source, visit, (), {}, {}, set())
                except (Denial, RecursionError):
                    # Only a merge is evidence; an uninspectable script isn't.
                    pass
                if found_merge or text_has_merge(strip_heredocs(source)[0]):
                    return path
                nested = scan(source, effective_cwd, depth - 1)
                if nested:
                    return nested
        except Denial:
            # Do not make optional file discovery stricter than the walker.
            pass
        return None

    return scan(command, os.path.abspath(directory), 4)


def run(payload_text: str) -> None:
    import json
    import os
    import re
    import sys

    sys.path.insert(0, os.environ["HOOK_LIB_DIR"])

    from shell_command import Denial  # noqa: E402
    from branch_policy import (  # noqa: E402
        _hooks_for,
        _safe_branch,
        deny_gh_alias,
        deny_pr_merge,
    )
    from git_command import contextual_invocations  # noqa: E402
    from repo_policy import load as load_repository_policy  # noqa: E402

    # Options that consume the next token, so an operand scan does not mistake a
    # flag's value for the subcommand.
    # Kept deliberately tight: a boolean flag listed here would swallow the
    # subcommand and turn a deny into a miss.
    VALUE_OPTIONS = {
        "-R", "--repo", "--hostname", "--cache",
        "-X", "--method", "-H", "--header", "-q", "--jq", "--template",
        "-F", "--field", "-f", "--raw-field", "--input",
        "-b", "--body", "--body-file", "-t", "--title", "-B", "--base",
    }
    FIELD_OPTIONS = {"-f", "--raw-field", "-F", "--field", "--input"}
    READ_METHODS = {"GET", "HEAD"}
    MUTATION = re.compile(r"\bmutation\b", re.IGNORECASE)


    def deny(message: str) -> None:
        sys.stderr.write(f"[block-gh-unsafe] {message}\n")
        sys.exit(2)


    try:
        payload = json.loads(payload_text)
    except (json.JSONDecodeError, OSError):
        deny("hook input was not valid JSON; refusing to skip the GitHub safety check. Allowed next step: submit a valid tool payload; if the harness generated it, report the payload failure and continue independent work.")

    tool_input = payload.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        deny("hook tool_input was not an object; refusing to skip the GitHub safety check. Allowed next step: submit tool_input as an object; if the harness generated it, report the payload failure and continue independent work.")
    cmd = tool_input.get("command") or ""
    if not isinstance(cmd, str):
        deny("Bash command was not text. Allowed next step: submit the permitted command as a text string in tool_input.command.")
    if not cmd.strip():
        sys.exit(0)


    def operands(arguments: list[str]) -> list[str]:
        words = []
        index = 0
        while index < len(arguments):
            token = arguments[index]
            if token == "--":
                words.extend(arguments[index + 1 :])
                break
            if token.startswith("-") and token != "-":
                option = token.split("=", 1)[0]
                index += 1
                if option in VALUE_OPTIONS and "=" not in token and index < len(arguments):
                    index += 1
                continue
            words.append(token)
            index += 1
        return words


    def has_flag(arguments: list[str], *names: str) -> bool:
        return any(
            token == name or token.startswith(f"{name}=") for token in arguments for name in names
        )


    def option_value(arguments: list[str], *names: str) -> str:
        """The value of the last occurrence of an option, attached or separate."""
        value = ""
        for index, token in enumerate(arguments):
            for name in names:
                if token == name and index + 1 < len(arguments):
                    value = arguments[index + 1]
                elif token.startswith(f"{name}="):
                    value = token.split("=", 1)[1]
                elif len(name) == 2 and token.startswith(name) and len(token) > 2:
                    value = token[2:]
        return value


    def check_api(arguments: list[str], words: list[str]) -> None:
        endpoint = words[1] if len(words) > 1 else ""
        method = option_value(arguments, "-X", "--method").upper()
        if endpoint == "graphql":
            # GraphQL is a POST by transport; what decides read from write is the
            # document, not the verb.
            if MUTATION.search(" ".join(arguments)):
                deny(
                    "`gh api graphql` with a mutation writes to GitHub. Allowed next step: land any "
                    "repository change through a reviewed pull request; for an API-only effect, no "
                    "agent route exists here. Report the unmet need and continue independent work."
                )
            return
        if not method and any(
            token.split("=", 1)[0] in FIELD_OPTIONS for token in arguments if token.startswith("-")
        ):
            method = "POST"
        if method and method not in READ_METHODS:
            deny(
                f"`gh api -X {method}` mutates GitHub directly and bypasses review. Only `GET` and "
                "read-only `graphql` queries are open. Allowed next step: land any repository change "
                "through a reviewed pull request; for an API-only effect, no agent route exists here. "
                "Report the unmet need and continue independent work."
            )


    WORKFLOW_FILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*\Z")
    BRANCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/@+-]*\Z")
    SHA_REF = re.compile(r"[0-9a-fA-F]{40,64}\Z")
    RESERVED_BRANCHES = {"main", "master", "dev", "develop"}


    def deny_workflow_run(detail: str = "") -> None:
        suffix = f" {detail}" if detail else ""
        deny(
            "`gh workflow run` mutates CI unless it is the single admitted form "
            "`gh workflow run <workflow-file> --ref <pull-request-head-branch>`, run once for a "
            "pull request head GitHub never started (see \"A head GitHub never started\" in shared "
            f"conduct).{suffix} Allowed next step: use exactly that command as the only command in "
            "the call, for the pull request's own head branch; otherwise report the unmet "
            "manual-run need and continue independent work."
        )


    def check_workflow_dispatch(cmd: str, directory: str | None) -> None:
        from pathlib import Path  # noqa: E402
        from shell_command import Denial as ShellDenial  # noqa: E402
        from shell_command import mask_literals, split_clauses, tokenize  # noqa: E402

        try:
            tokens = tokenize(cmd)
        except ShellDenial:
            deny_workflow_run("The command could not be parsed safely.")
        clauses = split_clauses(tokens)
        if len(clauses) != 1:
            deny_workflow_run("It must be the only command in the Bash call.")
        clause = [str(token) for token in clauses[0]]
        if clause[:3] != ["gh", "workflow", "run"]:
            deny_workflow_run("A wrapper, assignment or second command is not admitted.")
        masked = mask_literals(cmd)
        if any(char in masked for char in ";&|()<>`$") or "\n" in masked or "\r" in masked:
            deny_workflow_run("A wrapper, operator, newline or substitution is not admitted.")

        workflow = ""
        ref = ""
        seen_ref = False
        rest = clause[3:]
        index = 0
        while index < len(rest):
            token = rest[index]
            if token in ("--ref", "-r"):
                if seen_ref or index + 1 >= len(rest):
                    deny_workflow_run("Give exactly one literal --ref branch.")
                ref = rest[index + 1]
                seen_ref = True
                index += 2
                continue
            if token.startswith("--ref="):
                if seen_ref:
                    deny_workflow_run("Give exactly one literal --ref branch.")
                ref = token.split("=", 1)[1]
                seen_ref = True
                index += 1
                continue
            if token.startswith("-r") and not token.startswith("--") and len(token) > 2:
                if seen_ref:
                    deny_workflow_run("Give exactly one literal --ref branch.")
                ref = token[2:]
                seen_ref = True
                index += 1
                continue
            if token.startswith("-"):
                deny_workflow_run("Inputs, repository overrides and other options are not admitted.")
            if workflow:
                deny_workflow_run("Name exactly one workflow file.")
            workflow = token
            index += 1

        if not workflow or not seen_ref or not ref:
            deny_workflow_run("Name the workflow file and exactly one --ref branch.")
        if not WORKFLOW_FILE.fullmatch(workflow) or ".." in workflow or "//" in workflow:
            deny_workflow_run("The workflow operand must be one literal workflow file name.")
        if ref.startswith("refs/heads/"):
            ref = ref[len("refs/heads/"):]
        if (
            ref.startswith("refs/")
            or not BRANCH_NAME.fullmatch(ref)
            or not _safe_branch(ref)
            or SHA_REF.fullmatch(ref)
        ):
            deny_workflow_run("The ref must be a literal branch name, never a tag, SHA or expression.")
        if ref in RESERVED_BRANCHES:
            deny_workflow_run(f"Branch `{ref}` is never dispatched by an agent.")

        try:
            policy = load_repository_policy(
                Path(_hooks_for(directory, os.path.join(os.environ["HOOK_LIB_DIR"], "..")))
            )
        except Exception as exc:
            deny_workflow_run(f"the repository policy could not be read safely ({exc}).")
        if workflow not in policy.ci_dispatch_workflows:
            deny_workflow_run(
                f"The repository has not listed `{workflow}` under `ciDispatch.workflows`; "
                "listing a workflow there is a reviewed change to that repository's "
                "`.claude/hooks/policy.json`."
            )
        branch_policy = policy.branch_policy
        if branch_policy is not None:
            guarded = {
                branch_policy["integrationBranch"],
                branch_policy["stableBranch"],
                *branch_policy.get("featureIntegrationBranches", ()),
            }
            if ref in guarded:
                deny_workflow_run(f"Branch `{ref}` is a shared branch under branchPolicy.")


    def check(words: list[str], arguments: list[str], directory: str | None) -> None:
        group = words[0] if words else ""
        action = words[1] if len(words) > 1 else ""

        try:
            alias_denial = deny_gh_alias(
                words,
                directory,
                os.path.join(os.environ["HOOK_LIB_DIR"], ".."),
            )
        except Exception as exc:
            deny(
                f"branchPolicy could not evaluate the GitHub CLI context safely ({exc}). Allowed next "
                "step: use a literal built-in `gh` command from the checked-out repository."
            )
        if alias_denial:
            deny(alias_denial)

        if group == "api":
            check_api(arguments, words)
            return
        if group == "auth" and action not in ("", "status"):
            deny(
                f"`gh auth {action}` touches the session's GitHub credentials. Never harvest "
                "credentials. Allowed next step: use `gh auth status` to inspect authentication "
                "without reading credentials; report any access gap and continue independent work."
            )
        if group == "repo" and action == "delete":
            deny("`gh repo delete` destroys the repository and every review record in it. Allowed next step: no agent route exists for repository deletion; report the unmet need in your result comment and continue independent work.")
        if group == "secret" and action in ("set", "delete", "remove"):
            deny(
                f"`gh secret {action}` changes Actions secrets outside Git review. Allowed next step: "
                "report the required secret change to the repository owner without exposing its value, "
                "and continue independent work; no agent route exists here."
            )
        if group == "release" and action.startswith("delete"):
            deny(f"`gh release {action}` destroys a published artifact with no recovery path. Allowed next step: no agent route exists for release deletion; report the unmet need in your result comment and continue independent work.")
        if group == "workflow" and action == "run":
            check_workflow_dispatch(cmd, directory)
            return
        if group == "workflow" and action == "disable":
            deny(
                f"`gh workflow {action}` mutates CI outside review. Workflow behaviour is defined in "
                "`.github/workflows/`. Allowed next step: submit any workflow change through a reviewed "
                "pull request and let its configured event trigger CI; report an unmet manual-run need "
                "and continue independent work."
            )
        if group == "pr" and action == "reopen":
            deny(
                "`gh pr reopen` retriggers CI by reopening a pull request, which is a re-queue; a "
                "pull request closed in error is reopened by a person. Allowed next step: leave it "
                "closed and report the error to a person, and use `gh run rerun` only for a failed or "
                "cancelled run on an unchanged head."
            )
        if group == "pr" and action == "merge" and has_flag(arguments, "--admin"):
            deny(
                "`gh pr merge --admin` merges past the branch protection rules and the required "
                "checks. Allowed next step: fix what the gate reports, rerun the checks, then use the "
                "ordinary reviewed merge flow only if your role permits merging; never override it."
            )
        if group == "pr" and action == "merge":
            try:
                denial = deny_pr_merge(
                    arguments,
                    directory,
                    os.path.join(os.environ["HOOK_LIB_DIR"], ".."),
                )
            except Exception as exc:
                deny(
                    f"branchPolicy could not be evaluated safely ({exc}). Allowed next step: inspect "
                    "the configured policy and actual PR metadata, then use its documented route."
                )
            if denial:
                deny(denial)


    try:
        base_directory = payload.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or "."
        for invocation in contextual_invocations(cmd, base_directory, executable_name="gh"):
            check(operands(invocation.arguments), invocation.arguments, invocation.directory)
    except Denial as denial:
        deny(denial.message)

    path = _script_merge_path(cmd, base_directory, operands)
    if path:
        deny(
            f"a gh merge inside a script file ({path}) cannot be bound to a reviewed head. "
            "Allowed next step: run `gh pr merge` as a top-level command from the pull request's "
            "head branch, as branchPolicy requires; do not wrap it in a script or another shell."
        )

    sys.exit(0)
