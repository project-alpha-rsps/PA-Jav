"""Shared Bash command inspection for repository PreToolUse hooks.

`runtime_rule.py`, `git_unsafe_rule.py` and `validation_rule.py`
all have to see through the same wrappers -- `bash -c`, `eval`, `xargs`,
`find -exec`, `env`, `sudo`, `timeout`, command substitution -- before they can
judge what a Bash call actually runs. The tokenizer and the unwrapping live here
so every hook inspects the same set of resolved commands. Heredoc bodies are cut
out before tokenising -- they are data, not code unless fed to a shell as its script -- and only an unquoted
delimiter leaves a body whose expansions are still inspected. Command
substitutions are masked out for the same reason: each one is its own quoting
context, so its body is walked separately rather than lexed inline with the
command that contains it.

This parser does not follow pipes into a shell, script files or other interpreters.
Inside a script a shell reads from stdin, only a command it identifies is refused; a line it cannot read stays allowed.

`walk()` raises `Denial` when a command cannot be inspected safely; each hook
catches it and emits its own prefixed deny message.
"""

from __future__ import annotations

import fnmatch
import functools
import os
import re
import shlex
import shutil
from pathlib import Path
from typing import Callable, Iterable

ENV_ASSIGN = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')
VARIABLE_REF = re.compile(r'^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$')
SHELLS = {"bash", "dash", "ksh", "sh", "zsh"}
# Tokens that stand in front of the real command, or close the construct one
# opened. Both kinds are skipped the same way: step past them and keep looking.
#
# The closing words matter because `split_clauses` breaks on `;`, so
# `mk(){ echo hi; }; mk` yields a clause that is just `}`. Without them,
# `command_index` returned that `}` as the executable and `resolve_executable`
# denied the whole command with "cannot safely resolve brace-expanded
# executable `}`" — a false positive on any shell function definition. A clause
# made only of these resolves to no command at all, which is correct: `}` runs
# nothing, and `walk` skips an index of -1.
SIMPLE_WRAPPERS = {
    "!",
    "{",
    "}",
    "command",
    "builtin",
    "do",
    "done",
    "elif",
    "else",
    "esac",
    "exec",
    "fi",
    "if",
    "nohup",
    "setsid",
    "then",
    "time",
    "until",
    "while",
}
FLOCK_VALUE_OPTIONS = frozenset({"-w", "--timeout", "--wait", "-E", "--conflict-exit-code"})
WATCH_VALUE_OPTIONS = frozenset({"-n", "--interval", "-q", "--equexit"})
STRACE_VALUE_OPTIONS = frozenset(
    {
        "-a", "--columns", "-b", "--decode-fds", "-e", "--trace",
        "-E", "--env", "-I", "--interruptible", "-o", "--output",
        "-p", "--attach", "-P", "--trace-path", "-s", "--string-limit",
        "-S", "--sortby", "-u", "--user", "-X", "--const-argv",
    }
)
PARALLEL_VALUE_OPTIONS = frozenset(
    {
        "-a", "--arg-file", "-I", "--replace", "--replace-str",
        "-j", "--jobs", "-n", "--max-args", "-N", "--max-args",
        "-S", "--sshlogin", "--sshloginfile", "--joblog",
        "--results", "--tmpdir", "--colsep", "--timeout", "--load",
        "--delay", "--retries", "--halt", "--memfree", "--tagstring",
        "--header", "--workdir", "--wd",
    }
)


# Only the runtime-provided CLI may be read from the environment. A write or
# source anywhere in the command makes that inherited identity untrustworthy;
# nested walks carry this sentinel as well as scanning their own command text.
CLI_PATH_VARIABLE = "MULTICA_CLI_PATH"
CLI_PATH_BASENAME = "multica"
CLI_PATH_TAINT = "\x00cli-path-assigned"
# An alias is a variable assigned the runtime path itself, used in a later
# clause: `M="$MULTICA_CLI_PATH"; "$M" ...`. Only an assignment whose raw source
# text is exactly one of these two spellings creates the alias: one double-quoted
# span holding nothing else, bounded by whitespace or a command separator. A view
# of the lexed value cannot tell whether a `$` expanded, so the raw text decides.
CLI_PATH_ALIAS = re.compile(r"^\$(?:\{MULTICA_CLI_PATH\}|MULTICA_CLI_PATH)$")
CLI_PATH_ALIAS_ASSIGNMENT = re.compile(
    r"(?<![^\s;&|(){}])([A-Za-z_][A-Za-z0-9_]*)="
    r'(?:"\$MULTICA_CLI_PATH"|"\$\{MULTICA_CLI_PATH\}")'
    r"(?![^\s;&|(){}])"
)
CLI_PATH_ALIAS_QUOTED = "\x00cli-path-alias-quoted:"
CLI_PATH_WRITE = re.compile(
    r"(?<![A-Za-z0-9_$])MULTICA_CLI_PATH(?:\[[^\]]*\])?\+?="
    r"|\b(?:export|declare|typeset|readonly|local|read|unset|env|printf|getopts|mapfile|readarray|for|select|let|eval)\b[^;&|\n]*(?<![A-Za-z0-9_$])MULTICA_CLI_PATH\b"
    r"|\$\{!?MULTICA_CLI_PATH[^}A-Za-z0-9_]"
)
# A lone `.` or `source` is a source command only in command position. This
# scan is run against the text with a proven literal data heredoc body masked,
# so prose in that body never taints the runtime path.
CLI_PATH_SOURCE = re.compile(
    r"(?:^|[;&|({`])\s*(?:source|\.)(?=$|[\s;&|()])"
    r"|(?:!|\b(?:then|do|else|elif|if|while|until|time|command|builtin|exec)\b)\s*(?:source|\.)(?=$|[\s;&|()])",
    re.MULTILINE,
)

CLI_PATH_SEGMENT_SPLIT = re.compile(r"[;&|\n(){}`]")
CLI_PATH_LEADING_KEYWORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "time"}
CLI_PATH_NAME_BUILTINS = {"declare", "typeset", "local", "readonly", "export"}
CLI_PATH_ANY_EXPANSION_BUILTINS = {"read", "mapfile", "readarray", "eval"}


# A bare word from the safe filename alphabet, or the same text fully quoted.
# The bare form excludes `#`, which Bash reads as the start of a comment at a
# word boundary: in `cd #…; cat …` the comment hides the cat, so that line can
# never prove the later body is heredoc data.
DATA_HEREDOC_LITERAL_WORD = (
    r"(?:[A-Za-z0-9_./+-]+|'[^'\\$`\n]*'|\"[^\"\\$`\n]*\")"
)
DATA_HEREDOC_CD_PREAMBLE = re.compile(
    r"[ \t]*cd[ \t]+" + DATA_HEREDOC_LITERAL_WORD + r"[ \t]*(?:;|&&|\n)[ \t]*"
)
DATA_HEREDOC_CAT_OPENER = re.compile(
    r"cat[ \t]+>[ \t]*" + DATA_HEREDOC_LITERAL_WORD + r"[ \t]+"
    r"<<(?P<quote>['\"])(?P<delimiter>[A-Za-z_][A-Za-z0-9_]*)(?P=quote)[ \t]*\n"
)


def mask_literal_data_heredoc_body(command: str) -> str:
    """Mask the body of an anchored `cat > FILE <<'DELIM'` data heredoc.

    `computed_cli_path_rebind` is a textual pre-scan: a line of prose that
    starts with `.` or `source` reads as a command even when it sits in a
    heredoc body whose quoted delimiter makes it inert data. This proves only
    the narrow shape the false refusal came from: an optional literal
    `cd …;` / `cd … &&` / `cd …` newline prefix, a standalone
    `cat > literal-file <<'DELIM'` opener as the first command, and an exact
    closing delimiter line. Anything ambiguous -- an unquoted delimiter, a
    path or cd target outside the safe bare or fully quoted form, a comment
    start such as `cd #…`, a CR or CRLF line ending, another command before
    it, a missing terminator -- returns the original text, so the
    full-original scan stays in force. Only the body region is masked; the
    opener line, the delimiter line and every other command stay visible.
    """
    preamble = DATA_HEREDOC_CD_PREAMBLE.match(command)
    opener = DATA_HEREDOC_CAT_OPENER.match(command, preamble.end() if preamble else 0)
    if not opener:
        return command
    delimiter = opener.group("delimiter")
    body_start = opener.end()
    cursor = body_start
    while True:
        end = command.find("\n", cursor)
        line = command[cursor:] if end < 0 else command[cursor:end]
        if line == delimiter:
            body = command[body_start:cursor]
            masked = "".join(
                char if char in "\r\n" else " " for char in body
            )
            return command[:body_start] + masked + command[cursor:]
        if end < 0:
            return command
        cursor = end + 1


def computed_cli_path_rebind(command: str) -> bool:
    """True when a builtin may bind a computed name, or a file is sourced.

    `declare "$v=x"` can rebind MULTICA_CLI_PATH although the command never
    spells the name. Fails closed: a `$` in the name position of an assignment
    builtin, in any argument of `read`, `mapfile`, `readarray` or `eval`, in
    the target of `printf -v` or `declare -n`, or a `source` or `.` command
    taints the command.
    """
    for segment in CLI_PATH_SEGMENT_SPLIT.split(command):
        words = segment.split()
        while words:
            first = words[0].lstrip("\\").strip("'\"")
            if first in CLI_PATH_LEADING_KEYWORDS or first in ("builtin", "command"):
                words = words[1:]
                if first == "command":
                    while words and words[0] in ("-p", "-v", "-V", "--"):
                        words = words[1:]
            elif ENV_ASSIGN.match(words[0]):
                words = words[1:]
            else:
                break
        if not words:
            continue
        head, rest = words[0].lstrip("\\").strip("'\""), words[1:]
        if head in ("source", "."):
            return True
        if head in CLI_PATH_ANY_EXPANSION_BUILTINS:
            if any("$" in word for word in rest):
                return True
        elif head == "printf":
            if "-v" in rest and any("$" in word for word in rest):
                return True
        elif head in CLI_PATH_NAME_BUILTINS:
            if any(
                word.startswith("-") and not word.startswith("--") and "n" in word
                for word in rest
            ) and any("$" in word for word in rest):
                return True
            for word in rest:
                if not word.startswith("-") and "$" in word.split("=", 1)[0]:
                    return True
    return False


LITERAL_SENTINEL = "\x01"
SUBSTITUTION_PLACEHOLDER = "$__command_substitution__"


class Denial(Exception):
    """A command that cannot be inspected safely, or that a visitor rejected."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class Uninspectable(Denial):
    """A command the parser cannot read, as opposed to one it identified."""


class Word(str):
    """A token, plus whether any of its characters were quoted or escaped.

    The shell brace-expands and globs an unquoted word only, so the checks that
    read `{`, `}` and `*?[` in an executable name must not fire on a word whose
    text came from inside quotes: `jq '{a: .b}'` is a literal filter, not a
    brace expansion.
    """

    __slots__ = ("literal", "masked", "expanding")

    def __new__(
        cls,
        text: str,
        literal: bool = False,
        masked: str | None = None,
        expanding: str | None = None,
    ) -> "Word":
        word = super().__new__(cls, text)
        word.literal = literal
        word.masked = text if masked is None else masked
        # Bare and double-quoted text kept, single-quoted and escaped text masked:
        # the characters Bash still expands. Without the view, the plain text
        # stands in, which can only count more writes, never fewer.
        word.expanding = text if expanding is None else expanding
        return word


def deny(message: str) -> None:
    raise Denial(message)


def deny_dynamic_command_option(token: str) -> None:
    uninspectable(
        f"cannot safely resolve dynamic `command` option `{token}`. "
        "Allowed next step: use literal command options so the executable can be "
        "checked; no route is granted to run a blocked executable."
    )


def uninspectable(message: str) -> None:
    raise Uninspectable(message)


def normalize_newlines(command: str) -> str:
    output = []
    quote = ""
    escaped = False
    for char in command:
        if escaped:
            output.append(char)
            escaped = False
            continue
        if char == "\\" and quote != "'":
            output.append(char)
            escaped = True
            continue
        if char in ("'", '"'):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
            output.append(char)
            continue
        output.append(";" if char in "\r\n" and not quote else char)
    return "".join(output)


REDIRECT_OPERATOR = re.compile(r"(?:[0-9]+|&)?(?:>>|>\||>&|<>|>|<)")
# A redirection word in command position: an optional file descriptor
# (`9`), variable name (`{fd}`) or `&`, then one redirection operator. `<<`
# and `<<<` are included because `strip_redirections` drops them as arguments;
# `redirect_word_end` keeps them out of the command-word skip, where heredocs
# and here-strings have their own handling.
REDIRECT_WORD = re.compile(
    r"^(?:\d+|\{[A-Za-z_][A-Za-z0-9_]*\}|&)?(?:>>|>\||>&|<>|<<<|<<|>|<)"
)
REDIRECT_DUP_TARGET = re.compile(r"[0-9]+-?|-")


def strip_leading_redirects(command: str) -> str:
    """Drop redirections that sit where a command's name belongs.

    `>out git push --force` and `2>&1 kubectl delete ns x` run the command that
    follows the redirect; left in place, the redirect token is read as the
    executable. A redirect after the name is left alone, as are `<(`, `>(`,
    `<<<` and heredocs, which have their own handling.
    """
    output = []
    quote = ""
    escaped = False
    at_start = True
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if escaped:
            output.append(char)
            escaped = False
            index += 1
            continue
        if char == "\\" and quote != "'":
            output.append(char)
            escaped = True
            at_start = False
            index += 1
            continue
        if char in ("'", '"') and (not quote or quote == char):
            quote = "" if quote else char
            output.append(char)
            at_start = False
            index += 1
            continue
        if quote:
            output.append(char)
            index += 1
            continue
        if char in ";&|(){\n`" and not (char == "&" and REDIRECT_OPERATOR.match(command, index)):
            at_start = True
            output.append(char)
            index += 1
            continue
        if char in " \t":
            output.append(char)
            index += 1
            continue
        if at_start:
            match = REDIRECT_OPERATOR.match(command, index)
            if match and not command.startswith(("<<", "<(", ">("), match.end() - 1):
                cursor = match.end()
                if match.group().endswith(">&"):
                    dup = REDIRECT_DUP_TARGET.match(command, cursor)
                    if dup:
                        index = dup.end()
                        output.append(" ")
                        continue
                while cursor < length and command[cursor] in " \t":
                    cursor += 1
                target_quote = ""
                while cursor < length:
                    c = command[cursor]
                    if target_quote:
                        if c == target_quote:
                            target_quote = ""
                    elif c in ("'", '"'):
                        target_quote = c
                    elif c in " \t\n;&|()":
                        break
                    cursor += 1
                index = cursor
                output.append(" ")
                continue
        at_start = False
        output.append(char)
        index += 1
    return "".join(output)


def strip_redirections(arguments: list[str]) -> list[str]:
    """Drop shell redirection words from a command's argument list.

    `walk` passes a clause's tokens through with redirections intact, so
    `gh pr merge 12 2>&1` arrives with `2>` among the arguments and a later
    argument parser reads it as a second operand. The shell removes these
    before the command runs; they are not arguments.

    A word whose text was quoted or escaped is a real argument: `--subject ">"`
    keeps its `>`. An unquoted operator with no attached target (`>` then
    `/tmp/out`) takes the next token as the file the shell would open, so both
    are dropped. `>>`, `>|`, `>&`, `<>`, `<<<`, `<<`, `>` and `<` are matched,
    with an optional fd number or `&` prefix.
    """
    kept: list[str] = []
    index = 0
    while index < len(arguments):
        token = arguments[index]
        index += 1
        if getattr(token, "literal", False):
            kept.append(token)
            continue
        match = REDIRECT_WORD.match(token)
        if not match:
            kept.append(token)
            continue
        if match.end() == len(token):
            # The operator has no target attached: the next token is its target.
            if (
                str(token)[-1:] in (">", "<")
                and index < len(arguments)
                and str(arguments[index]) == "&"
            ):
                # `2>&1` reaches here as `2>`, `&`, `1`; all three belong to the
                # redirection.
                index = min(index + 2, len(arguments))
            elif index < len(arguments):
                index += 1
    return kept


def redirect_word_end(tokens: list[str], index: int) -> int:
    """Index just past a redirection word and its target, or `index` if none.

    An operator with no attached target takes the next word as its target. A
    quoted or escaped word is literal text: `'>f' kubectl` runs a command named
    `>f`, so it is never skipped here. `<<` and `<<<` are heredocs and
    here-strings, handled before tokenising; they are not skipped here either.
    """
    token = tokens[index]
    match = REDIRECT_WORD.match(str(token))
    if not match:
        return index
    # The masked token keeps an unquoted operator and blanks a quoted or
    # escaped one, so `9>>"$HOME/x.lock"` is a redirect while `'>f'` is not.
    if not REDIRECT_WORD.match(getattr(token, "masked", str(token))):
        return index
    if match.group().endswith(("<<<", "<<")):
        return index
    if match.end() < len(token):
        return index + 1
    # `2>&1` lexes as `2>`, `&`, `1`. The `&` belongs to the redirection when
    # the operator ended in `>` or `<`; consume its target too.
    if (
        str(token)[-1:] in (">", "<")
        and index + 1 < len(tokens)
        and str(tokens[index + 1]) == "&"
    ):
        return min(index + 3, len(tokens))
    return min(index + 2, len(tokens))


def fd_dup_prefix(token: str) -> bool:
    """True for `N>`/`N<`/`>`/`<` waiting for the `&` the lexer split off."""
    text = str(token)
    if not text or text[-1] not in "><":
        return False
    match = REDIRECT_WORD.match(text)
    if not match or match.end() != len(text):
        return False
    return bool(REDIRECT_WORD.match(getattr(token, "masked", text)))


def mask_literals(command: str) -> str:
    """The command with every quoted or escaped character replaced by a
    same-width sentinel.

    Quote delimiters, escapes and unquoted whitespace keep their offsets, so
    lexing the result yields exactly the same token structure. A token that
    differs from the one the unmasked text produced carried literal text.
    """
    output = []
    quote = ""
    escaped = False
    for char in command:
        if escaped:
            output.append(LITERAL_SENTINEL)
            escaped = False
            continue
        if char == "\\" and quote != "'":
            output.append(char)
            escaped = True
            continue
        if char in ("'", '"') and (not quote or quote == char):
            quote = "" if quote else char
            output.append(char)
            continue
        output.append(LITERAL_SENTINEL if quote else char)
    return "".join(output)


def mask_single_quoted(command: str) -> str:
    """Mask single-quoted and escaped characters; keep bare and double-quoted text.

    `mask_literals` cannot tell `"${NAME:=x}"` (which expands and assigns from a
    double-quoted span) from a single-quoted or escaped copy. This view keeps
    double-quoted content and masks only what Bash never expands.
    """
    output = []
    quote = ""
    escaped = False
    for char in command:
        if escaped:
            output.append(LITERAL_SENTINEL)
            escaped = False
            continue
        if char == "\\" and quote != "'":
            output.append(char)
            escaped = True
            continue
        if char in ("'", '"') and (not quote or quote == char):
            quote = "" if quote else char
            output.append(char)
            continue
        if quote == "'":
            output.append(LITERAL_SENTINEL)
            continue
        output.append(char)
    return "".join(output)


def lex(command: str) -> list[str]:
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
        lexer.commenters = ""
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError as exc:
        uninspectable(f"could not parse Bash command safely: {exc}. Allowed next step: correct the shell syntax of a permitted command and submit a plainly inspectable call; do not change interpreters to repeat a blocked effect.")
    return []


def strip_line_continuations(command: str) -> str:
    """Turn an unescaped `\\` immediately followed by a newline into whitespace.

    Bash deletes that pair as a line continuation everywhere except inside
    single quotes, where a backslash is always literal. Left alone, the
    tokeniser reads the joined line as one word: `\\`-newline-`echo a && \\`-
    newline-`echo b` resolves to a single dynamic executable whose name
    contains a newline, denied rather than walked as the two commands it is.
    """
    output = []
    quote = ""
    escaped = False
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if escaped:
            output.append(char)
            escaped = False
            index += 1
            continue
        if char == "\\" and quote != "'":
            if command[index + 1 : index + 2] == "\n":
                output.append(" ")
                index += 2
                continue
            output.append(char)
            escaped = True
            index += 1
            continue
        if char in ("'", '"'):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
            output.append(char)
            index += 1
            continue
        output.append(char)
        index += 1
    return "".join(output)


def shell_command_option(arguments: list[str]) -> int:
    """Index of the `-c` option that carries a command string, or -1."""
    for index, option in enumerate(arguments):
        if option == "-c" or (
            option.startswith("-") and not option.startswith("--") and "c" in option[1:]
        ):
            return index
    return -1


def reads_stdin_as_script(executable: str, arguments: list[str]) -> bool:
    """A shell with no `-c` string and no script operand runs what it is fed."""
    if executable not in SHELLS:
        return False
    if shell_command_option(arguments) >= 0:
        return False
    return not any(not token.startswith("-") for token in arguments)


GIT_VALUE_OPTIONS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
     "--super-prefix", "--config-env", "--attr-source"}
)


def git_aliases(arguments: list[str]) -> dict[str, str]:
    """Aliases defined by `-c alias.NAME=VALUE` among git's global options."""
    aliases: dict[str, str] = {}
    index = 0
    while index < len(arguments):
        token = str(arguments[index])
        if token == "--" or not token.startswith("-"):
            break
        value = None
        if token == "-c" and index + 1 < len(arguments):
            value = str(arguments[index + 1])
            index += 2
        elif token.startswith("-c") and not token.startswith("--") and len(token) > 2:
            value = token[2:]
            index += 1
        elif token in GIT_VALUE_OPTIONS:
            index += 2
        else:
            index += 1
        if value is not None and value.lower().startswith("alias.") and "=" in value:
            name, _, body = value[len("alias."):].partition("=")
            aliases[name.lower()] = body
    return aliases


def git_alias_shell_commands(arguments: list[str]) -> list[str]:
    """The shell commands of every `!` alias defined on the git command line."""
    return [body[1:] for body in git_aliases(arguments).values() if body.startswith("!")]


def tokenize(command: str) -> list[Word]:
    normalized = normalize_newlines(strip_line_continuations(command))
    plain = lex(normalized)
    masked = lex(mask_literals(normalized))
    if len(masked) != len(plain):
        return [Word(token) for token in plain]
    expanding = lex(mask_single_quoted(normalized))
    if len(expanding) != len(plain):
        expanding = plain
    return [
        Word(token, token != mask, mask, view)
        for token, mask, view in zip(plain, masked, expanding)
    ]


def script_file_tokens(command: str) -> list[Word]:
    """Keep pipeline operators and separate file redirects for the gh rule."""
    spacing = []
    start = 0
    for match in re.finditer(r"(?:(?<![^\s;&|()])[0-9]+)?(?:<<<|<<|>>|<>|[<>]&|[<>])", mask_literals(command)):
        spacing.extend((command[start:match.start()], " ", match.group(), " "))
        start = match.end()
    return tokenize("".join(spacing) + command[start:])


def split_clauses(tokens: list[str]) -> list[list[str]]:
    clauses = []
    current: list[str] = []
    for token in tokens:
        if token == "&" and current and fd_dup_prefix(current[-1]):
            # `2>&1` reaches here as `2>`, `&`, `1`; the `&` is part of the
            # redirection, not a background separator.
            current.append(token)
            continue
        if (
            token
            and not getattr(token, "literal", False)
            and all(char in ";&|()" for char in token)
        ):
            if current:
                clauses.append(current)
                current = []
        else:
            current.append(token)
    if current:
        clauses.append(current)
    return clauses


# Compound constructs that run their body in the current shell, but whose whole
# command becomes a subshell when it is a pipeline stage or a background job.
_COMPOUND_OPENERS = {"{": "brace", "if": "if", "for": "loop", "select": "loop", "while": "loop", "until": "loop", "case": "case"}
_COMPOUND_CLOSERS = {"}": "brace", "fi": "if", "done": "loop", "esac": "case"}


def split_clauses_with_context(tokens: list[str]) -> tuple[list[list[str]], list[bool]]:
    """`split_clauses`, plus whether each clause runs in the current shell.

    A clause is not current when it is inside `( … )`, is a pipeline stage, or is
    a `&` background job. A compound body that is itself piped or backgrounded is
    marked with it, so `{ M=…; } | cat` does not leave a marker in the parent.
    """
    clauses: list[list[str]] = []
    contexts: list[bool] = []
    current: list[str] = []
    frames: list[tuple[str, int]] = []
    depth = 0
    start_depth = 0
    clause_pipeline = False
    next_pipeline = False

    def flush(is_background: bool = False) -> tuple[int, object] | None:
        nonlocal current, clause_pipeline
        if not current:
            return None
        index = len(clauses)
        first_token = current[0]
        clauses.append(current)
        contexts.append(start_depth == 0 and not clause_pipeline and not is_background)
        current = []
        clause_pipeline = False
        return index, first_token

    for token in tokens:
        if token == "&" and current and fd_dup_prefix(current[-1]):
            current.append(token)
            continue
        if (
            token
            and not getattr(token, "literal", False)
            and all(char in ";&|()" for char in token)
        ):
            text = str(token)
            flushed = flush(is_background=(text == "&"))
            if flushed is not None:
                index, first_token = flushed
                if not getattr(first_token, "literal", False):
                    first = str(first_token)
                    opener = _COMPOUND_OPENERS.get(first)
                    if opener:
                        frames.append((opener, index))
                    closer = _COMPOUND_CLOSERS.get(first)
                    if closer:
                        for position in range(len(frames) - 1, -1, -1):
                            if frames[position][0] == closer:
                                _, frame_start = frames.pop(position)
                                if text in ("|", "|&", "&"):
                                    for clause_index in range(frame_start, index + 1):
                                        contexts[clause_index] = False
                                break
            if text in ("|", "|&"):
                if flushed is not None:
                    contexts[flushed[0]] = False
                next_pipeline = True
            elif text == "&":
                if flushed is not None:
                    contexts[flushed[0]] = False
                next_pipeline = False
            elif text == "(":
                depth += 1
                next_pipeline = False
            elif text == ")":
                depth = max(0, depth - 1)
                next_pipeline = False
            else:
                next_pipeline = False
            start_depth = depth
            clause_pipeline = next_pipeline
            next_pipeline = False
        else:
            if not current:
                start_depth = depth
                clause_pipeline = next_pipeline
                next_pipeline = False
            current.append(token)
    flush()
    return clauses, contexts


def validation_preserves_status(
    command: str, pattern: re.Pattern, is_commit: Callable[[str], bool] | None = None
) -> bool:
    """Additional, conservative evidence check; never broadens the policy regex.

    Keep clause text as written (including quotes and assignments). Redirection
    ampersands are not list operators. A pending commit ends the inspected
    prefix: its own result and any later recovery clause are irrelevant.
    """
    if not pattern.search(command):
        return False
    text = strip_line_continuations(command).strip()
    masked = mask_literals(text)
    # Match redirection ampersands first so `2>&1` and `&>log` stay in a clause.
    operators = list(re.finditer(r"[<>]&|&>>?|&&|\|\||[;&|()\r\n]", masked))
    clauses = []
    joins = []
    start = 0
    for match in operators:
        operator = match.group()
        if operator in (">&", "<&", "&>", "&>>"):
            continue
        clauses.append(text[start:match.start()].strip())
        joins.append(operator)
        start = match.end()
    clauses.append(text[start:].strip())
    if is_commit is not None:
        commit_at = next((i for i, clause in enumerate(clauses) if is_commit(clause)), -1)
        if commit_at < 0:
            return False
        clauses = clauses[:commit_at + 1]
        joins = joins[:commit_at]
    if any(join not in ("&&", ";", "\n", "\r") for join in joins):
        return False
    for clause in clauses:
        try:
            tokens = tokenize(clause)
        except Denial:
            return False
        if not tokens or scan_substitutions(clause)[1] or "<<" in mask_literals(clause):
            return False
        index = 0
        while index < len(tokens) and ENV_ASSIGN.match(tokens[index]):
            index += 1
        if index == len(tokens):
            return False
        executable = tokens[index].rsplit("/", 1)[-1]
        if executable in SIMPLE_WRAPPERS | {"for", "select", "case", "function", "coproc", "eval", "source", "."}:
            return False
        try:
            index = command_index(tokens)
        except Denial:
            return False
        if index < 0:
            return False
        executable = tokens[index].rsplit("/", 1)[-1]
        if executable in {"eval", "source", ".", "find"}:
            return False
        if executable in SHELLS and any(
            token.startswith("-") and "c" in token[1:] for token in tokens[index + 1:]
        ):
            return False
    candidates = clauses[:-1] if is_commit is not None else clauses
    last = max((i for i, clause in enumerate(candidates) if pattern.search(clause)), default=-1)
    return last >= 0 and all(join == "&&" for join in joins[last:])


def skip_options(tokens: list[str], index: int, value_options: set[str]) -> int:
    while index < len(tokens):
        token = tokens[index]
        if token == "--":
            return index + 1
        if not token.startswith("-") or token == "-":
            return index
        option = token.split("=", 1)[0]
        index += 1
        if option in value_options and "=" not in token and index < len(tokens):
            index += 1
    return index


def resolve_command_word(token: str, variables: dict[str, str]) -> str:
    """Expand whole-word and embedded variable references, refusing cycles."""
    def resolve_name(name: str, seen: set[str]) -> str:
        if name not in variables or name in seen:
            deny_dynamic_command_option(f"${name}")
        value = variables[name]
        match = VARIABLE_REF.fullmatch(value)
        if match:
            return resolve_name(match.group(1) or match.group(2), seen | {name})
        return value

    match = VARIABLE_REF.fullmatch(token)
    if match:
        return resolve_name(match.group(1) or match.group(2), set())

    def replace(match: re.Match[str]) -> str:
        return resolve_name(match.group(1) or match.group(2), set())

    return re.sub(
        r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
        replace,
        token,
    )


def command_index(tokens: list[str], variables: dict[str, str] | None = None) -> int:
    variables = variables or {}
    i = 0
    while i < len(tokens):
        token = tokens[i]
        redirect_end = redirect_word_end(tokens, i)
        if redirect_end != i:
            i = redirect_end
            continue
        name = token.rsplit("/", 1)[-1]
        if ENV_ASSIGN.match(token) or _assignment_name(str(token)) is not None:
            i += 1
            continue
        if name == "env":
            if any(
                option in {"-S", "--split-string"} or option.startswith("--split-string=")
                for option in tokens[i + 1 :]
            ):
                uninspectable("env --split-string cannot be inspected safely. Allowed next step: write a permitted command with literal arguments rather than a split string; do not use another wrapper to repeat a blocked effect.")
            i = skip_options(tokens, i + 1, {"-C", "--chdir", "-S", "--split-string", "-u", "--unset"})
            while i < len(tokens) and ENV_ASSIGN.match(tokens[i]):
                i += 1
            continue
        if name == "sudo":
            i = skip_options(
                tokens,
                i + 1,
                {"-C", "--close-from", "-D", "--chdir", "-g", "--group", "-h", "--host", "-p", "--prompt", "-R", "--chroot", "-T", "--command-timeout", "-u", "--user"},
            )
            continue
        if name == "timeout":
            i = skip_options(
                tokens,
                i + 1,
                {"-k", "--kill-after", "-s", "--signal"},
            )
            if i < len(tokens):
                i += 1
            continue
        if name == "nice":
            i = skip_options(tokens, i + 1, {"-n", "--adjustment"})
            continue
        if name == "stdbuf":
            i = skip_options(tokens, i + 1, {"-i", "-o", "-e", "--input", "--output", "--error"})
            continue
        if name == "busybox":
            # `busybox sh -c ...` runs the applet named by the next word.
            i += 1
            continue
        if name == "command" and lookup_only(tokens[i + 1 :]):
            # `command -v NAME` and `command -V NAME` look a name up and print
            # it; nothing runs, so a loop variable there is not an executable.
            return -1
        if name in SIMPLE_WRAPPERS:
            if name == "command":
                # Resolve variable-backed option words before skipping them;
                # otherwise `command $o kubectl` treats `$o` as the executable.
                resolved = list(tokens)
                cursor = i + 1
                while cursor < len(tokens):
                    token = str(tokens[cursor])
                    if "$" in token:
                        token = resolve_command_word(token, variables)
                        if any(char.isspace() for char in token):
                            deny_dynamic_command_option(token)
                        if token.startswith("-") and token != "--" and not re.fullmatch(
                            r"-[pvV]+", token
                        ):
                            deny_dynamic_command_option(token)
                        resolved[cursor] = token
                    if token == "--" or not token.startswith("-") or token == "-":
                        break
                    cursor += 1
                i = skip_options(resolved, i + 1, set())
            else:
                i = skip_options(tokens, i + 1, set())
            continue
        return i
    return -1


def lookup_only(arguments: list[str]) -> bool:
    """True when `command`'s options make it describe NAME instead of running it."""
    for token in arguments:
        if not re.fullmatch(r"-[pvV]+", token):
            return False
        if "v" in token or "V" in token:
            return True
    return False


def cli_path_write_pattern(name: str) -> re.Pattern[str]:
    """The `CLI_PATH_WRITE` forms, applied to one variable name."""
    bare = re.escape(name)
    return re.compile(
        r"(?<![A-Za-z0-9_$])" + bare + r"(?:\[[^\]]*\])?\+?="
        r"|\b(?:export|declare|typeset|readonly|local|read|unset|env|printf|getopts|mapfile|readarray|for|select|let|eval)\b[^;&|\n]*(?<![A-Za-z0-9_$])" + bare + r"\b"
        r"|\$\{!?" + bare + r"[^}A-Za-z0-9_]"
        r"|\bprintf\b[^;&|\n]*-v" + bare + r"\b"
        r"|(?<![A-Za-z0-9_/$])(?:source|\.)(?=$|[\s;&|()])"
    )


# A nameref makes a name an alias for another variable, which the tracker does
# not follow; any such declaration fails the whole command closed.
CLI_PATH_NAMEREF = re.compile(r"\b(?:declare|local|typeset)\b[^;&|\n]*\s-[A-Za-z]*n")


@functools.lru_cache(maxsize=512)
def variable_nonplain_write_pattern(name: str) -> re.Pattern[str]:
    """Write forms to `name` the tracker does not model as a plain assignment.

    Covers the assignment builtins (`select` and `let` included), `NAME+=`,
    `NAME[...]=`, arithmetic `(( NAME = … ))`, `wait -p NAME`, `coproc NAME`,
    and the attached `printf -vNAME` (the separate form is caught by the builtin
    branch). Sourcing, which can rebind any name, is recognised only as a
    command head by `variable_command_word_taint`, so a `.` argument such as
    `git add .` marks nothing.
    """
    bare = re.escape(name)
    return re.compile(
        r"(?<![A-Za-z0-9_$])" + bare + r"\+="
        r"|(?<![A-Za-z0-9_$])" + bare + r"\[[^\]]*\]\+?="
        r"|\b(?:for|select|read|mapfile|readarray|getopts|declare|typeset|local|export|readonly|unset|let|eval)\b[^;&|\n]*(?<![A-Za-z0-9_$])" + bare + r"\b"
        r"|\bprintf\b[^;&|\n]*-v\s*(?<![A-Za-z0-9_$])" + bare + r"\b"
        r"|\bprintf\b[^;&|\n]*-v" + bare + r"\b"
        r"|\bwait\b[^;&|\n]*-p\s*(?<![A-Za-z0-9_$])" + bare + r"\b"
        r"|\bwait\b[^;&|\n]*-p" + bare + r"\b"
        r"|\bcoproc\b[^;&|\n]*(?<![A-Za-z0-9_$])" + bare + r"\b"
        r"|\(\([^)]*(?<![A-Za-z0-9_$])" + bare + r"\b\s*(?:\+\+|--|[-+*/%]?=)"
    )


@functools.lru_cache(maxsize=512)
def variable_default_write_pattern(name: str) -> re.Pattern[str]:
    """`${NAME:=…}` / `${NAME=…}`, which assign whether bare or double-quoted."""
    return re.compile(r"\$\{!?" + re.escape(name) + r":?=")


def variable_command_word_taint(command: str) -> str | None:
    """Why any variable may be rebound unseen: `computed`, `source` or `eval`.

    `None` when no computed name, source, dot or eval appears in `command`. A
    sourced file or an `eval` is named first, so the refusal can point to the
    route that recovers from it.
    """
    computed = computed_cli_path_rebind(mask_literal_data_heredoc_body(command))
    masked = mask_literals(command)
    for segment in CLI_PATH_SEGMENT_SPLIT.split(masked):
        words = segment.split()
        while words:
            first = words[0].lstrip("\\").strip("'\"")
            if first in CLI_PATH_LEADING_KEYWORDS or first in ("builtin", "command"):
                words = words[1:]
                if first == "command":
                    while words and words[0] in ("-p", "-v", "-V", "--"):
                        words = words[1:]
            elif ENV_ASSIGN.match(words[0]):
                words = words[1:]
            else:
                break
        if not words:
            continue
        head = words[0].lstrip("\\").strip("'\"")
        if head in ("source", "."):
            return "source"
        if head == "eval":
            return "eval"
    return "computed" if computed else None


# State the tracker carries into every nested walk through `variables.copy()`.
# A name some write the tracker does not model has rewritten holds the
# sentinel, which no check resolves; the all-names key holds the reason any
# name may have been rewritten unseen.
VARIABLE_REWRITTEN = "$\x00rewritten"
VARIABLE_TAINT_ALL = "\x00variable-taint-all"
VARIABLE_REF_NAME = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
VARIABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
ARITHMETIC_WRITE_OP = re.compile(r"\+\+|--|[-+*/%]?=")
ARITHMETIC_STEP = re.compile(r"(?:\+\+|--)?([A-Za-z_][A-Za-z0-9_]*)(?:\+\+|--)")
WRITE_BUILTINS = frozenset(
    {
        "coproc",
        "declare",
        "export",
        "for",
        "getopts",
        "let",
        "local",
        "mapfile",
        "printf",
        "read",
        "readarray",
        "readonly",
        "select",
        "trap",
        "typeset",
        "unset",
        "wait",
    }
)
READ_OPTION_VALUES = frozenset("adinNptu")
MAPFILE_OPTION_VALUES = frozenset("dnOsucC")


def resolve_variable_word(token: str, variables: dict[str, str]) -> str | None:
    """Resolve a token's modelled variable references without raising."""
    def resolve_name(name: str, seen: set[str]) -> str | None:
        if name not in variables or name in seen:
            return None
        value = variables[name]
        if value == VARIABLE_REWRITTEN or value.startswith("\x00"):
            return None
        match = VARIABLE_REF.fullmatch(value)
        if match:
            return resolve_name(match.group(1) or match.group(2), seen | {name})
        return value

    if "$" not in str(token):
        return str(token)
    match = VARIABLE_REF.fullmatch(str(token))
    if match:
        return resolve_name(match.group(1) or match.group(2), set())
    unresolved = False

    def replace(found: re.Match[str]) -> str:
        nonlocal unresolved
        value = resolve_name(found.group(1) or found.group(2), set())
        if value is None:
            unresolved = True
            return ""
        return value

    resolved = re.sub(
        r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)",
        replace,
        str(token),
    )
    return None if unresolved else resolved


def _assignment_name(word: str) -> str | None:
    match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\[[^\]]*\])?\+?=", word)
    if match:
        return match.group(1)
    return None


def _dequoted_writes(
    clause: list[str],
    variables: dict[str, str],
    include_plain: bool = False,
    depth: int = 0,
) -> tuple[set[str], str | None]:
    """Names a clause writes through dequoted write-builtin positions.

    The masked views cannot see a builtin or target name that was quoted or
    escaped; this scanner reads the dequoted Word text instead. It only records
    explicit writes in builtin argument positions, so prose arguments to an
    ordinary command are not treated as assignments.
    """
    written: set[str] = set()
    reason: str | None = None

    def mark_name(value: str) -> None:
        nonlocal reason
        if "$" in value:
            reason = reason or "computed"
        elif VARIABLE_NAME.fullmatch(value):
            written.add(value)

    try:
        index = command_index(clause, variables)
    except Denial:
        index = -1
    if include_plain:
        prefix = clause if index < 0 else clause[:index]
        for token in prefix:
            word = str(token)
            name = _assignment_name(word)
            if name is not None:
                written.add(name)
    if index < 0:
        return written, reason
    head_word = str(clause[index])
    if "$" in head_word:
        resolved = resolve_variable_word(head_word, variables)
        if resolved is None:
            return written, reason
        head_word = resolved
    head = head_word.rsplit("/", 1)[-1]
    if head not in WRITE_BUILTINS:
        return written, reason
    if head == "trap" and depth >= 8:
        return written, "computed"
    args = [str(token) for token in strip_redirections(clause[index + 1 :])]

    if head in ("for", "select"):
        if args:
            mark_name(args[0])
    elif head == "read":
        if any("$" in arg for arg in args):
            reason = reason or "computed"
        j = 0
        terminated = False
        while j < len(args):
            token = args[j]
            j += 1
            if terminated:
                mark_name(token)
                continue
            if token == "--":
                terminated = True
                continue
            if token == "-" or not token.startswith("-") or len(token) == 1:
                terminated = True
                mark_name(token)
                continue
            if token.startswith("--"):
                continue
            chars = token[1:]
            k = 0
            while k < len(chars):
                flag = chars[k]
                k += 1
                if flag in READ_OPTION_VALUES:
                    remainder = chars[k:]
                    if remainder:
                        if flag == "a":
                            mark_name(remainder)
                        k = len(chars)
                    else:
                        if j < len(args):
                            value = args[j]
                            j += 1
                            if flag == "a":
                                mark_name(value)
                        k = len(chars)
                    break
    elif head in ("mapfile", "readarray"):
        if any("$" in arg for arg in args):
            reason = reason or "computed"
        j = 0
        terminated = False
        while j < len(args):
            token = args[j]
            j += 1
            if terminated:
                mark_name(token)
                continue
            if token == "--":
                terminated = True
                continue
            if token == "-" or not token.startswith("-") or len(token) == 1:
                terminated = True
                mark_name(token)
                continue
            if token.startswith("--"):
                continue
            chars = token[1:]
            k = 0
            while k < len(chars):
                flag = chars[k]
                k += 1
                if flag in MAPFILE_OPTION_VALUES:
                    remainder = chars[k:]
                    if remainder:
                        k = len(chars)
                    else:
                        if j < len(args):
                            j += 1
                        k = len(chars)
                    break
    elif head == "getopts":
        if len(args) >= 2:
            mark_name(args[1])
    elif head in ("declare", "typeset", "local", "export", "readonly"):
        nameref = False
        query = False
        parsing_options = True
        operands: list[str] = []
        for token in args:
            if parsing_options and token == "--":
                parsing_options = False
                continue
            if parsing_options and token.startswith("-") and token != "-":
                if not token.startswith("--"):
                    if "n" in token[1:]:
                        nameref = True
                    if "p" in token[1:]:
                        query = True
                continue
            parsing_options = False
            operands.append(token)
        if not query or head in ("export", "readonly"):
            for token in operands:
                if query:
                    if "$" in token:
                        reason = reason or "computed"
                        continue
                    name_part = token.split("=", 1)[0]
                    match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", name_part)
                    if match:
                        written.add(match.group(1))
                    continue
                name_part = token.split("=", 1)[0]
                if "$" in name_part:
                    reason = reason or "computed"
                else:
                    match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", name_part)
                    if match:
                        written.add(match.group(1))
        if nameref and not query:
            reason = "nameref"
    elif head == "unset":
        for token in args:
            if token == "--" or (token.startswith("-") and token != "-"):
                continue
            mark_name(token)
    elif head == "printf":
        j = 0
        after_options = False
        while j < len(args):
            token = args[j]
            j += 1
            if after_options:
                break
            if token == "--":
                after_options = True
                continue
            if token == "-v":
                if j < len(args):
                    mark_name(args[j])
                    j += 1
                after_options = True
                continue
            if token.startswith("-v") and len(token) > 2:
                mark_name(token[2:])
                after_options = True
                continue
            if token.startswith("-") and token != "-":
                continue
            after_options = True
    elif head == "let":
        for token in args:
            if "$" in token:
                reason = reason or "computed"
                continue
            for match in re.finditer(
                r"(?<![A-Za-z0-9_$])([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+\+|--|[-+*/%]?=)",
                token,
            ):
                written.add(match.group(1))
            for match in re.finditer(r"(?:\+\+|--)\s*([A-Za-z_][A-Za-z0-9_]*)", token):
                written.add(match.group(1))
    elif head == "wait":
        j = 0
        while j < len(args):
            token = args[j]
            j += 1
            if token == "--" or token == "-":
                continue
            if token.startswith("-"):
                if token == "-p":
                    if j < len(args):
                        mark_name(args[j])
                        j += 1
                elif token.startswith("-p") and len(token) > 2:
                    mark_name(token[2:])
                continue
    elif head == "coproc":
        if args:
            first = args[0]
            if not first.startswith("-"):
                mark_name(first)
    elif head == "trap":
        j = 0
        while j < len(args) and args[j].startswith("-") and args[j] not in ("-", "--"):
            if args[j] in ("-l", "-p"):
                return written, reason
            j += 1
        if j < len(args) and args[j] == "--":
            j += 1
        if j >= len(args):
            return written, reason
        action = args[j]
        if action in ("", "-"):
            return written, reason
        reason_text = variable_command_word_taint(action)
        if reason_text is not None:
            reason = reason or reason_text
        try:
            action_tokens = tokenize(action)
            action_clauses, _ = split_clauses_with_context(action_tokens)
        except Denial:
            return written, reason or "computed"
        for action_clause in action_clauses:
            action_written, action_reason = _dequoted_writes(
                action_clause, variables, include_plain=True, depth=depth + 1
            )
            written |= action_written
            if action_reason is not None and reason is None:
                reason = action_reason
    return written, reason


def path_assigned_in_clause(clause: list[str], variables: dict[str, str]) -> bool:
    """True when a clause reassigns PATH in assignment or builtin form."""
    written, _ = _dequoted_writes(clause, variables, include_plain=True)
    if "PATH" in written:
        return True
    words = [str(token) for token in clause]
    if (
        words
        and words[0] == "PATH"
        and len(words) > 1
        and ARITHMETIC_WRITE_OP.fullmatch(words[1])
    ):
        return True
    if words:
        step = ARITHMETIC_STEP.fullmatch(words[0])
        if step and step.group(1) == "PATH":
            return True
    expanding_text = " ".join(getattr(token, "expanding", str(token)) for token in clause)
    return bool(variable_default_write_pattern("PATH").search(expanding_text))


def taint_clause_writes(clause: list[str], variables: dict[str, str], names: Iterable[str]) -> None:
    """Record in `variables` the writes in one clause the tracker does not model.

    Clauses are visited in shell order, so a rewrite marks the name from that
    point on and a later plain assignment replaces the mark, as Bash would.
    """
    masked_text = " ".join(getattr(token, "masked", str(token)) for token in clause)
    expanding_text = " ".join(getattr(token, "expanding", str(token)) for token in clause)
    reason = variable_command_word_taint(" ".join(shlex.quote(str(token)) for token in clause))
    if reason is None and CLI_PATH_NAMEREF.search(masked_text):
        reason = "nameref"
    written, token_reason = _dequoted_writes(clause, variables)
    if reason is None and token_reason is not None:
        reason = token_reason
    if reason is not None and VARIABLE_TAINT_ALL not in variables:
        variables[VARIABLE_TAINT_ALL] = reason
    # `(( NAME = … ))` reaches here with its `((`/`))` split off, as a clause
    # that starts with the bare name and an arithmetic operator.
    words = [str(token) for token in clause]
    arithmetic_target = None
    if words and VARIABLE_NAME.fullmatch(words[0]) and len(words) > 1 and ARITHMETIC_WRITE_OP.fullmatch(words[1]):
        arithmetic_target = words[0]
    elif words and ARITHMETIC_STEP.fullmatch(words[0]):
        arithmetic_target = ARITHMETIC_STEP.fullmatch(words[0]).group(1)
    # A name assigned earlier in this command, and never spelled `$NAME`, can
    # still reach a nested shell through another variable.
    candidates = set(names) | {name for name in variables if not name.startswith("\x00")}
    if arithmetic_target is not None:
        candidates.add(arithmetic_target)
    for name in candidates:
        if (
            name == arithmetic_target
            or name in written
            or variable_nonplain_write_pattern(name).search(masked_text)
            or variable_default_write_pattern(name).search(expanding_text)
        ):
            variables[name] = VARIABLE_REWRITTEN
            variables.pop(CLI_PATH_ALIAS_QUOTED + name, None)


def variable_taint_refusal(token: str, reason: str | None) -> None:
    """Refuse a variable command word some unmodelled write may have rebound."""
    if reason == "source":
        uninspectable(
            f"cannot safely resolve dynamic executable `{token}`: a `source` or `.` in this command can rebind any variable. "
            "Allowed next step: name the permitted executable literally so it can be checked, or run the sourced setup and the variable command in separate calls; "
            "no route is granted to run a blocked executable."
        )
    uninspectable(f"cannot safely resolve dynamic executable `{token}`. Allowed next step: name the permitted executable literally so it can be checked; no route is granted to run a blocked executable.")


def alias_assignment_names(command: str, clauses: list[list[str]]) -> set[str]:
    """Names an alias marker may be set for, from the command's raw text.

    The raw assignment must be one double-quoted span, `NAME="$MULTICA_CLI_PATH"`
    or `NAME="${MULTICA_CLI_PATH}"`, starting an unquoted shell word. A name is
    eligible only when every such span is the only write to it in the command:
    any other assignment, builtin rebinding or computed-name rebind drops it, so
    an alias never outlives a later write. The equal-count check keeps a hidden
    alias-shaped spelling from pairing with an allowlisted span.
    """
    exact: dict[str, list[tuple[int, int]]] = {}
    # `mask_literals` is same-width, so an offset in `masked` is the same offset
    # in `command`. A match counts only when it starts an unquoted word in the
    # shell's own reading: text sitting inside another word's quotes, or after
    # an escaped character, is not an assignment.
    masked = mask_literals(command)
    boundaries = set(" \t\n;&|(){}")
    for match in CLI_PATH_ALIAS_ASSIGNMENT.finditer(command):
        start, end = match.start(), match.end()
        name = match.group(1)
        if start > 0:
            before = command[start - 1]
            if before not in boundaries or masked[start - 1] != before:
                continue
        name_eq = start + len(name) + 1
        if masked[start:name_eq] != command[start:name_eq]:
            continue
        if command[name_eq] != '"' or masked[name_eq] != '"':
            continue
        if command[end - 1] != '"' or masked[end - 1] != '"':
            continue
        # The value between the delimiters must be inside the quotes, so the
        # mask blanks it. A closing/opening pair that merely looks adjacent in
        # the raw text would leave it unmasked.
        if any(char != LITERAL_SENTINEL for char in masked[name_eq + 1 : end - 1]):
            continue
        exact.setdefault(name, []).append((start, end))
    if not exact:
        return set()
    # A computed name can rebind any variable without spelling it.
    if computed_cli_path_rebind(mask_literal_data_heredoc_body(command)) or computed_cli_path_rebind(command):
        return set()
    clean: set[str] = set()
    for name, spans in exact.items():
        write_pattern = cli_path_write_pattern(name)
        if all(
            any(start <= write.start() and write.end() <= end for start, end in spans)
            for write in write_pattern.finditer(command)
        ):
            clean.add(name)
    shaped: dict[str, int] = {}
    for clause in clauses:
        for token in clause:
            if not ENV_ASSIGN.match(token):
                continue
            name, value = token.split("=", 1)
            if CLI_PATH_ALIAS.fullmatch(value):
                shaped[name] = shaped.get(name, 0) + 1
    return {name for name in clean if len(exact[name]) == shaped.get(name, 0)}


def record_assignments(
    tokens: list[str], variables: dict[str, str], alias_names: frozenset[str] | None = None
) -> None:
    for token in tokens:
        if not ENV_ASSIGN.match(token):
            continue
        name, value = token.split("=", 1)
        variables[name] = value
        if alias_names is None:
            # A non-current-shell clause does not touch the parent's marker.
            continue
        marker = CLI_PATH_ALIAS_QUOTED + name
        if (
            name != CLI_PATH_VARIABLE
            and name in alias_names
            and CLI_PATH_ALIAS.fullmatch(value)
        ):
            variables[marker] = "1"
        else:
            variables.pop(marker, None)


def join_line_continuations(command: str) -> str:
    """Delete every backslash-newline pair, as Bash does, for the taint scan only."""
    return command.replace("\\\n", "")


def resolve_cli_path(token: str, variables: dict[str, str]) -> str:
    """Resolve only an untainted runtime CLI to an executable real `multica`."""
    value = os.environ.get(CLI_PATH_VARIABLE, "")
    if value and CLI_PATH_TAINT not in variables and CLI_PATH_VARIABLE not in variables:
        try:
            real = Path(value).resolve(strict=True)
            if real.is_file() and os.access(real, os.X_OK) and real.name == CLI_PATH_BASENAME:
                return str(real)
        except (OSError, RuntimeError):
            pass
    deny(f"cannot safely resolve dynamic executable `{token}`. Allowed next step: name the permitted executable literally so it can be checked; no route is granted to run a blocked executable.")


def resolve_executable(token: str, variables: dict[str, str], blocked_names: Iterable[str], earlier: dict[str, str] | None = None, write_view: str | None = None, write_view_default: str | None = None, all_unresolvable: str | None = None) -> str:
    """`earlier` is the variable state before the clause's own prefix assignments.

    `write_view` and `write_view_default` are the command with quotes masked and
    with only single-quoted/escaped text masked; a name written in a form the
    tracker does not model is rejected. `all_unresolvable` fails every variable
    command word closed (computed names, source, dot, eval, nameref).
    """
    blocked = frozenset(blocked_names)
    # A quoted word is neither brace-expanded nor globbed; its text is the name
    # that runs. A value that came from a variable is not quoted, so the checks
    # apply to it again.
    literal = getattr(token, "literal", False)
    seen = set()
    cli_match = VARIABLE_REF.fullmatch(token)
    if cli_match and (cli_match.group(1) or cli_match.group(2)) == CLI_PATH_VARIABLE:
        if CLI_PATH_TAINT in variables or CLI_PATH_VARIABLE not in variables:
            token, literal = resolve_cli_path(token, variables), True
    while True:
        match = VARIABLE_REF.fullmatch(token)
        if not match:
            break
        name = match.group(1) or match.group(2)
        # The reason any name may be rewritten, from this command's text or
        # carried in the state from an enclosing one.
        taint_reason = (all_unresolvable if write_view is not None else None) or variables.get(VARIABLE_TAINT_ALL)
        if taint_reason:
            variable_taint_refusal(token, taint_reason)
        if variables.get(name) == VARIABLE_REWRITTEN:
            variable_taint_refusal(token, None)
        if write_view is not None and (
            variable_nonplain_write_pattern(name).search(write_view)
            or (
                write_view_default is not None
                and variable_default_write_pattern(name).search(write_view_default)
            )
        ):
            uninspectable(f"cannot safely resolve dynamic executable `{token}`. Allowed next step: name the permitted executable literally so it can be checked; no route is granted to run a blocked executable.")
        if name in seen or name not in variables:
            uninspectable(f"cannot safely resolve dynamic executable `{token}`. Allowed next step: name the permitted executable literally so it can be checked; no route is granted to run a blocked executable.")
        seen.add(name)
        alias = CLI_PATH_ALIAS.fullmatch(variables[name])
        if (
            alias
            and earlier is not None
            and earlier.get(name) == variables[name]
            and variables.get(CLI_PATH_ALIAS_QUOTED + name)
        ):
            # An earlier clause assigned the quoted CLI path to this variable:
            # resolve it the way the direct reference is resolved, with the same
            # taint checks.
            token, literal = resolve_cli_path(variables[name], variables), True
            break
        token = variables[name]
        literal = False
    if "$" in token or not token or any(char.isspace() for char in token):
        uninspectable(f"cannot safely resolve dynamic executable `{token}`. Allowed next step: name the permitted executable literally so it can be checked; no route is granted to run a blocked executable.")
    if not literal and ("{" in token or "}" in token):
        uninspectable(f"cannot safely resolve brace-expanded executable `{token}`. Allowed next step: name one permitted executable literally, without brace expansion, so it can be checked; no route is granted to run a blocked executable.")
    executable = token.rsplit("/", 1)[-1]
    if not literal and any(char in executable for char in "*?[") and any(
        fnmatch.fnmatchcase(name, executable) for name in blocked
    ):
        deny(f"executable glob `{executable}` can expand to a blocked cluster CLI. Allowed next step: use permitted repository inspection or a reviewed Git change; no agent route exists here to execute the blocked CLI. Report the unmet need and continue independent work.")
    resolved = shutil.which(token) if "/" not in token else token
    if resolved:
        try:
            target = Path(resolved).resolve(strict=True).name
        except OSError:
            target = ""
        if target in blocked:
            deny(f"executable `{token}` resolves to blocked cluster CLI `{target}`. Allowed next step: use permitted repository inspection or a reviewed Git change; no agent route exists here to execute the blocked CLI. Report the unmet need and continue independent work.")
    return executable


def read_heredoc_delimiter(command: str, index: int) -> tuple[str, bool, int]:
    """Read a heredoc delimiter word, returning (word, expands, next_index).

    A delimiter quoted or backslash-escaped anywhere makes the body inert; an
    unquoted one still expands `$(...)` and backticks.
    """
    delimiter = []
    expands = True
    length = len(command)
    while index < length and command[index] in " \t":
        index += 1
    while index < length:
        char = command[index]
        if char == "\\" and index + 1 < length:
            expands = False
            delimiter.append(command[index + 1])
            index += 2
            continue
        if char in ("'", '"'):
            expands = False
            index += 1
            while index < length and command[index] != char:
                if char == '"' and command[index] == "\\" and index + 1 < length:
                    delimiter.append(command[index + 1])
                    index += 2
                    continue
                delimiter.append(command[index])
                index += 1
            index += 1
            continue
        if char in " \t\r\n;&|<>()":
            break
        delimiter.append(char)
        index += 1
    return "".join(delimiter), expands, index


def read_heredoc_bodies(
    command: str,
    index: int,
    pending: list[tuple[str, bool, bool]],
    all_bodies: list[str] | None = None,
) -> tuple[int, list[str], bool]:
    """Consume the bodies of the heredocs opened on the line just ended.

    Returns (next_index, bodies as (text, expands), stripped). `stripped` is False
    when a terminator line is missing, which means the `<<` did not open a
    heredoc at all (an arithmetic shift, say) — the caller then keeps the raw
    text so it is still inspected.
    """
    bodies = []
    length = len(command)
    for delimiter, strip_tabs, expands in pending:
        body = []
        terminated = False
        while index < length:
            end = command.find("\n", index)
            line = command[index:] if end < 0 else command[index:end]
            index = length if end < 0 else end + 1
            candidate = line.lstrip("\t") if strip_tabs else line
            if candidate.rstrip("\r") == delimiter:
                terminated = True
                break
            body.append(line)
        if not terminated:
            return index, bodies, False
        if all_bodies is not None:
            all_bodies.append("\n".join(body))
        if expands and body:
            bodies.append("\n".join(body))
    return index, bodies, True


def feeds_shell(clause: str) -> bool:
    """True when a heredoc opened at the end of `clause` is a shell's script."""
    clause = re.sub(r"(?:^|(?<=\s))\d*(?:&>>?|[<>]&|>>?|<)\s*\S*", " ", clause)
    try:
        tokens = tokenize(clause)
        index = command_index(tokens)
    except Denial:
        return False
    if index < 0 or tokens[index].rsplit("/", 1)[-1] not in SHELLS:
        return False
    arguments = tokens[index + 1 :]
    if any(t.startswith("-") and not t.startswith("--") and "c" in t[1:] for t in arguments):
        return False
    if any(t.startswith("-") and not t.startswith("--") and "s" in t[1:] for t in arguments):
        return True
    return all(
        t.startswith(("-", "+")) or (arguments[i - 1][-1:] == "o" and arguments[i - 1][:1] in ("-", "+"))
        for i, t in enumerate(arguments)
    )


def strip_heredocs(
    command: str,
    shell_bodies: list[str] | None = None,
    all_bodies: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Cut heredoc bodies out of the command before it is tokenised.

    A heredoc body is data, not code: tokenising it puts every line's first
    word in executable position and reads its braces, parens and backticks as
    shell syntax. Returns the command without the bodies, plus the bodies whose
    delimiter was unquoted for the caller to scan for expansions.

    A `$( … )` command substitution opens its own quoting context, so a `"`
    that opened before it does not carry inside: `"$(cat <<'EOF' … )"` still
    opens a heredoc right after `cat`. `quote_stack`/`paren_depth_stack` track
    that nesting -- push and reset the quote on `$(`, count bare parens inside
    so a literal `(...)` in ordinary (non-heredoc) substitution text does not
    close it early, and pop back to the saved quote on the matching `)`.
    """
    output = []
    expanding_bodies = []
    pending: list[tuple[str, bool, bool]] = []
    receivers: list[bool] = []
    clause_start = 0
    line_start = 0
    quote = ""
    quote_stack: list[str] = []
    paren_depth_stack: list[int] = []
    escaped = False
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if escaped:
            output.append(char)
            escaped = False
            index += 1
            continue
        if char == "\\" and quote != "'":
            output.append(char)
            escaped = True
            index += 1
            continue
        if char in ("'", '"'):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
            output.append(char)
            index += 1
            continue
        if quote != "'" and command.startswith("$(", index):
            quote_stack.append(quote)
            paren_depth_stack.append(0)
            quote = ""
            output.append("$(")
            index += 2
            clause_start = len(output)
            continue
        if quote_stack and not quote and char == "(":
            paren_depth_stack[-1] += 1
            output.append(char)
            index += 1
            continue
        if quote_stack and not quote and char == ")":
            if paren_depth_stack[-1] > 0:
                paren_depth_stack[-1] -= 1
            else:
                quote = quote_stack.pop()
                paren_depth_stack.pop()
            output.append(char)
            index += 1
            continue
        if not quote and command.startswith("<<<", index):
            if shell_bodies is not None and feeds_shell("".join(output[clause_start:])):
                shell_bodies.append(read_heredoc_delimiter(command, index + 3)[0])
            output.append("<<<")
            index += 3
            continue
        if not quote and command.startswith("<<", index):
            strip_tabs = command.startswith("<<-", index)
            cursor = index + (3 if strip_tabs else 2)
            delimiter, expands, cursor = read_heredoc_delimiter(command, cursor)
            if delimiter:
                pending.append((delimiter, strip_tabs, expands))
                receivers.append(feeds_shell("".join(output[clause_start:])))
                output.append(" ")
                index = cursor
                continue
        if not quote and char == "\n" and pending:
            # `cat <<E | bash` pipes the body into a shell: a later pipeline
            # stage on the opening line that reads stdin as its script.
            piped = any(
                feeds_shell(stage)
                for stage in re.split(r"\|&?", "".join(output[line_start:]))[1:]
            )
            output.append("\n")
            every_body: list[str] = []
            cursor, bodies, stripped = read_heredoc_bodies(command, index + 1, pending, every_body)
            if shell_bodies is not None:
                for body, (_, _, expands), feeds in zip(every_body, pending, receivers):
                    if feeds or piped:
                        shell_bodies.append(re.sub(r"\\([$`\\])", r"\1", body) if expands else body)
            if all_bodies is not None:
                all_bodies.extend(every_body)
            pending = []
            receivers = []
            clause_start = len(output)
            line_start = len(output)
            if not stripped:
                output.append(command[index + 1 :])
                break
            expanding_bodies.extend(bodies)
            index = cursor
            continue
        output.append(char)
        index += 1
        if char == "\n":
            line_start = len(output)
        if not quote and char in ";&|(\n" and not (
            char == "&" and index >= 2 and command[index - 2] in "<>"
        ) and not (char == "&" and command[index : index + 1] == ">"):
            clause_start = len(output)
    return "".join(output), expanding_bodies


def read_substitution(command: str, start: int) -> tuple[str, int]:
    """Read a `$(...)` body starting at its opening paren, honouring nesting."""
    depth = 0
    quote = ""
    escaped = False
    index = start
    length = len(command)
    while index < length:
        char = command[index]
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return command[start + 1 : index], index + 1
        index += 1
    return command[start + 1 :], length


def scan_substitutions(
    command: str,
    arithmetic_assignments: dict[str, list[str]] | None = None,
    arithmetic_seen: set[str] | None = None,
) -> tuple[str, list[str]]:
    """Replace each `$(...)` and backtick span with an inert placeholder, and
    return the bodies the shell would expand alongside it.

    Scanning the raw text rather than the tokens keeps quoting visible: a
    backtick inside single quotes is literal, so prose naming a blocked CLI in
    a single-quoted string is not a nested command.

    The replacement is what keeps a substitution's own quoting out of the outer
    token stream. `"$(cmd "arg")"` is two nested quoting contexts, and a lexer
    that reads `$(` as ordinary text closes the outer quote on the inner one:
    the body then leaks into the outer command as bare tokens, splitting on its
    `;` and `(` and putting its words in command position. The placeholder
    keeps the span dynamic -- a `$name` an unset variable cannot resolve -- so
    a substitution in command position is still refused, while the body itself
    is walked separately with its quoting intact.
    """
    arithmetic_assignments = arithmetic_assignments or {}
    if arithmetic_seen is None:
        arithmetic_seen = set()
    output = []
    found = []
    quote = ""
    escaped = False
    index = 0
    length = len(command)
    while index < length:
        char = command[index]
        if escaped:
            output.append(char)
            escaped = False
            index += 1
            continue
        if char == "\\" and quote != "'":
            output.append(char)
            escaped = True
            index += 1
            continue
        if char in ("'", '"'):
            if not quote:
                quote = char
            elif quote == char:
                quote = ""
            output.append(char)
            index += 1
            continue
        if quote != "'" and command.startswith("$(", index):
            nested, index = read_substitution(command, index + 1)
            arithmetic = arithmetic_body(nested)
            if arithmetic is not None:
                # `$(( … ))` evaluates an expression; only the command
                # substitutions inside it run anything. Arithmetic variables
                # can hold array subscripts whose text is expanded as shell
                # syntax, so inspect the recorded assignment value too.
                found.extend(find_substitutions(arithmetic))
                found.extend(
                    arithmetic_variable_substitutions(
                        arithmetic, arithmetic_assignments, arithmetic_seen
                    )
                )
            elif nested.strip():
                found.append(nested)
            output.append(SUBSTITUTION_PLACEHOLDER)
            continue
        if not quote and char in "<>" and command.startswith("(", index + 1):
            # `<( … )` and `>( … )` run their body as a command and stand in
            # for a file name, so they are walked and then read as an argument.
            nested, index = read_substitution(command, index + 1)
            if nested.strip():
                found.append(nested)
            output.append(SUBSTITUTION_PLACEHOLDER)
            continue
        if quote != "'" and char == "`":
            end = command.find("`", index + 1)
            if end < 0:
                output.append(command[index:])
                break
            nested = command[index + 1 : end]
            if nested.strip():
                found.append(nested)
            output.append(SUBSTITUTION_PLACEHOLDER)
            index = end + 1
            continue
        output.append(char)
        index += 1
    return "".join(output), found


def arithmetic_body(nested: str) -> str | None:
    """The expression of `$(( … ))`, given the text between `$(` and `)`.

    That text is `( … )` with one paren pair spanning all of it. `$( (a); (b) )`
    starts with a paren too, but its first pair closes early, so it stays a
    command substitution.
    """
    if not (nested.startswith("(") and nested.endswith(")")):
        return None
    inner, end = read_substitution(nested, 0)
    if end != len(nested):
        return None
    return inner


def arithmetic_variable_substitutions(
    expression: str,
    assignments: dict[str, list[str]],
    seen: set[str] | None = None,
) -> list[str]:
    """Inspect each assigned value reached from an arithmetic variable once."""
    if seen is None:
        seen = set()
    found = []
    pending = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", expression)
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        for value in assignments.get(name, []):
            # A backslash preserved by a double-quoted assignment can be
            # activated by arithmetic expansion.
            arithmetic_value = value.replace(r"\$(", "$(").replace(r"\`", "`").replace("'", "")
            _, nested = scan_substitutions(
                arithmetic_value,
                arithmetic_assignments=assignments,
                arithmetic_seen=seen,
            )
            found.extend(nested)
            pending.extend(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", arithmetic_value))
    return found


def record_assignment_values(
    tokens: list[str], assignments: dict[str, list[str]]
) -> None:
    for token in tokens:
        if not ENV_ASSIGN.match(token):
            continue
        name, value = token.split("=", 1)
        values = assignments.setdefault(name, [])
        if value not in values:
            values.append(value)


def find_substitutions(command: str) -> list[str]:
    """The `$(...)` and backtick bodies the shell would expand."""
    return scan_substitutions(command)[1]


CASE_PATTERN = re.compile(r"^\s*\(?[^\s()$`'\"=]+(?:\s*\|\s*[^\s()$`'\"=]+)*\)")


def walk_script(script, visit, blocked_names, variables, assignments, seen) -> None:
    """Walk text read from shell stdin, preserving nested heredocs as data.

    A body a shell runs is inspected like a `bash -c` string: an `Uninspectable`
    raised anywhere in the body refuses the whole command, never only the
    offending line. Before this, the per-line fallback dropped a line whose
    `walk` raised `Uninspectable`, so a denial inside `bash <<E ... E` was
    silently lost — the heredoc-body fail-open this fix removes.

    The whole body is walked first. If that raises, every line is still walked
    once so an evidence-searching caller (a `gh pr merge` in a script file, which
    treats an uninspectable script as no evidence) sees every parseable line;
    then the original denial is re-raised, so the execution guard fails closed.
    """
    nested_scripts: list[str] = []
    text, expanding = strip_heredocs(script, nested_scripts)
    for body in expanding:
        for nested in scan_substitutions(body, assignments, seen)[1]:
            walk(nested, visit, blocked_names, variables.copy(), assignments, seen)
    kept = "\n".join(
        line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")
    )
    lines = []
    depth = 0
    for line in strip_line_continuations(kept).splitlines():
        masked = mask_literals(line)
        depth += len(re.findall(r"(?:^|[\s;])case\s", masked))
        if depth:
            line = CASE_PATTERN.sub("", line)
        depth -= len(re.findall(r"(?:^|[\s;])esac(?:$|[\s;])", masked))
        depth = max(depth, 0)
        lines.append(line)
    failure: Uninspectable | None = None
    try:
        walk("\n".join(lines), visit, blocked_names, variables, assignments, seen)
    except Uninspectable as exc:
        failure = exc
        for line in lines:
            try:
                walk(line, visit, blocked_names, variables, assignments, seen)
            except Uninspectable:
                continue
    for nested in nested_scripts:
        walk_script(nested, visit, blocked_names, variables, assignments, seen)
    if failure is not None:
        raise failure


def _nested_command_text(tokens: list[str], shell: bool) -> str:
    if shell:
        return " ".join(str(token) for token in tokens)
    return " ".join(shlex.quote(str(token)) for token in tokens)


def wrapper_inner_commands(executable: str, remaining: list[str]) -> list[str]:
    """Inner commands a wrapper reached through a variable still carries."""
    tokens = list(strip_redirections(remaining))
    if executable == "flock":
        for index, token in enumerate(tokens):
            text = str(token)
            if text in ("-c", "--command"):
                return [str(tokens[index + 1])] if index + 1 < len(tokens) else []
            if text.startswith("--command="):
                return [text.split("=", 1)[1]]
        cursor = 0
        while cursor < len(tokens):
            text = str(tokens[cursor])
            if text == "--":
                cursor += 1
                break
            if text in FLOCK_VALUE_OPTIONS:
                cursor += 2
                continue
            if text.startswith("-") and text != "-":
                cursor += 1
                continue
            break
        if cursor >= len(tokens):
            return []
        cursor += 1
        if cursor < len(tokens) and str(tokens[cursor]) == "--":
            cursor += 1
        if cursor < len(tokens):
            return [_nested_command_text(tokens[cursor:], shell=False)]
        return []
    if executable == "watch":
        tokens = tokens[skip_options(tokens, 0, WATCH_VALUE_OPTIONS) :]
        return [_nested_command_text(tokens, shell=True)] if tokens else []
    if executable == "strace":
        tokens = tokens[skip_options(tokens, 0, STRACE_VALUE_OPTIONS) :]
        return [_nested_command_text(tokens, shell=False)] if tokens else []
    if executable == "parallel":
        tokens = tokens[skip_options(tokens, 0, PARALLEL_VALUE_OPTIONS) :]
        command_tokens: list[str] = []
        for token in tokens:
            if str(token) == ":::":
                break
            command_tokens.append(token)
        return [_nested_command_text(command_tokens, shell=True)] if command_tokens else []
    return []


def loop_body_ranges(clauses: list[list[str]]) -> list[tuple[int, int]]:
    """Clause index ranges of `for`/`select`/`while`/`until` loops."""
    frames: list[int] = []
    ranges: list[tuple[int, int]] = []
    for index, clause in enumerate(clauses):
        if not clause:
            continue
        first = clause[0]
        if getattr(first, "literal", False):
            continue
        token = str(first)
        if token in ("for", "select", "while", "until"):
            frames.append(index)
        elif token == "done" and frames:
            ranges.append((frames.pop(), index))
    return ranges


def apply_loop_writes(
    clauses: list[list[str]],
    start: int,
    end: int,
    variables: dict[str, str],
    names: Iterable[str],
    deny_path: Callable[[], None],
) -> None:
    """Apply every write in a loop construct before resolving anything inside.

    A loop body can run again after its last clause, so a write later in the
    body must be visible to an earlier clause's command-word resolution. Plain
    assignments in the body are applied only when they agree with the current
    value; a different assignment makes the name unresolvable for the loop
    rather than overwriting the state in a way that could admit a command.
    """
    for index in range(start, end + 1):
        clause = clauses[index]
        if path_assigned_in_clause(clause, variables):
            deny_path()
        try:
            command_at = command_index(clause, variables)
        except Denial:
            command_at = -1
        prefix = clause if command_at < 0 else clause[:command_at]
        for token in prefix:
            word = str(token)
            name = _assignment_name(word)
            if name is None:
                continue
            left = word.split("=", 1)[0]
            if left.endswith("+") or "[" in left:
                if name in variables:
                    variables[name] = VARIABLE_REWRITTEN
                    variables.pop(CLI_PATH_ALIAS_QUOTED + name, None)
                continue
            value = word.split("=", 1)[1]
            if name in variables and variables[name] != VARIABLE_REWRITTEN and not variables[name].startswith("\x00"):
                if variables[name] != value:
                    variables[name] = VARIABLE_REWRITTEN
                    variables.pop(CLI_PATH_ALIAS_QUOTED + name, None)
        taint_clause_writes(clause, variables, names)


def walk(
    command: str,
    visit: Callable[[str, list[str]], None],
    blocked_names: Iterable[str] = (),
    variables: dict[str, str] | None = None,
    arithmetic_assignments: dict[str, list[str]] | None = None,
    arithmetic_seen: set[str] | None = None,
) -> None:
    """Resolve every simple command in `command` and hand it to `visit`.

    `visit(executable, arguments)` sees the basename of each resolved
    executable and the tokens that follow it, for the top-level command and for
    every nested command string a wrapper carries.
    """
    if variables is None:
        variables = {}
    if arithmetic_assignments is None:
        arithmetic_assignments = {}
    if arithmetic_seen is None:
        arithmetic_seen = set()
    raw_command = command
    # Conservative taint scan: quote/escape spelling must not hide a write or
    # source. It affects only the special runtime reference, never other
    # variable resolution. Nested strings are rescanned as wrappers unwrap them.
    taint_text = join_line_continuations(command)
    # A proven quoted `cat > FILE <<'DELIM'` body is literal data: it is
    # masked before the lone `.`/`source` scan, matching the runtime baseline.
    masked_text = mask_literal_data_heredoc_body(taint_text)
    strip_quotes = str.maketrans("", "", "'\"\\")
    if (
        CLI_PATH_WRITE.search(taint_text)
        or CLI_PATH_WRITE.search(taint_text.translate(strip_quotes))
        or CLI_PATH_SOURCE.search(masked_text)
        or CLI_PATH_SOURCE.search(masked_text.translate(strip_quotes))
        or computed_cli_path_rebind(masked_text)
    ):
        variables[CLI_PATH_TAINT] = "1"
    shell_bodies: list[str] = []
    all_bodies: list[str] = []
    command, expanding_bodies = strip_heredocs(command, shell_bodies, all_bodies)
    # This record is intentionally separate from `variables`: it contains all
    # assignment values for arithmetic inspection, not a simulated shell state.
    masked_command, _ = scan_substitutions(command)
    for clause in split_clauses(tokenize(masked_command)):
        record_assignment_values(clause, arithmetic_assignments)

    for body in expanding_bodies:
        _, nested_commands = scan_substitutions(body, arithmetic_assignments, arithmetic_seen)
        for nested_command in nested_commands:
            walk(
                nested_command,
                visit,
                blocked_names,
                variables.copy(),
                arithmetic_assignments,
                arithmetic_seen,
            )
    command, nested_commands = scan_substitutions(command, arithmetic_assignments, arithmetic_seen)
    for nested_command in nested_commands:
        walk(
            nested_command,
            visit,
            blocked_names,
            variables.copy(),
            arithmetic_assignments,
            arithmetic_seen,
        )
    command = strip_leading_redirects(command)

    clauses, clause_contexts = split_clauses_with_context(tokenize(command))
    alias_names = frozenset(alias_assignment_names(command, clauses))
    write_view = mask_literals(command)
    write_view_default = mask_single_quoted(command)
    all_unresolvable = variable_command_word_taint(command) or (
        "nameref" if CLI_PATH_NAMEREF.search(write_view) else None
    )
    # Every name this command could read as a command word, here or in a nested
    # command string, plus every name the state already tracks.
    taint_names = set(VARIABLE_REF_NAME.findall(raw_command)) | {
        name for name in variables if not name.startswith("\x00")
    }
    if all_bodies and not shell_bodies:
        # A heredoc is data until a shell reads it: `bash <<E` runs the body
        # although the opening clause's partial text did not identify a shell.
        for clause in clauses:
            start = command_index(clause, variables)
            if start >= 0 and reads_stdin_as_script(
                clause[start].rsplit("/", 1)[-1], clause[start + 1 :]
            ):
                shell_bodies.extend(all_bodies)
                break

    loop_starts: dict[int, list[int]] = {}
    for start, end in loop_body_ranges(clauses):
        loop_starts.setdefault(start, []).append(end)

    def deny_path_reassignment() -> None:
        deny(
            "cannot safely inspect a command that reassigns `PATH`. "
            "Allowed next step: do not reassign PATH in the command; name the "
            "permitted executable literally or use its absolute path; no route "
            "is granted to run a blocked executable."
        )

    for clause_index, (clause, current_shell) in enumerate(zip(clauses, clause_contexts)):
        for loop_end in loop_starts.get(clause_index, ()):
            apply_loop_writes(
                clauses,
                clause_index,
                loop_end,
                variables,
                taint_names,
                deny_path_reassignment,
            )
        earlier = dict(variables)
        record_assignments(clause, variables, alias_names if current_shell else None)
        taint_clause_writes(clause, variables, taint_names)
        if path_assigned_in_clause(clause, variables):
            deny_path_reassignment()
        index = command_index(clause, variables)
        if index < 0:
            continue
        executable = resolve_executable(clause[index], variables, blocked_names, earlier, write_view, write_view_default, all_unresolvable)
        remaining = clause[index + 1 :]
        if executable == "hash":
            for token in strip_redirections(remaining):
                raw = str(token)
                resolved = resolve_variable_word(raw, variables) if "$" in raw else raw
                if resolved is None:
                    deny(
                        "cannot safely inspect a dynamic argument to `hash`. "
                        "Allowed next step: use a literal `hash` argument or remove "
                        "the `hash` rebinding; no route is granted to run a blocked "
                        "executable."
                    )
                for argument in {raw, resolved}:
                    if argument.startswith("-") and not argument.startswith("--") and "p" in argument[1:]:
                        deny(
                            "cannot safely inspect command-name rebinding with `hash -p`. "
                            "Allowed next step: remove the `hash` option and name the "
                            "permitted executable literally; no route is granted to run "
                            "a blocked executable."
                        )
                    if "/" in argument:
                        deny(
                            "cannot safely inspect command-name rebinding with a `hash` "
                            "path argument. Allowed next step: remove the `hash` path "
                            "argument and name the permitted executable literally; no "
                            "route is granted to run a blocked executable."
                        )
        elif executable == "alias":
            for token in strip_redirections(remaining):
                raw = str(token)
                resolved = resolve_variable_word(raw, variables) if "$" in raw else raw
                if resolved is None:
                    deny(
                        "cannot safely inspect a dynamic argument to `alias`. "
                        "Allowed next step: use a literal `alias` argument or remove "
                        "the alias definition; no route is granted to run a blocked "
                        "executable."
                    )
                if "=" in raw or "=" in resolved:
                    deny(
                        "cannot safely inspect a shell `alias` definition. "
                        "Allowed next step: remove the alias definition and name the "
                        "permitted executable literally; no route is granted to run "
                        "a blocked executable."
                    )
        visit(executable, remaining)

        if executable in SHELLS:
            for option_index, option in enumerate(remaining):
                if option == "-c" or (
                    option.startswith("-")
                    and not option.startswith("--")
                    and "c" in option[1:]
                ):
                    if option_index + 1 >= len(remaining):
                        uninspectable(f"cannot inspect `{executable}` command string. Allowed next step: submit a plainly inspectable permitted command with literal arguments; do not use another shell or interpreter to repeat a blocked effect.")
                    walk(
                        remaining[option_index + 1],
                        visit,
                        blocked_names,
                        variables.copy(),
                        arithmetic_assignments,
                        arithmetic_seen,
                    )
                    break
        elif executable == "script":
            for option_index, option in enumerate(remaining):
                if option.startswith("--command="):
                    walk(
                        option.split("=", 1)[1],
                        visit,
                        blocked_names,
                        variables.copy(),
                        arithmetic_assignments,
                        arithmetic_seen,
                    )
                    break
                if option == "--command" or (
                    option.startswith("-") and not option.startswith("--") and "c" in option[1:]
                ):
                    if option_index + 1 >= len(remaining):
                        uninspectable("cannot inspect `script` command string. Allowed next step: submit a plainly inspectable permitted command with literal arguments; do not use another shell or interpreter to repeat a blocked effect.")
                    walk(
                        remaining[option_index + 1],
                        visit,
                        blocked_names,
                        variables.copy(),
                        arithmetic_assignments,
                        arithmetic_seen,
                    )
                    break
        elif executable == "git":
            # `git -c alias.x='!cmd' x` runs `cmd` through the shell.
            for body in git_alias_shell_commands(remaining):
                walk(body, visit, blocked_names, variables.copy(), arithmetic_assignments, arithmetic_seen)
        elif executable == "eval" and remaining:
            walk(
                " ".join(remaining),
                visit,
                blocked_names,
                variables.copy(),
                arithmetic_assignments,
                arithmetic_seen,
            )
        elif executable == "xargs":
            command_start = skip_options(
                remaining,
                0,
                {"-a", "--arg-file", "-E", "--eof", "-I", "--replace", "-L", "--max-lines", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars"},
            )
            if command_start < len(remaining):
                nested = " ".join(shlex.quote(token) for token in remaining[command_start:])
                walk(nested, visit, blocked_names, variables.copy(), arithmetic_assignments, arithmetic_seen)
        elif executable == "find":
            for option_index, option in enumerate(remaining):
                if option in ("-exec", "-execdir") and option_index + 1 < len(remaining):
                    nested = " ".join(shlex.quote(token) for token in remaining[option_index + 1 :])
                    walk(nested, visit, blocked_names, variables.copy(), arithmetic_assignments, arithmetic_seen)
        elif executable in ("flock", "watch", "strace", "parallel"):
            for nested in wrapper_inner_commands(executable, remaining):
                walk(
                    nested,
                    visit,
                    blocked_names,
                    variables.copy(),
                    arithmetic_assignments,
                    arithmetic_seen,
                )

    for body in shell_bodies:
        walk_script(body, visit, blocked_names, variables.copy(), arithmetic_assignments, arithmetic_seen)
