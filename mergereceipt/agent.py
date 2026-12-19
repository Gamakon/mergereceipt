"""Transport: run one configured agent command with one prompt.

The prompt goes to stdin, the answer comes back on stdout. That is the
whole contract; anything vendor-specific lives in the command the
operator declared.
"""

import locale
import os
import signal
import subprocess
import sys
import uuid

# How long one agent call may take before it is abandoned. A review of a
# few thousand lines of dense new code is the expensive end of what this
# tool asks for, and the failure is ASYMMETRIC: a check that runs long and
# returns findings is worth far more than one that returns nothing, because
# nothing blocks on it — the operator reads it when it lands. A budget
# close to a typical run has no headroom, and each call it cuts short is a
# full paid agent run that produces no output. Per-agent override:
# `"timeout": <seconds>` on the agent's own config entry.
DEFAULT_TIMEOUT = 3600


class AgentError(Exception):
    pass


class AgentTimeout(AgentError):
    """The command ran out of its budget. Infrastructure, not a verdict:
    the caller may try again, where any other failure is the command's
    own answer."""

    def __init__(self, entry, seconds, survivors=False, pid=None):
        said = "%s timed out after %gs" % (entry["name"], seconds)
        if survivors:
            said += (", and the processes under it could not be ended "
                     "(first process %s)" % pid)
        super().__init__(said)
        self.seconds = seconds
        # the processes under the command may still be running: a
        # second call now would run beside the first
        self.survivors = survivors


def budget(entry):
    """The seconds one call of this agent may take."""
    return entry.get("timeout", DEFAULT_TIMEOUT)


# The one transport idiom that caps the prompt: `"$(cat)"` substitutes it
# into a single argv string, and Linux refuses any one argument above
# MAX_ARG_STRLEN = 32 pages (128 KB on 4 KB pages). The shell reports
# `Argument list too long` and exits 126, which reads as an opaque agent
# exit unless the cap is named. The codex template `init` composes reads
# stdin through `-` and has no such ceiling; this guard is for a config
# that passes the prompt as an argument.
ARGV_IDIOM = "$(cat)"
STDIN_REMEDY = "codex exec -s read-only -"


def argv_cap(command):
    """Bytes one argument may carry when `command` passes the prompt
    through `$(cat)`; None when it reads stdin, or where the cap is not
    known — it is a Linux kernel constant, and elsewhere the honest
    answer is to say nothing rather than guess."""
    if ARGV_IDIOM not in command or not sys.platform.startswith("linux"):
        return None
    return 32 * os.sysconf("SC_PAGE_SIZE")


def text(raw, strict=False):
    """What a command printed, as text. UTF-8 is what agent CLIs and
    git write and what the records hold; output that is not valid
    UTF-8 is read in the locale's encoding, which is what an older
    program on a Windows code page writes, with anything unreadable
    shown as a replacement character. `strict` is for output whose
    encoding was asked for: there, bytes that are not UTF-8 raise.
    Line ends are read as `\\n`, as a text pipe reads them."""
    try:
        out = raw.decode("utf-8")
    except UnicodeDecodeError:
        if strict:
            raise
        out = raw.decode(locale.getpreferredencoding(False), "replace")
    return out.replace("\r\n", "\n").replace("\r", "\n")


def captured(argv, strict=False, **kw):
    """Run a command and return it with stdout and stderr as text
    (`text`). `strict` binds stdout only: a diagnostic is never a
    reason to lose the result."""
    proc = subprocess.run(argv, capture_output=True, **kw)
    proc.stdout = text(proc.stdout, strict)
    proc.stderr = text(proc.stderr)
    return proc


# how long the reap after a kill may take: with every process gone the
# pipes close at once, so anything longer is a survivor holding one
REAP_BOUND = 5


def _end_tree(proc, posix):
    """End the processes under the command; whether that is known to
    have worked. The reach is the process group (POSIX) or the process
    tree (Windows): a descendant that detached itself from both is
    beyond what either system lets this find."""
    if posix:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return True
    # Windows has no groups. `taskkill /T` walks the tree from the
    # live shell, so it runs before the shell is killed; anything but
    # a clean exit, a shell already gone included, leaves the tree
    # unaccounted for
    try:
        done = subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return done.returncode == 0


def _abandon(proc, posix):
    """End the call and the processes under it, then reap it, within
    a bound. False when they may still be running."""
    ended = _end_tree(proc, posix)
    try:
        proc.kill()
    except OSError:
        pass
    try:
        proc.communicate(timeout=REAP_BOUND)
    except subprocess.TimeoutExpired:
        # a survivor holds the pipes. They are left alone: on Windows
        # they are read by threads, and closing one a thread is
        # blocked on can itself wait on the survivor
        return False
    return ended


def mint():
    """A session name. The tool names sessions; providers are told."""
    return str(uuid.uuid4())


def run(entry, prompt, timeout=None):
    # Explicit argument wins, then the agent's own entry, then the default:
    # the init handshake passes its own short timeout because a liveness
    # ping is not a review, and it must not inherit a review's budget.
    if timeout is None:
        timeout = budget(entry)
    # `{session}` in a command is replaced with a throwaway name, so a
    # command such as `claude … --session-id {session}` gets a fresh
    # session per call; nothing records the name.
    command = entry["command"].replace("{session}", mint())
    cap = argv_cap(command)
    # what $(cat) substitutes: command substitution drops trailing newlines
    size = len(prompt.rstrip("\n").encode("utf-8", "surrogateescape"))
    if cap and size >= cap:
        raise AgentError(
            "%s: the prompt is %d KB and the command passes it through "
            "$(cat) as one argument, which this kernel caps at %d KB — "
            "a command that reads the prompt on stdin has no such limit "
            "(codex: `%s`)"
            % (entry["name"], size // 1024, cap // 1024, STDIN_REMEDY))
    # Its own process group, so a timeout ends the checker and not just
    # the shell in front of it: a compound command forks, and killing
    # `sh` alone leaves the paid call running while the retry starts
    # another beside it. Windows has no groups; `_end_tree` walks the
    # process tree there.
    posix = os.name != "nt"
    # The prompt goes out as UTF-8 whatever the locale: it carries the
    # diff's own characters, which a Windows code page cannot encode.
    # The answer comes back through `text`.
    proc = subprocess.Popen(
        command, shell=True, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=posix,
    )
    try:
        out, err = proc.communicate(prompt.encode("utf-8"), timeout=timeout)
    except subprocess.TimeoutExpired:
        clean = _abandon(proc, posix)
        raise AgentTimeout(entry, timeout, survivors=not clean, pid=proc.pid)
    except BaseException:
        # the session that keeps a timeout's kill from missing the
        # checker also keeps the terminal's Ctrl-C from reaching it —
        # so every exceptional exit ends the group, not just a timeout
        _abandon(proc, posix)
        raise
    out, err = text(out), text(err)
    if proc.returncode != 0:
        # stderr's last lines, then stdout's: `claude -p` prints its
        # usage-limit refusal on stdout, and a banner on stderr must
        # not hide it
        tail = "\n".join(err.strip().splitlines()[-5:]
                         + out.strip().splitlines()[-5:])
        raise AgentError("%s exited %d\n%s" % (entry["name"], proc.returncode, tail))
    return out.strip()
