"""grep-options.py against GNU grep 3.7, without Twisted or a Cowrie tree.

The patch's NEW text (the translator and Command_grep) is executed with stub
I/O and a stub filesystem holding two files, then every case is compared
with stdout, stderr and exit status recorded from GNU grep 3.7 in
ubuntu:22.04 (`docker run --network none ubuntu:22.04`, same files, same
stdin). The table pins the pattern dialects (Phase B Task 4 review I1: BRE
by default, -E, -F), `--color` (I2), the profiler's own probes,
-f FILE and the re-review's dialect fringes; BudgetTest pins the SIGALRM
budget against catastrophic backtracking (re-review R1). The v3.1.8 re-anchor
adds the -q/-c/exit-2 semantics upstream gained (rows recorded with GNU grep
3.11, whose answers for these options are 3.7's) and StdinEofTest, the
interactive stdin path through lineReceived and stdin_log_contents() at EOF.

Not covered here on purpose: colour output (`--color=always` is accepted but
prints no escape codes), -r, -NUM context.
"""
from __future__ import annotations

import ast
import getopt
import posixpath
import re
import signal
import time
import unittest
from pathlib import Path

try:
    from cowrie.shell import matching
except ModuleNotFoundError as exc:
    if exc.name != "cowrie":
        raise

    # The standalone suite has no Cowrie dependencies. Run it in Cowrie's
    # venv as well to exercise the real regex engine and repeat limits.
    class matching:
        IGNORECASE = re.IGNORECASE
        TOO_BIG = "Regular expression too big"
        error = re.error

        class MatchBudget:
            characters = 16_384
            remaining = 0.1

            def compile(self, pattern, flags=0):
                if len(pattern) > self.characters:
                    raise re.error(matching.TOO_BIG)
                return re.compile(pattern, flags)

PATCH = Path(__file__).resolve().parent.parent / "install/persona/patches/grep-options.py"

FILES = {
    "/tmp/t": 'foo\na|b\na+\nab\nabb\nabbb\na.b\nabab\n1 23 456\n foo bar\nFoo\nx^y\nx$y\n\n]x\na]\nb\\\na\\b\n(paren)\n*foo\n',
    "/tmp/p": "foo\n\\(paren\\)\n",
    "/tmp/empty": "",
    "/tmp/c": 'model name\t: Xeon\nflags\t: x\nHardware\t: BCM\n',
}

# (argv after "grep", stdin or None, stdout, stderr, exit status) from GNU grep 3.7.
GNU = [
    (['model name\\|Hardware', 'c'], None, 'model name\t: Xeon\nHardware\t: BCM\n', '', 0),
    (['-E', 'a|b', 't'], None, 'a|b\na+\nab\nabb\nabbb\na.b\nabab\n foo bar\na]\nb\\\na\\b\n(paren)\n', '', 0),
    (['a|b', 't'], None, 'a|b\n', '', 0),
    (['a\\|b', 't'], None, 'a|b\na+\nab\nabb\nabbb\na.b\nabab\n foo bar\na]\nb\\\na\\b\n(paren)\n', '', 0),
    (['-E', 'a\\|b', 't'], None, 'a|b\n', '', 0),
    (['a+', 't'], None, 'a+\n', '', 0),
    (['ab+', 't'], None, '', '', 1),
    (['ab\\+', 't'], None, 'ab\nabb\nabbb\nabab\n', '', 0),
    (['ab?', 't'], None, '', '', 1),
    (['ab{2}', 't'], None, '', '', 1),
    (['ab\\{2\\}', 't'], None, 'abb\nabbb\n', '', 0),
    (['-E', 'ab{2}', 't'], None, 'abb\nabbb\n', '', 0),
    (['-E', 'ab\\{2\\}', 't'], None, '', '', 1),
    (['(', 't'], None, '(paren)\n', '', 0),
    (['\\(', 't'], None, '', 'grep: Unmatched ( or \\(\n', 2),
    (['-E', '(', 't'], None, '', 'grep: Unmatched ( or \\(\n', 2),
    (['\\)', 't'], None, '', 'grep: Unmatched ) or \\)\n', 2),
    (['*foo', 't'], None, '*foo\n', '', 0),
    (['-E', '*foo', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['\\<foo', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['foo\\>', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['[[:upper:]]oo', 't'], None, 'Foo\n', '', 0),
    (['[[:digit:]]\\{2\\}', 't'], None, '1 23 456\n', '', 0),
    (['-o', '[[:digit:]]\\{2\\}', 't'], None, '23\n45\n', '', 0),
    (['-E', '[[:digit:]]{2}', 't'], None, '1 23 456\n', '', 0),
    (['[[:space:]]foo', 't'], None, ' foo bar\n', '', 0),
    (['[:space:]', 't'], None, '', 'grep: character class syntax is [[:space:]], not [:space:]\n', 2),
    (['[[:nope:]]', 't'], None, '', 'grep: Invalid character class name\n', 2),
    (['[', 't'], None, '', 'grep: Invalid regular expression\n', 2),
    (['[a', 't'], None, '', 'grep: Unmatched [, [^, [:, [., or [=\n', 2),
    (['a\\', 't'], None, '', 'grep: Trailing backslash\n', 2),
    (['\\1', 't'], None, '', 'grep: Invalid back reference\n', 2),
    (['^\\(ab\\)\\1', 't'], None, 'abab\n', '', 0),
    (['-F', 'a.b', 't'], None, 'a.b\n', '', 0),
    (['-F', 'a.c', 't'], None, '', '', 1),
    (['-F', '-e', 'a+', '-e', 'x|y', 't'], None, 'a+\n', '', 0),
    (['x^y', 't'], None, 'x^y\n', '', 0),
    (['-E', 'x^y', 't'], None, '', '', 1),
    (['x$y', 't'], None, 'x$y\n', '', 0),
    (['[]a]x', 't'], None, ']x\n', '', 0),
    (['[a\\]', 't'], None, 'a|b\na+\nab\nabb\nabbb\na.b\nabab\n foo bar\na]\nb\\\na\\b\n(paren)\n', '', 0),
    (['-E', 'a**', 't'], None, 'foo\na|b\na+\nab\nabb\nabbb\na.b\nabab\n1 23 456\n foo bar\nFoo\nx^y\nx$y\n\n]x\na]\nb\\\na\\b\n(paren)\n*foo\n', '', 0),
    (['\\(a\\|b\\)\\{2\\}', 't'], None, 'ab\nabb\nabbb\nabab\n foo bar\n', '', 0),
    (['a\\{1', 't'], None, '', 'grep: Unmatched \\{\n', 2),
    (['a\\{2,1\\}', 't'], None, '', 'grep: Invalid content of \\{\\}\n', 2),
    (['[z-a]', 't'], None, '', 'grep: Invalid range end\n', 2),
    (['-E', '{1}', 't'], None, 'foo\na|b\na+\nab\nabb\nabbb\na.b\nabab\n1 23 456\n foo bar\nFoo\nx^y\nx$y\n\n]x\na]\nb\\\na\\b\n(paren)\n*foo\n', '', 0),
    (['-w', 'foo', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['-x', 'foo', 't'], None, 'foo\n', '', 0),
    (['-n', 'foo', 't'], None, '1:foo\n10: foo bar\n20:*foo\n', '', 0),
    (['-L', 'foo', 't', 'c'], None, 'c\n', '', 0),
    (['-i', 'FOO\\|ZZZ', 't'], None, 'foo\n foo bar\nFoo\n*foo\n', '', 0),
    (['--color=auto', 'foo', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['--colour', 'foo', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['--color', 'foo', 't'], None, 'foo\n foo bar\n*foo\n', '', 0),
    (['--color=never', '-c', 'foo', 't'], None, '3\n', '', 0),
    (['--human', 'foo', 't'], None, '', "grep: unrecognized option '--human'\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2),
    (['--count=1', 'foo', 't'], None, '', "grep: option '--count' doesn't allow an argument\nUsage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n", 2),
    (['-V'], None, 'grep (GNU grep) 3.7\nCopyright (C) 2021 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Mike Haertel and others; see\n<https://git.sv.gnu.org/cgit/grep.git/tree/AUTHORS>.\n', '', 0),
    (['vga'], 'VGA x\n', '', '', 1),
    (['-i', 'vga'], 'VGA x\n', 'VGA x\n', '', 0),
    (['-q', 'lm'], 'flags: lm x\n', '', '', 0),
    (['-c', 'zzz'], 'a\n', '0\n', '', 1),
    (['-v', 'b'], 'a\nb\nc\n', 'a\nc\n', '', 0),
    (['-o', 'E5-[0-9]*'], 'model E5-2676 v3\n', 'E5-2676\n', '', 0),
    # Re-review round 1: R2 dialect fringes and -f FILE.
    (['^^start'], '^start\nstart\n', '^start\n', '', 0),
    (['-E', '^*a'], 'ba\nxyz\n', 'ba\n', '', 0),
    (['-x', '-w', 'abc'], 'abc\nabc d\nx abc\n', 'abc\n', '', 0),
    (['-w', '-x', 'abc'], 'abc\nabc d\nx abc\n', 'abc\n', '', 0),
    (['-E', 'a{2,1}'], 'aa\n', '', 'grep: Invalid content of \\{\\}\n', 2),
    (['-E', 'a{65536}'], 'aa\n', '', 'grep: Regular expression too big\n', 2),
    (['a\\{32768\\}'], 'aa\n', '', 'grep: Regular expression too big\n', 2),
    (['-E', 'a{,}'], 'b\n', 'b\n', '', 0),
    (['-E', 'a+*b'], 'aab\nb\n', 'aab\nb\n', '', 0),
    (['-f', 'p', 't'], None, 'foo\n foo bar\n(paren)\n*foo\n', '', 0),
    (['-f', 'empty', 't'], None, '', '', 1),
    (['-v', '-f', 'empty', 'c'], None, 'model name\t: Xeon\nflags\t: x\nHardware\t: BCM\n', '', 0),
    (['-f', 'nope', 't'], None, '', 'grep: nope: No such file or directory\n', 2),
    (['-f', 'p', '-e', 'Foo', 't'], None, 'foo\n foo bar\nFoo\n(paren)\n*foo\n', '', 0),
    (['-c', '-f', 'p'], 'foo\nzz\n(paren)\n', '2\n', '', 0),
    # Cowrie v3.1.8 re-anchor: what upstream's -q/-c/exit 2 now also does,
    # recorded with GNU grep 3.11 (same files), program name shortened.
    (['--quiet', 'foo', 't'], None, '', '', 0),
    (['--silent', 'zzz', 't'], None, '', '', 1),
    (['-q', 'foo', 'nope', 't'], None, '', 'grep: nope: No such file or directory\n', 0),
    (['-q', 'zzz', 'nope', 't'], None, '', 'grep: nope: No such file or directory\n', 2),
    (['foo', 'nope', 't'], None, 't:foo\nt: foo bar\nt:*foo\n', 'grep: nope: No such file or directory\n', 2),
    (['-c', 'foo', 't', 'c'], None, 't:3\nc:0\n', '', 0),
    (['-c', '-h', 'foo', 't', 'c'], None, '3\n0\n', '', 0),
    (['-s', 'foo', 'nope'], None, '', '', 2),
    (['-l', 'foo', 't', 'c'], None, 't\n', '', 0),
    (['-H', '-n', 'Hardware', 'c'], None, 'c:3:Hardware\t: BCM\n', '', 0),
    (['--count', 'foo'], 'foo\nfoo\n', '2\n', '', 0),
    (['-e', 'foo'], 'foo\nbar\n', 'foo\n', '', 0),
]


class _Base:
    """The slice of HoneyPotCommand that Command_grep uses."""

    def write(self, data: str) -> None:
        self.out += data

    def writeBytes(self, data: bytes) -> None:
        self.out += data.decode("utf8", "surrogateescape")

    def errorWrite(self, data: str) -> None:
        self.err += data

    def exit(self, code: int | None = None) -> None:
        self.code = code


class _FS:
    def resolve_path(self, name: str, cwd: str) -> str:
        return posixpath.normpath(posixpath.join(cwd, name))

    def isdir(self, path: str) -> bool:
        return path in ("/tmp", "/")

    def file_contents(self, path: str) -> bytes:
        if path not in FILES:
            raise FileNotFoundError(path)
        return FILES[path].encode("utf8")


def load():
    tree = ast.parse(PATCH.read_text(encoding="utf-8"))
    new = next(n.value.value for n in tree.body if isinstance(n, ast.Assign)
               and getattr(n.targets[0], "id", "") == "NEW")
    ns = {"matching": matching, "getopt": getopt, "HoneyPotCommand": _Base, "commands": {}}
    exec(compile("from __future__ import annotations\n" + new, str(PATCH), "exec"), ns)
    return ns


NS = load()


def run(args, stdin):
    cmd = NS["Command_grep"].__new__(NS["Command_grep"])
    cmd.args, cmd.cwd, cmd.fs = list(args), "/tmp", _FS()
    cmd.input_data = stdin.encode("utf8") if stdin is not None else None
    cmd.out = cmd.err = ""
    cmd.code = None
    cmd.start()
    return cmd.out, cmd.err, cmd.code


class GnuGrepTest(unittest.TestCase):
    def test_against_gnu_grep_3_7(self):
        for args, stdin, out, err, rc in GNU:
            with self.subTest(args=args, stdin=stdin):
                self.assertEqual(run(args, stdin), (out, err, rc))


class TranslatorTest(unittest.TestCase):
    def tr(self, pattern, extended=False):
        return NS["grep_translate"](pattern, extended)[0]

    def test_bre_operators_are_the_escaped_forms(self):
        self.assertTrue(re.search(self.tr(r"model name\|Hardware"), "Hardware\t: BCM"))
        self.assertIsNone(re.search(self.tr("a+"), "aa"))
        self.assertTrue(re.search(self.tr("a+"), "a+"))
        self.assertTrue(re.fullmatch(self.tr(r"[[:digit:]]\{2\}"), "23"))

    def test_ere_is_the_other_way_round(self):
        self.assertTrue(re.search(self.tr("a|b", True), "b"))
        self.assertIsNone(re.search(self.tr(r"a\|b", True), "b"))

    def test_back_references_shift_with_earlier_patterns(self):
        out, _, rc = run(["-e", r"\(x\)\1", "-e", r"\(a\)\1"], "aa\nxy\n")
        self.assertEqual((out, rc), ("aa\n", 0))


class _Events:
    def dispatch(self, *args, **kwargs) -> None:
        pass


class _Protocol:
    events = _Events()


def run_interactive(args, lines, stdin_log):
    """grep with neither a file nor a pipe: lines arrive through
    lineReceived, then EOF reads the exec channel's stdin log (None: none)."""
    cmd = NS["Command_grep"].__new__(NS["Command_grep"])
    cmd.args, cmd.cwd, cmd.fs = list(args), "/tmp", _FS()
    cmd.input_data = None
    cmd.protocol = _Protocol()
    cmd.stdin_log_contents = lambda: stdin_log
    cmd.out = cmd.err = ""
    cmd.code = "running"
    cmd.start()
    if cmd.code != "running":
        raise AssertionError(f"grep exited before EOF: {cmd.code!r}")
    for line in lines:
        cmd.lineReceived(line)
    cmd.eofReceived()
    return cmd.out, cmd.err, cmd.code


class StdinEofTest(unittest.TestCase):
    """Upstream's stdin path (kept by the v3.1.8 re-anchor): typed lines
    match as they arrive; at EOF the exec channel's stdin log is matched, then
    -c reports one total for "(standard input)"."""

    def test_typed_lines_match_as_they_arrive(self):
        self.assertEqual(run_interactive(["foo"], ["foo", "bar"], None), ("foo\n", "", 0))
        self.assertEqual(run_interactive(["zzz"], ["foo"], None), ("", "", 1))

    def test_exec_stdin_log_is_read_at_eof(self):
        log = b"model name\t: Xeon\nHardware\t: BCM\n"
        self.assertEqual(run_interactive([r"model name\|Hardware"], [], log), (log.decode(), "", 0))

    def test_count_covers_lines_and_log(self):
        self.assertEqual(run_interactive(["-c", "a"], ["a", "b"], b"a\na\n"), ("3\n", "", 0))
        self.assertEqual(run_interactive(["-c", "z"], [], b"a\n"), ("0\n", "", 1))

    def test_quiet_and_list_at_eof(self):
        self.assertEqual(run_interactive(["-q", "a"], [], b"a\n"), ("", "", 0))
        self.assertEqual(run_interactive(["-l", "a"], [], b"b\na\n"), ("(standard input)\n", "", 0))


class BudgetTest(unittest.TestCase):
    """Re-review R1: Python's re backtracks, so grep runs under a SIGALRM
    budget; it must never leave an alarm armed or a handler replaced."""

    def assertClean(self):
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), signal.SIG_DFL)

    def setUp(self):
        if signal.getsignal(signal.SIGALRM) is not signal.SIG_DFL:
            self.skipTest("SIGALRM is owned by another component")
        self.assertClean()

    def test_no_alarm_left_after_normal_matches(self):
        for args, stdin, out, err, rc in GNU:
            run(args, stdin)
            self.assertClean()

    def test_catastrophic_backtracking_is_cut_short(self):
        started = time.monotonic()
        result = run(["-E", "(a+)+$"], "a" * 40 + "!\n")
        elapsed = time.monotonic() - started
        # GNU's answer for this input too: nothing selected.
        self.assertEqual(result, ("", "", 1))
        self.assertLess(elapsed, NS["GREP_BUDGET_SECONDS"] + 0.5)
        self.assertClean()
        self.assertEqual(run(["-c", "a"], "a\n"), ("1\n", "", 0))

    def test_bre_and_matches_before_the_timeout_are_kept(self):
        result = run([r"x\|\(a\+\)\+$"], "x\n" + "a" * 40 + "!\n")
        self.assertEqual(result, ("x\n", "", 0))
        self.assertClean()

    def test_stacked_quantifiers_compile_fast(self):
        started = time.monotonic()
        self.assertEqual(NS["grep_translate"]("a" + "*" * 100000, True), ("a*", 0))
        self.assertEqual(run(["-E", "a" + "*" * 10000], "a\n"), ("a\n", "", 0))
        self.assertLess(time.monotonic() - started, 0.5)

    def test_oversized_patterns_rejected_before_translation(self):
        expected = ("", "grep: Regular expression too big\n", 2)
        self.assertEqual(run(["-E", "a" + "*" * matching.MatchBudget.characters], "a\n"), expected)
        FILES["/tmp/large"] = "x" * (matching.MatchBudget.characters // 2 + 1)
        self.addCleanup(FILES.pop, "/tmp/large")
        self.assertEqual(run(["-f", "large", "-f", "large"], "x\n"), expected)

    @unittest.skipUnless(hasattr(matching.MatchBudget, "copies"), "requires Cowrie's MatchBudget")
    def test_compiled_repeat_limit(self):
        self.assertEqual(run(["-E", "a{1001}"], "a" * 1001 + "\n"),
                         ("", "grep: Invalid regular expression\n", 2))

    def test_a_foreign_sigalrm_handler_is_left_alone(self):
        def handler(signum, frame):
            pass
        signal.signal(signal.SIGALRM, handler)
        try:
            run(["a"], "a\n")
            self.assertIs(signal.getsignal(signal.SIGALRM), handler)
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        finally:
            signal.signal(signal.SIGALRM, signal.SIG_DFL)


if __name__ == "__main__":
    unittest.main()
