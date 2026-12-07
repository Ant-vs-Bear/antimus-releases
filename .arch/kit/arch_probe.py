"""Run a capability's black-box probe and report GREEN, RED or INCONCLUSIVE (SPEC-PROBES-RECHECK-TICKED-SPECS PB-01).

A probe is a command stored on a canon.yaml capability. It is the only check that runs after a spec is ticked.
A dead probe (missing command, crash, timeout, no output) is INCONCLUSIVE and never GREEN, so a broken probe can never look healthy.

The command is split with shlex and run with shell=False, so a probe cannot smuggle shell
metacharacters; ask for a shell explicitly with `sh -c '...'` when one is really wanted.
"""

import shlex
import subprocess

import arch_config as ac
import arch_gen

GREEN = "GREEN"
RED = "RED"
INCONCLUSIVE = "INCONCLUSIVE"

# 126 and 127 are the shell's "cannot execute" and "command not found" exits.
MISSING_EXIT = (126, 127)


def run_probe(cmd, timeout=30):
    """Run cmd as an argv list (no shell). Returns (state, output). Never raises.

    Contract (PB-01): GREEN requires the command to exist, exit 0 AND print
    something on stdout. A missing command, a signal, a timeout, an unparsable
    command or empty stdout is INCONCLUSIVE, never GREEN. A non-zero exit from a
    command that ran and printed something is RED.
    """
    if not cmd or not str(cmd).strip():
        return INCONCLUSIVE, "no probe command"
    try:
        argv = shlex.split(cmd)
    except ValueError as error:
        return INCONCLUSIVE, f"probe command could not be parsed: {error}"
    if not argv:
        return INCONCLUSIVE, "no probe command"
    try:
        done = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return INCONCLUSIVE, f"probe timed out after {timeout}s"
    except OSError as error:
        return INCONCLUSIVE, f"probe could not run: {error}"
    out = (done.stdout or "").strip()
    if done.returncode < 0:
        return INCONCLUSIVE, f"probe killed by signal {-done.returncode}"
    if done.returncode in MISSING_EXIT:
        return INCONCLUSIVE, out or f"command not found (exit {done.returncode})"
    if not out:
        return INCONCLUSIVE, "probe printed nothing"
    if done.returncode == 0:
        return GREEN, out
    return RED, out


def set_probe(root, name, probe, decision):
    """Store a probe command on an existing capability. Same decision rule as set_symptoms.

    Returns the files written. Raises ValueError, writing nothing, when any input is unusable.
    """
    canon = ac.load_canon(root)
    if canon is None:
        raise ValueError("this repo has not adopted the architect")
    if name not in canon["capabilities"]:
        raise ValueError(f"capability {name!r} does not exist")
    if not probe or not str(probe).strip():
        raise ValueError("give a --probe command")
    if ac.resolve_decision_ref(decision) is None:
        raise ValueError(
            f"decision {decision!r} is not a resolved decision on the decisions page"
        )
    canon["capabilities"][name]["probe"] = probe
    ac.save_yaml(ac.arch_path(root, "canon.yaml"), canon)
    ac.log_decision(root, decision)
    return [".arch/canon.yaml", ".arch/decisions.log", *arch_gen.gen(root)]
