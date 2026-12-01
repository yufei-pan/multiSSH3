#!/bin/sh
# usage: rerun-warnings.sh LOGFILE : a GitHub ::warning for each "RERUN <test id>" line of LOGFILE, so a job stays green and names every
# test that passed only on a rerun (tests/shells/run_matrix.sh prints such a line for a test it ran again alone, tests/conftest.py for a
# test the zsh list helper ran again). Every "Passed only on the rerun" needs a written cause before an upload (cas/CLAUDE.md).
sed -n 's/^RERUN //p' "$1" | sed 's/%/%25/g' | while IFS= read -r test; do
	printf '::warning title=Passed only on the rerun::%s\n' "$test"
done
