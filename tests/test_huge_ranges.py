'''
A host name that stands for more hosts than mssh takes (x.x.x.x: 4.3 billion) is an invalid host name, never written out.

6.80 wrote every name out first. The tests that call it with the real names do so in a process whose memory is limited; the others
set the limit to a few hosts.
'''
import json
import subprocess
import sys
from pathlib import Path

import pytest

import multiSSH3
from waits import WAIT

ROOT = str(Path(multiSSH3.__file__).resolve().parent)
TOO_MANY = "Error: {!r} stands for more than 1,048,576 hosts, the most mssh takes in one name: give a smaller range, such as 10.0.x.x\n"

# every public function that takes host names, and the command line's look at one that names no host, on argv's names; what they give, as JSON
_EVERY_FUNCTION = r'''
import json, os, resource, sys
sys.path.insert(0, sys.argv[1])
import multiSSH3 as m
env_file = sys.argv[2]
m._env_files, m._explicit_env_files = [env_file], {os.path.abspath(env_file)}
with open('/proc/self/status') as f:
	size = next(int(line.split()[1]) for line in f if line.startswith('VmSize'))
# giving up on a[1-99999]b[1-99999] takes 190 MB
resource.setrlimit(resource.RLIMIT_AS, ((size << 10) + (400 << 20),) * 2)
given = {}
for name in sys.argv[3:]:
	try:
		given[name] = [m.expand_hostnames([name]), m.expand_hostnames_local(name), m.compact_hostnames([name]), m.compact_hostnames_local([name]),
			m.formHostStr(name), m.getStrCommand(name, ['true']).endswith(" '' true"), m.host_validity(name), m._names_a_host(name),
			[host.name for host in m.run_command_on_hosts(name + ',127.0.0.1', ['true'], no_start=True)],
			sorted(host.name for host in m.run_command_on_hosts('10.1.2.3,127.0.0.1', ['true'], skip_hosts=name, no_start=True))]
	except MemoryError:
		given[name] = 'out of memory'
	sys.stdout.write(json.dumps({name: given[name]}) + '\n')
	sys.stdout.flush()
'''


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="macOS keeps no process to RLIMIT_AS, and 6.80 would take all memory")
def test_no_public_function_writes_a_huge_name_out(tmp_path):
	# (each name, and which of 10.1.2.3 and 127.0.0.1 a run that skips it goes to: addresses are compared with a range, names are written out)
	both = ["10.1.2.3", "127.0.0.1"]
	names = {"x.x.x.x": [], "10.x.x.x": both[1:], "*.*.*.*": [], "1-126.x.x.x": both[1:], "10.0.0.0/8": both[1:], "0.0.0.0/0": [], "u[1-99999]@10.0.x.x": both,
		"node[1-999999999]": both, "a[1-99999]b[1-99999]": both, "n[[]1-999999999]": both,
		# each range of a list alone fits: written out one by one, to say whether it counts down, they took gigabytes
		"n[" + ",".join("1-{}".format(1000000 - number) for number in range(20)) + "]": both}
	env_file = tmp_path / "hosts.env"
	env_file.write_text("placeholder=x.x.x.x\n")

	run = subprocess.run([sys.executable, "-c", _EVERY_FUNCTION, ROOT, str(env_file)] + list(names) + ["placeholder"], stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=WAIT)

	assert run.returncode == 0, run.stderr[-2000:]
	given = {}
	for line in run.stdout.splitlines():
		given.update(json.loads(line))
	for name, ran in names.items():
		assert given.pop(name) == [{}, [[name], [name]], [], [name], "", True, "invalid", True, ["127.0.0.1"], ran], name
		assert TOO_MANY.format(name) in run.stderr
	# the alias itself is a name mssh knows, its member is not
	assert given == {"placeholder": [{}, [["x.x.x.x"], ["x.x.x.x"]], [], ["placeholder"], "", True, "valid", True, ["127.0.0.1"], []]}


@pytest.fixture
def six_hosts_a_name(monkeypatch, tmp_path):
	'''At most six hosts a name, a DNS that knows every name without a [, and an env file.'''
	monkeypatch.setattr(multiSSH3, "_HOSTS_PER_NAME_LIMIT", 6)
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None if "[" in hostname else "10.9.9.9")
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_no_env", True)
	env_file = tmp_path / "hosts.env"
	env_file.write_text("pair=n1,n2\nusers='u[1-4]@pair'\nwide='10.0.0.1-7,10.1.0.1'\n")
	monkeypatch.setattr(multiSSH3, "_env_files", [str(env_file)])
	monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(env_file)})
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	multiSSH3._refresh_expansion_caches()


@pytest.mark.parametrize("fits, over", [
	("10.0.0.1-6", "10.0.0.1-7"),
	("10.0.[1-2].1-3", "10.0.[1-2].1-4"),
	("node[1-6]", "node[1-7]"),
	("n[01-02]x[1-3]", "n[01-02]x[1-4]"),
	("n[a-c,1-3]", "n[a-c,1-4]"),
	("n[1a-1f]", "n[1a-20]"),
	("u[1-2]@10.0.0.1-3", "u[1-2]@10.0.0.1-4"),
	("u[1-3]@n[1-2]", "u[1-3]@n[1-3]"),
	("u[1-3]@pair", "u[1-4]@pair"),
])
def test_a_name_past_the_limit_is_an_invalid_host(six_hosts_a_name, capsys, fits, over):
	assert len(multiSSH3.expand_hostnames([fits])) == 6
	assert capsys.readouterr().err == ""

	assert multiSSH3.expand_hostnames([over]) == {}
	assert list(multiSSH3.expand_hostnames([over, "10.2.0.1"])) == ["10.2.0.1"]

	assert capsys.readouterr().err == TOO_MANY.format(over)
	assert multiSSH3.__mainReturnCode == 1 and multiSSH3.__failedHosts == {over}


@pytest.mark.parametrize("name", ["10.0.0.1-7", "node[1-7]"])
def test_a_name_past_the_limit_is_not_looked_up(six_hosts_a_name, monkeypatch, name):
	# a search domain that answers for every name, or an ssh config that takes any (Host * with a ProxyJump), would make a host of it
	asked = []
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: asked.append(hostname) or "10.9.9.9")
	monkeypatch.setattr(multiSSH3, "_dns_answer", lambda hostname, timeout: asked.append(hostname) or "yes")
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: asked.append(hostname) or hostname)

	assert multiSSH3.expand_hostnames([name]) == {}
	assert multiSSH3.host_validity(name) == "invalid"
	assert asked == []


def test_an_alias_keeps_the_hosts_beside_a_name_past_the_limit(six_hosts_a_name, capsys):
	assert multiSSH3.expand_hostnames(["wide"]) == {"10.1.0.1": "10.1.0.1"}
	assert multiSSH3.expand_hostnames_local("root@wide") == (["root@10.0.0.1-7", "root@10.1.0.1"], ["root@10.0.0.1-7"])
	# past it only once the users in its value meet the alias in it
	assert multiSSH3.expand_hostnames(["users"]) == {}

	assert capsys.readouterr().err == TOO_MANY.format("10.0.0.1-7") + TOO_MANY.format("users")


@pytest.mark.parametrize("name", ["\x07node[1-7]", "node\n[1-7]", "\x1b]0;x\x07[1-7]"])
def test_a_name_past_the_limit_is_shown_quoted(six_hosts_a_name, capsys, name):
	assert multiSSH3.expand_hostnames([name]) == {}

	err = capsys.readouterr().err
	assert err == TOO_MANY.format(name)
	assert name not in err and len(err.splitlines()) == 1


def test_more_hosts_than_the_limit_still_compact(six_hosts_a_name, capsys):
	# the limit is on one name given, not on the names of a list
	names = ["n{}".format(number) for number in range(1, 9)]
	assert multiSSH3.compact_hostnames_local(names) == ["n[1-8]"]
	assert len(multiSSH3.expand_hostnames(["10.0.0.1-6", "10.0.0.7-9"])) == 9
	# not into a name past it, which a run would reject
	assert multiSSH3.compact_hostnames(["n[1-4]", "n[5-8]"]) == names
	assert multiSSH3.compact_hostnames(names[:6]) == ["n[1-6]"]
	assert capsys.readouterr().err == ""


@pytest.mark.parametrize("whole", ["node[1-7]", "rack[1-3]n[1-]", "u[1-4]@n[1-2]"])
def test_a_name_kept_whole_leaves_the_others_compacted(six_hosts_a_name, whole):
	# a failed_hosts line, the host groups TAB offers
	assert sorted(multiSSH3.compact_hostnames_local([whole, "n1", "n2"])) == sorted(["n[1-2]", whole])


def test_what_is_written_on_the_way_is_bounded(six_hosts_a_name):
	# n[1-1000][1-1000][1-1000][5-1] names nobody, but kept a CPU busy for an hour; 'a' * 4000 + '[1-999999]' took 4 GB
	assert multiSSH3._range_names("n[1-2][1-2][1-2][1-2][5-1]", 6) is None
	# nor is a part that names nothing free: 250 characters of a[1-1000000][5-1,5-1,...] took minutes
	assert multiSSH3._range_names("n[1-2][5-1,5-1,x-!,5-1,5-1,5-1]", 6) is None
	assert multiSSH3._range_names("n" * 600 + "[1-5]", 6) is None
	assert len(multiSSH3._range_names("n" * 200 + "[1-6]", 6)) == 6
	numbers = ["n{}".format(number) for number in range(1000, 3000)]
	assert multiSSH3._range_names("n[" + ",".join(name[1:] for name in numbers) + "]", len(numbers)) == set(numbers)


@pytest.mark.parametrize("name", ["n[1-{}]".format("9" * 5000), "n[1-\u00b2]", "[1-6].[0-0].[0-0].[1]"], ids=["5000 digits", "a superscript", "an address range"])
def test_a_name_whose_ranges_cannot_be_written_out_is_kept_whole(six_hosts_a_name, name):
	# (int() takes neither of the first two; the third is six hosts, but writing them out group by group takes too long)
	assert getattr(multiSSH3, "__expand_hostname")(name, validate=False) == {name}


def _run_main(monkeypatch, tmp_path, capsys, argv):
	'''main(argv) with commands that succeed; returns (exit code, the hosts run on, stderr without the echoed command).'''
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.returncode = 0
	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["--no_watch", "--no_history", "-efs", str(tmp_path / "hosts.env")] + argv + ["true"])
	return exc_info.value.code, sorted(ran), [line for line in capsys.readouterr().err.splitlines() if not line.startswith("> ")]


# (seven hosts, one more than fit: these run in the tests' own process, which an mssh that writes x.x.x.x out would fill the memory with)
def test_mssh_runs_on_the_other_hosts_and_counts_the_name_once(six_hosts_a_name, monkeypatch, tmp_path, capsys):
	code, ran, err = _run_main(monkeypatch, tmp_path, capsys, ["-u", "root", "--repeat", "2", "-X", "10.0.0.9", "10.1.0.1-7,10.0.0.1"])

	assert (code, ran) == (1, ["root@10.0.0.1"] * 2)
	assert err.count(TOO_MANY.format("10.1.0.1-7")[:-1]) == 1
	assert [line for line in err if "10.1.0.1-7" in line][1:] == ["failed_hosts: 10.1.0.1-7"]


def test_names_that_join_past_the_limit_all_run(six_hosts_a_name, monkeypatch, tmp_path, capsys):
	code, ran, err = _run_main(monkeypatch, tmp_path, capsys, ["-u", "root", "10.0.0.1-4,10.0.0.5-8"])

	assert (code, len(ran), [line for line in err if line.startswith("Error")]) == (0, 8, [])


def test_mssh_stops_when_every_name_is_past_the_limit(six_hosts_a_name, monkeypatch, tmp_path, capsys):
	assert _run_main(monkeypatch, tmp_path, capsys, ["10.1.0.1-7"]) == (1, [], [TOO_MANY.format("10.1.0.1-7")[:-1], "Exiting: no hosts to run on"])
