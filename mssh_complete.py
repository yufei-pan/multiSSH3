#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# mssh_complete: autocomplete for multiSSH3 (mssh)
# Copyright (C) 2026 Yufei Pan <pan@zopyr.us>
# SPDX-License-Identifier: GPL-3.0-or-later
'''
Autocomplete for mssh (multiSSH3).

Shells send the command line to `mssh-complete query` (protocol MSSHC1 on stdin) and get
ranked candidates back. Answering reads a precomputed index that is decoded lazily; multiSSH3 is
imported to build the index (`mssh-complete rebuild`), and for what only it can say of a typed line:
who gets an option of the remote command (line_roles), and which host TAB may ask.
'''
import itertools
import math
import os
import sys
import time
from bisect import bisect_left
try:
	import fcntl
except ImportError:  # not POSIX: the shells are, so nothing starts the detached processes there
	fcntl = None

version = '0.55'
__version__ = version
PROTOCOL = 'MSSHC1'
MSSH_NAMES = ('mssh', 'mssh3', 'multissh', 'multissh3', 'multiSSH3')
SHELLS = ('bash', 'zsh', 'fish')

#%% ------------ Shell lexing ----------------
class Token(object):
	'''One shell word. text is the dequoted value, raw the text as typed, start where raw starts in the line (-1: unknown).'''
	__slots__ = ('text', 'raw', 'quoted', 'open_quote', 'start')

	def __init__(self, text, raw, quoted=False, open_quote='', start=-1):
		self.text = text
		self.raw = raw
		self.quoted = quoted
		self.open_quote = open_quote
		self.start = start

	def __repr__(self):
		return 'Token({!r}, raw={!r}, quoted={!r}, open_quote={!r})'.format(self.text, self.raw, self.quoted, self.open_quote)

_ANSI_C_SIMPLE = {'n': '\n', 't': '\t', 'r': '\r', 'a': '\a', 'b': '\b', 'e': '\x1b', 'E': '\x1b',
	'f': '\f', 'v': '\v', '\\': '\\', "'": "'", '"': '"', '?': '?'}

def _ansi_c_escape(line, index):
	'''Decode the escape after a backslash at line[index] inside $'...'. Returns (text, next index).'''
	char = line[index]
	if char in _ANSI_C_SIMPLE:
		return _ANSI_C_SIMPLE[char], index + 1
	if char == 'x':
		end = index + 1
		while end < len(line) and end < index + 3 and line[end] in '0123456789abcdefABCDEF':
			end += 1
		if end > index + 1:
			return chr(int(line[index + 1:end], 16)), end
		return '\\x', index + 1
	if char in '01234567':
		end = index
		while end < len(line) and end < index + 3 and line[end] in '01234567':
			end += 1
		return chr(int(line[index:end], 8)), end
	return '\\' + char, index + 1

def lex(line):
	'''
	Split a command line into words like a POSIX shell, tolerating an unterminated quote.

	Handles '...', "...", $'...' and backslash escapes (a backslash with a line break after it, or at the line's end, is no word:
	the shell takes it out). An unterminated quote takes the rest of the line, and the word records it in open_quote. Shell
	operators are not split off (_split_redirections cuts the words of a command at its redirections).

	Returns:
		list: Token objects
	'''
	tokens = []
	length = len(line)
	index = 0
	while True:
		while index < length and line[index] in ' \t\n':
			index += 1
		if index >= length:
			return tokens
		start = index
		parts = []
		quoted = False
		open_quote = ''
		while index < length and line[index] not in ' \t\n':
			char = line[index]
			if char == '\\':
				if index + 1 < length and line[index + 1] != '\n':
					parts.append(line[index + 1])
				index += 2
			elif char == "'":
				quoted = True
				end = line.find("'", index + 1)
				if end < 0:
					parts.append(line[index + 1:])
					open_quote = "'"
					index = length
				else:
					parts.append(line[index + 1:end])
					index = end + 1
			elif char == '"':
				quoted = True
				index += 1
				while index < length and line[index] != '"':
					if line[index] == '\\' and index + 1 < length and line[index + 1] in '"\\$`\n':
						if line[index + 1] != '\n':
							parts.append(line[index + 1])
						index += 2
					else:
						parts.append(line[index])
						index += 1
				if index >= length:
					open_quote = '"'
				else:
					index += 1
			elif char == '$' and index + 1 < length and line[index + 1] == "'":
				quoted = True
				index += 2
				while index < length and line[index] != "'":
					if line[index] == '\\' and index + 1 < length:
						text, index = _ansi_c_escape(line, index + 1)
						parts.append(text)
					else:
						parts.append(line[index])
						index += 1
				if index >= length:
					open_quote = "$'"
				else:
					index += 1
			else:
				parts.append(char)
				index += 1
		if parts or quoted:
			# (neither text nor quote: only backslashes with a line break after them, or at the line's end: the shell takes them out)
			tokens.append(Token(''.join(parts), line[start:min(index, length)], quoted, open_quote, start))

# marks the cursor while lexing; a private use character that does not appear in command lines
CURSOR = '\ue000'

# a line typed in fish, for _from_fish: a comment, a line break taken out between two words, or a word with its quotes and escapes (whose "#"
# starts no comment). A quote left open goes to the end, and there a backslash may stand alone
_FISH_QUOTES = r"""'(?:[^'\\]|\\.?)*'?|"(?:[^"\\]|\\.?)*"?"""
_FISH_WORD = r"""(?s)#[^\n]*|\\\n|(?:""" + _FISH_QUOTES + r"""|\\.?|[^ \t\n;|&('"\\])+"""
# what fish may read otherwise than bash in a word: a quote, an escape (in the group those that stand for a character) and a backtick
_FISH_PIECE = (r'(?s)' + _FISH_QUOTES +
	r'|\\(?:([abefnrtv]|[xX][0-9a-fA-F]{1,2}|[0-7]{1,3}|u[0-9a-fA-F]{1,4}|U[0-9a-fA-F]{1,8}|c[A-_a-z])|.?)|`')

def _from_fish(line):
	'''
	A line typed in fish, or a part of one, in a writing that bash and fish read alike: all that reads it here reads it as bash does. In fish \\\\ and \\'
	are one character in single quotes too ('it\\'s' becomes 'it'\\''s'), \\n, \\x41 and the like are the character they stand for outside quotes (it
	goes into quotes), and a backtick is a letter. An apostrophe in a comment opens no quote.

	Left as typed: an escape for NUL, for a byte above 7f or for a character from U+D800 on (CURSOR is one).

	Not read as fish reads it: quotes of their own inside a "$(...)": the first inner '"' is taken for the end of the outer quote, as in bash's
	lines, and an escape there is rewritten as if it stood outside quotes.
	'''
	if '\\' not in line and '`' not in line:
		return line
	import re
	return re.sub(_FISH_WORD, lambda found: found.group() if found.group()[0] == '#' else re.sub(_FISH_PIECE, _fish_piece, found.group()), line)

def _fish_piece(found):
	'''What _from_fish makes of a piece of a word (_FISH_PIECE).'''
	import re
	text, escape = found.group(), found.group(1)
	if text[0] == "'":
		return re.sub(r"\\([\\'])", r"'\\\1'", text)
	if text[0] == '"':
		# (a backslash in front of a backtick stays in the word)
		return re.sub(r'(?s)(\\[^`])|(\\?)`', lambda mark: mark.group(1) or 2 * mark.group(2) + '"\'`\'"', text)
	if text == '`':
		return '\\`'
	if not escape:
		return text
	if escape[0] in 'uU':
		code, end = int(escape[1:], 16), 0xd800
	else:
		code, end = ord(escape[1]) & 31 if escape[0] == 'c' else ord(_ansi_c_escape(escape.lower(), 0)[0]), 0x80
	if not 0 < code < end:
		return text
	return '\\' + chr(code) if chr(code) in "\\'" else "'" + chr(code) + "'"

def _to_fish(line):
	'''
	A line of mssh's history, quoted for bash and zsh, in a writing that fish reads as they do: in single quotes each backslash is doubled, and $'...',
	which fish has not, is single quotes with its escapes outside of them.
	'''
	import re
	def piece(found):
		text = found.group()
		if text[0] == '$':
			return re.sub(r"(?s)\\([\\'])|\\(?:x..|.)", lambda escape: escape.group() if escape.group(1) else "'" + escape.group() + "'", text[1:])
		return text.replace('\\', '\\\\') if text[0] == "'" else text
	return re.sub(r"""(?s)\$'(?:[^'\\]|\\.)*'|'[^']*'|"(?:[^"\\]|\\.)*"|\\.""", piece, line)

class Cursor(object):
	'''A command line split at the cursor: the words before it, the word it is in, the words after it.'''
	__slots__ = ('before', 'current', 'prefix', 'open_quote', 'after')

	def __init__(self, before, current, prefix, open_quote, after):
		self.before = before
		self.current = current
		self.prefix = prefix
		self.open_quote = open_quote
		self.after = after

def split_at_cursor(before, after, redirections=False):
	'''
	Lex a command line around the cursor (redirections: cut its words at the shell's redirections, as _split_redirections does, and read a substitution as
	one word, _whole_substitutions, for the words of an mssh command line; not for a remote command's).

	Returns:
		Cursor: prefix is the dequoted part of the current word before the cursor, open_quote the
			quote left open at the cursor ('' if none)
	'''
	line = before + CURSOR + after
	tokens = lex(line)
	if redirections:
		tokens = _split_redirections(tokens)
	head = lex(before + CURSOR)
	open_quote = head[-1].open_quote if head and CURSOR in head[-1].text else ''
	for index, token in enumerate(tokens):
		if CURSOR in token.text:
			prefix = token.text.split(CURSOR, 1)[0]
			current = Token(token.text.replace(CURSOR, '', 1), token.raw.replace(CURSOR, '', 1), token.quoted, token.open_quote)
			front, behind = tokens[:index], tokens[index + 1:]
			if redirections:
				front, behind = _whole_substitutions(line, front, 0, token.start), _whole_substitutions(line, behind, token.start + len(token.raw), len(line))
			return Cursor(front, current, prefix, open_quote, behind)
	# the cursor char was swallowed (e.g. by a trailing backslash): a new empty word
	return Cursor(tokens, Token('', ''), '', '', [])

#%% ------------ Option spec ----------------
PASSWORD_DESTS = frozenset(('password', 'ipmi_password'))
# options passing options on to another program (-ea, -ia): mssh 6.35+ takes the word after them as
# their value even when it starts with '-' (its _with_passed_on_values), except as takes_passed_on_value says
PASSED_ON_DESTS = frozenset(('extraargs', 'ipmi_args'))
# the letters of the options needing a value of their own, by where they pass them: ssh, ipmitool
PASSED_ON_BARE_VALUE_LETTERS = {
	'extraargs': frozenset('BbcDEeFIiJLlmOoPpQRSWw'),
	'ipmi_args': frozenset('AbBCdefHIklLmNoOpPRtTUyz'),
}

def takes_passed_on_value(dest, text, spec):
	'''
	Whether -ea or -ia (dest) takes text, the word after it, as its value, as mssh's _takes_passed_on_value
	reads it: not a bare option needing a value of its own (-ea -p 2222: the quotes were forgotten), nor a
	word giving mssh's password, when the word holds no space (-ea '-p SECRET' is taken whole) and, for a "--" name, no tab or
	other whitespace before its first "=" or space ('--pass<TAB>x' is taken whole, as in 6.69); mssh stops at those.
	'''
	if not text.startswith('-') or ' ' in text:
		return True
	if len(text) == 2 and text[1] in PASSED_ON_BARE_VALUE_LETTERS[dest]:
		return False
	if text.startswith('-ip'):
		return False
	if text[:2] == '-p' and text[2:].isdigit():
		return True
	if text.startswith('--') and any(char.isspace() for char in text.split('=')[0].split(' ')[0]):
		# here the name ends at "=" or a space only, as in 6.69: a word with a tab or newline in its first part ('--pass<TAB>x') is no
		# password's name, and -ea takes it whole as it takes one holding a space
		return True
	option = spec.lookup(text)[0]
	return option is None or option.dest not in PASSWORD_DESTS
# options naming files mssh reads its hosts and env aliases from, at Enter
LOOKUP_DESTS = frozenset(('env_file', 'env_files', 'host_file', 'config_file'))
PATH_DESTS = frozenset(('file', 'file_sync', 'env_file', 'env_files', 'config_file', 'store_config_file', 'host_file', 'history_file'))
USER_DESTS = frozenset(('username', 'ipmi_username'))
# every string of the options naming a local file (PATH_DESTS and -k): the glues' words for local file names when the engine
# gives no answer. The glues have no spec to read, and a test holds this to mssh's parser
FILE_OPTION_WORDS = ('-f', '--file', '-s', '-fs', '--file_sync', '-ef', '--env_file', '-efs', '--env_files', '--config_file', '--store_config_file',
	'--host_file', '-hf', '--history_file', '-k', '--identity_file', '--key', '--identity')
# and for the same case: two words of a line's, each behind a blank, with nothing but options between them, neither starting with a - and the second not ending in a /
_TWO_WORDS = '( [^] @=:-][^ ]*)( -[^ ]*| )* [^] @=:-]([^ ]*[^ /])?( |$)'

def _one_line(text):
	'''text on one line, with NUL, tabs and newlines turned into single spaces.'''
	return ' '.join(str(text).replace('\0', ' ').split())

class OptionSpec(object):
	'''
	One mssh option: its dest, every string naming it and how many values it takes.

	A password option keeps no default: it would reach the index, the descriptions zsh and fish show
	and the picker (mssh's help shows none since 6.32).
	'''
	__slots__ = ('dest', 'strings', 'nargs', 'repeat', 'group', 'default', 'help')

	def __init__(self, dest, strings, nargs='0', repeat=False, group='', default='', help=''):
		if dest in PASSWORD_DESTS:
			default = ''
		self.dest = dest
		self.strings = tuple(strings)
		self.nargs = nargs
		self.repeat = repeat
		self.group = group
		self.default = default
		self.help = help

	@property
	def long(self):
		'''The first --long string, or the longest string if there is none.'''
		for string in self.strings:
			if string.startswith('--'):
				return string
		return max(self.strings, key=len)

	def to_row(self):
		return [self.dest, self.nargs, '1' if self.repeat else '0', self.group, self.default, self.help] + list(self.strings)

	@classmethod
	def from_row(cls, row):
		return cls(row[0], row[6:], row[1], row[2] == '1', row[3], row[4], row[5])

class ParserSpec(object):
	'''The options of the mssh parser, looked up the way argparse matches them.'''
	def __init__(self, options):
		self.options = list(options)
		self.by_string = {}
		for option in self.options:
			for string in option.strings:
				self.by_string[string] = option
		# every option string, sorted
		self.strings = sorted(self.by_string)
		self._passwords = [option for option in self.options if option.dest in PASSWORD_DESTS]
		# what the config gives every line as if it were typed in front, of _NO_REMOTE_COMMAND (_given_by_config)
		self.given = frozenset()
		# what mssh said of lines (_mssh_says)
		self.said = {}

	def names_option(self, text):
		'''
		Whether argparse reads a word starting with "-" as an option, a wrong or ambiguous one
		included: its first two characters (one dash) or its part before "=" name an option. mssh
		takes option names in full only (_MsshArgumentParser), so a word that only starts an option
		name is not one.
		'''
		return (text[1:2] != '-' and text[:2] in self.by_string) or text.partition('=')[0] in self.by_string

	def lookup(self, text):
		'''
		The option a word names, and the value attached to it ("-x=value", "--long=value", "-xVALUE").

		Names count in full only: mssh takes no abbreviations ("--user" is not --username). Words
		that give a password some other way are password options all the same (_password_spelling).

		Returns:
			tuple: (OptionSpec or None, attached value or None)
		'''
		option = self.by_string.get(text)
		if option is not None:
			return option, None
		name, sep, value = text.partition('=')
		option = self.by_string.get(name) if sep else None
		if option is not None:
			return option, value
		found = self._password_spelling(text)
		if found is not None:
			return found
		if len(text) > 2 and text[0] == '-' and text[1] != '-':
			# argparse reads -pVALUE as -p VALUE, '=' in VALUE included
			short = self.by_string.get(text[:2])
			if short is not None and short.nargs != '0':
				return short, text[2:]
		return None, None

	def cut_short(self, text):
		'''
		The one option a "--" name cut short names alone ("--user" is --username), else None: the name ends at the word's first "="
		or whitespace, and no other option's name starts with it; an option with several names counts once ("--ident" starts two
		of -k's: mssh's _cut_short_option).
		'''
		name = text[:_name_end(text)]
		found = {self.by_string[string] for string in self.by_string if string.startswith(name)} if name.startswith('--') and len(name) > 2 else ()
		return next(iter(found)) if len(found) == 1 else None

	def holds_password_word(self, value):
		'''
		Whether a --config_file value kept in a history holds a word giving one of mssh's password options a password: the rest
		of the value from where a word starts with "-" (the value's start, or after a "/" or a space). mssh 6.43 to 6.67 took
		such a word after a bare --config_file for the file's name and wrote it after the working directory, and 6.68 still
		recorded it after "=": nothing in the value marks where the typed word began, and options quoted together
		("$OPTS": '-u root -p hunter2') put the password after a space. So a file or a folder named like -prod is kept back too: its
		name cannot be told from -p with a password glued to it (docs/limitations.md). mssh 6.69 and later record a --config_file
		value only where that file is there.
		'''
		for index, char in enumerate(value):
			if char == '-' and (index == 0 or value[index - 1] in '/ '):
				option, attached = self.lookup(value[index:])
				if option is not None and option.dest in PASSWORD_DESTS and attached:
					return True
		return False

	def _password_spelling(self, text):
		'''
		(password option, the value attached to it or None) for a word that is no option name but
		gives a password, else None; the engine neither offers nor shows that password. mssh up to 6.31
		took any unique abbreviation ("--pass x", "--ipmi_passw=x"), and the shell's history keeps
		those lines; short flags written together may end in -p ("-qp x", "-qpx"); and "-ipx" is -ip
		with its value (argparse reads -i px, an error). A "--" name ends at the word's first "=" or
		whitespace, as mssh's _names_password cuts it: in a word quoted together ('--pass hunter2') what
		follows the space is the value. Not covered: a password in a host or command word, which is no password option of mssh's
		(a quoted remote command's own words, 'ls --pass SECRET -a', which mssh runs and records as any command; a hosts word,
		'web1 -p hunter2') and what an older mssh wrote to its history as one; the completion offers them as they stand. Nor -ip's letters
		after short flags written together ("-qip x", "-qipx": argparse reads -q, then -i with the value "p...", and mssh stops), which
		name no option here (_gives_password reads them by their letters alone).
		'''
		end = _name_end(text) if text.startswith('--') else len(text)
		name, sep, value = text[:end], text[end:end + 1], text[end + 1:]
		if name.startswith('--'):
			found = self.cut_short(text)
			if found is not None and found.dest in PASSWORD_DESTS:
				return found, (value if sep else None)
			return None
		if len(text) < 3 or text[0] != '-':
			return None
		for option in self._passwords:
			for string in option.strings:
				if not string.startswith('--') and text.startswith(string):
					return option, text[len(string):]
		for index in range(1, len(text)):
			option = self.by_string.get('-' + text[index])
			if option is None or (option.nargs != '0' and option.dest not in PASSWORD_DESTS):
				return None
			if option.nargs != '0':
				rest = text[index + 1:]
				return option, (rest[1:] if rest.startswith('=') else rest) or None
		return None

	def to_rows(self):
		return [option.to_row() for option in self.options]

	@classmethod
	def from_rows(cls, rows):
		return cls(OptionSpec.from_row(row) for row in rows)

def spec_from_parser(parser):
	'''Describe the options of an argparse parser (index builder side). mssh help is plain text with each % doubled for argparse.'''
	import argparse
	groups = {}
	for number, group in enumerate(getattr(parser, '_mutually_exclusive_groups', ())):
		for action in group._group_actions:
			groups[id(action)] = str(number)
	options = []
	for action in parser._actions:
		if not action.option_strings:
			continue
		nargs = '1' if action.nargs is None else str(action.nargs)
		repeat = isinstance(action, (argparse._AppendAction, argparse._AppendConstAction, argparse._CountAction))
		default = action.default
		if isinstance(default, bool) or not isinstance(default, (int, float, str)):
			default = ''
		options.append(OptionSpec(action.dest, action.option_strings, nargs, repeat,
			groups.get(id(action), ''), _one_line(default), _one_line((action.help or '').replace('%%', '%'))))
	return ParserSpec(options)

def flag_settings(parser):
	'''
	What the flags of an argparse parser do (index builder side): ({long string: the value it
	sets}, {dest: its default}). The defaults follow the mssh config the parser was made with.
	'''
	import argparse
	sets = {}
	defaults = {}
	for action in parser._actions:
		if action.option_strings and isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
			sets[OptionSpec(action.dest, action.option_strings).long] = bool(action.const)
			defaults[action.dest] = bool(parser.get_default(action.dest))
	return sets, defaults

def _flag_rows(sets, defaults):
	'''flag_settings as index config rows.'''
	return [['flag_sets'] + ['{}={}'.format(string, int(value)) for string, value in sorted(sets.items())],
		['flag_defaults'] + ['{}={}'.format(dest, int(value)) for dest, value in sorted(defaults.items())]]

def _states_the_default(spec, sets, defaults):
	'''The option features that say no more than the mssh config does: mssh writes these flags into each line of its history.'''
	return frozenset('o:' + string for string, value in sets.items() if string in spec.by_string and defaults.get(spec.by_string[string].dest) == value)

def _flag_values(fields):
	'''The 'name=0|1' fields of an index config row as name -> bool.'''
	values = {}
	for field in fields:
		name, sep, value = field.rpartition('=')
		if sep and value in ('0', '1'):
			values[name] = value == '1'
	return values

def _name_end(text):
	'''Where the name in a word ends: at its first "=" or whitespace (mssh's _cut_short_option: a space or a tab ends it).'''
	for index, char in enumerate(text):
		if char == '=' or char.isspace():
			return index
	return len(text)

def _argparse_number(text):
	'''Whether a word starting with "-" is a number as argparse reads a negative number before Python 3.14: '-2', '-1.5', '-.5'.'''
	whole, dot, fraction = text[1:].partition('.')
	return whole.isdecimal() if not dot else (whole == '' or whole.isdecimal()) and fraction.isdecimal()

def _negative_number(text):
	'''Whether argparse takes a word for a negative number: -5, -1.5 (from Python 3.14: any -<digit> or -.<digit> start).'''
	if text[:1] != '-':
		return False
	rest = text[1:]
	if sys.version_info >= (3, 14):
		return rest[:1].isdecimal() or (rest[:1] == '.' and rest[1:2].isdecimal())
	return _argparse_number(text)

def _dash_led(part):
	'''Whether a word or part starts with "-" and holds more (no lone "-", which no option can be).'''
	return len(part) > 1 and part[0] == '-'

def options_in_one_word(text, spec=None):
	'''
	Whether a word holding whitespace reads, by its shape alone, as mssh's options and more in one word: after any whitespace in
	front it starts with "-", holds more parts, and has whitespace in front or a later part that starts with "-" ('-u root -p
	hunter2', ' -p hunter2', '-q=x -p x', '-uroot -phunter2'; also with whitespace in front a lone "-" first and more parts,
	' - -p hunter2', ' - x'); and, with spec, where the word stands in no option's value place (its callers pass none there, where
	mssh takes the word whole as that option's value), one whose first part is one-dash options of mssh's still wanting a value,
	then more ('-ww 80', '-t 5', '-u root', '-qu root', '-u - hunter2'), or whose first part is mssh's options (or a "--" name cut
	short to one option's) and a later part a lone "-" ('-u -', '-q -', '--json -', '--user -': since 0.38). Nothing past the first
	part is read, and no value is read out of the word: mssh
	stops at most of these (options quoted together, whitespace in front) and runs others ('-m -2' is -m=-2, '-ww 80' -ww=80: its
	_value_in_one_word, which the engine does not copy; '--partial --progress' a command word), so the engine learns from none, and
	its mark names nothing and claims no stop. Every word with whitespace that mssh stops at as options quoted together or for
	whitespace in front is one (with spec): a test holds the two to that.
	'''
	parts = text.split()
	if len(parts) > 1 and (dash_after_whitespace(text) or (_dash_led(parts[0]) and any(_dash_led(part) for part in parts[1:]))):
		return True
	if spec is None or len(parts) < 2 or not _dash_led(parts[0]):
		return False
	verdict, readings = read_option_word(parts[0], spec)
	if '-' in parts[1:]:
		# options quoted together to mssh, as a "--" name cut short to one option's is ('--user -')
		return verdict == 'options' or (parts[0][1] == '-' and spec.cut_short(parts[0]) is not None)
	# a "--" name with a value after whitespace is a word to mssh ('--timeout 5' among the command's words runs as typed)
	return verdict == 'options' and parts[0][1] != '-' and readings[-1][1] is None and readings[-1][0].nargs != '0'

def dash_after_whitespace(text):
	'''
	Whether a word has whitespace in front of a part that starts with "-" (' -pv', ' -u root'), or in front of a lone "-" with more parts
	after it (' - -p hunter2', ' - x'): a script's "$OPTS" or "$FLAGS" built from empty (mssh's _dash_after_whitespace).
	'''
	parts = text.split()
	return text[:1].isspace() and bool(parts) and (_dash_led(parts[0]) or (parts[0] == '-' and len(parts) > 1))

def hosts_word_holds_options(text):
	'''
	Whether a hosts word, split as mssh splits hosts (split_hosts: whitespace and , ; | / &), holds more than itself and a part that
	starts with "-" ('web1 -p hunter2', 'web1,-p hunter2', 'web1,-phunter2', ' -pv'): no host does, and mssh stops there.
	'''
	parts = split_hosts(text)
	return parts != [text] and any(_dash_led(part) for part in parts)

# the warnings' texts for a word told by its shape alone (options_in_one_word, hosts_word_holds_options, dash_after_whitespace in
# an option's value place): they name nothing typed and claim no stop, as the shape also takes words mssh runs ('-m -2')
ONE_WORD_MARK = "options and more in one word: mssh's options and their values go one per word, with no whitespace in front"
HOSTS_WORD_MARK = "a hosts word holding a part that starts with -: mssh's options and their values go one per word, not in the hosts word"
VALUE_MARK = "whitespace in front of a - in an option's value: mssh's options and their values go one per word, with no whitespace in front"

def read_option_word(text, spec):
	'''
	How mssh's argument parsing reads one word that starts with "-" (its _read_word, the same on every Python).

	A word names an option in full, as "name=value", or as a short option with its value attached
	("-uroot", "-qu=root") or followed by more short flags ("-aux" is -a -u x); mssh takes no
	abbreviations, and stops at a word that also starts a longer name ("-pr": -p r, or -pre). A word
	holding a space that names no option is a positional ('-l y'), unless it starts with a name of
	mssh's password options ('--pass hunter2': ParserSpec._password_spelling), where mssh stops. A word holding whitespace is read as
	options up to the first one that takes a value, which takes the rest of the word ('-quroot hunter2' is -q, then -u with the value
	'root hunter2'): a word of mssh's options and more in one word is told by its shape alone (options_in_one_word), and a word with
	whitespace in front is a positional here.

	Returns:
		tuple: (verdict, readings). verdict: 'positional'; 'options' (readings: (OptionSpec, the value
			attached or None, where the option's name ends in the word) in order); 'unknown' (no such
			option: mssh stops with an error; on Python 3.6 it passes the word on to the commands, except in an
			option's value place and a password option's name cut short, ParserSpec._password_spelling, where it
			stops there too; a word holding a space that starts with such a name stops on every Python);
			'error' (mssh stops with an error: a word that also starts a longer name, a flag given a
			value, short flags up to a letter that names no option, a word holding whitespace that goes on after a password option's
			whole name with no "=": '--passwordhunter2 more', _glued_password_name)
	'''
	strings = spec.by_string
	if len(text) < 2 or text[0] != '-':
		return 'positional', []
	name, sep, value = text.partition('=')
	value = value if sep else None
	double = text[1] == '-'
	if text in strings:
		return 'options', [(strings[text], None, len(text))]
	if sep and name in strings:
		return _read_attached(spec, name, value, len(name), True)
	# argparse's _get_option_tuples: a short option with the rest of the word attached, and every option
	# the word (up to "=") abbreviates; abbreviations count only next to the short option's reading
	# ("-pr" is "-p r" or "-pre", ambiguous)
	short = not double and text[:2] in strings
	# the options a name abbreviates (the two-character word itself is a short option, not one of them)
	longer = [string for string in strings if string.startswith(name) and string != text[:2]] if short else []
	if not double and sep and longer:
		# "-pr=x" (-p r=x, or -pre): argparse reads it by Python, so mssh stops at it on every Python (since 6.64)
		return 'error', []
	if short + len(longer) > 1:
		return 'error', []
	if short:
		return _read_attached(spec, text[:2], text[2:], 2, False)
	if longer:
		return _read_attached(spec, longer[0], value, len(name), bool(sep))
	if _negative_number(text) and not any(_negative_number(string) for string in strings):
		return 'positional', []
	if text.split() != [text] and _glued_password_name(text, spec):
		# a password option's whole name with text glued to it, in a word holding whitespace ('--passwordhunter2 more'): mssh stops
		# on every Python (since 6.72)
		return 'error', []
	if ' ' in text and spec._password_spelling(text) is None:
		return 'positional', []
	return 'unknown', []

def _glued_password_name(text, spec):
	'''
	The whole "--" names of mssh's password options that a word goes on after with no "=" ('--password$PW', '--passwordhunter2
	more'), its name ending at its first "=" or whitespace: [] for none (mssh's _glued_password_name).
	'''
	if text[:2] != '--':
		return []
	name = text[:_name_end(text)]
	return [string for option in spec._passwords for string in option.strings if string.startswith('--') and name.startswith(string)
		and name[len(string):]]

def _read_attached(spec, string, attached, end, with_sign):
	'''
	argparse's consume_optional for read_option_word: string is the option string the word matched,
	attached the text after it (with_sign: after "="), end where the name ends in the word. A short flag
	with text after it reads the next letter as another short option.
	'''
	strings = spec.by_string
	option = strings[string]
	readings = []
	while True:
		if attached is None or option.nargs != '0':
			readings.append((option, attached, end))
			return 'options', readings
		# a flag with text after it
		if string[1] == '-' or attached == '' or attached[0] == '-':
			# "--json=x", "-a-b" and "-q=" stop mssh with an error (older Pythons crash on "-q=")
			return 'error', []
		if with_sign:
			# "-q=j": a flag given a value (-q -j on older Pythons), where mssh stops on every Python (since 6.64)
			return 'error', []
		readings.append((option, None, end))
		string = '-' + attached[0]
		option = strings.get(string)
		if option is None:
			# short flags up to a letter that names no option ("-q x", "-hl"): mssh stops on every Python, before
			# argparse acts on any word (its _read_word)
			return 'error', []
		end += 1
		attached = attached[1:] or None
		if attached is not None and attached[0] == '=':
			if option.nargs == '0':
				return 'error', []
			attached = attached[1:]

#%% ------------ Context ----------------
ROLE_OPTION = 'option'
ROLE_VALUE = 'value'
ROLE_HOSTS = 'hosts'
ROLE_COMMAND = 'command'
ROLE_SEPARATOR = 'separator'
ROLE_REDIRECTION = 'redirection'

class Roles(list):
	'''
	(role, OptionSpec or None) for each word of an mssh command line. end: how many words stand in front of those among which mssh reads no option of its
	own: up to the first "--", that one too, or up to a remote command typed without quotes (assign_roles); all where there is neither.
	'''
	__slots__ = ('end',)

# options that, in front of them, make the words behind the hosts paths, ipmitool's or --completion's (multiSSH3._NO_REMOTE_COMMAND)
_COPY_OPTIONS = frozenset(('file', 'file_sync', 'gather_mode'))
_NO_REMOTE_COMMAND = _COPY_OPTIONS | {'ipmi', 'completion'}

def _in_quotes(word):
	'''Whether a word was typed in quotes and holds more than a program's name, as far as mssh can see: multiSSH3._in_quotes, which a test holds this to.'''
	return len(word.split()) > 1 or not {'|', '&', ';', '<', '>', '(', ')'}.isdisjoint(word)

def assign_roles(words, spec, current=None, rule=False):
	'''
	The role mssh gives each word of its command line (program name excluded), as up to 6.91: its options count anywhere in front of a "--". rule: as
	multiSSH3._own_words has it, mssh's options stand in front of the remote command: from the first word of a command typed without quotes on, each word is
	the command's, as behind a "--". Which of the two holds for a line that is typed: line_roles.

	words[current] is the word being completed: a dash starting it means an option name,
	except after unquoted command words, where it belongs to the remote command. Short options written together in front of the
	command's first word (_command_start) do not start the command here: a dash word typed next is an option name, as without them, and
	any other word starts the command.

	The first "--" ends the options, as in argparse (Python 3.12+; 3.6's parse_known_args too):
	every later word is a positional, the hosts when none came before it, then command words,
	dash words and another "--" included.

	A redirection word (_redirection: 2>/dev/null, >out.txt, &>log) and, where it ends in its operator (2>, >), the word after it,
	its target, are ROLE_REDIRECTION wherever they stand: the shell takes them out before mssh gets its words, so they take no
	role and the words around them keep theirs (`mssh -p 2>/dev/null hunter2 web1 uptime`: hunter2 is the password).

	Returns:
		Roles
	'''
	roles = Roles()
	roles.end = len(words)
	own = False          # whether every word on is the command's by the rule
	pending = None
	have_hosts = False
	after_separator = False
	command_seen = False
	commands_quoted = True
	target = False       # whether the word is the target of a redirection that ended in its operator
	for index, token in enumerate(words):
		text = token.text
		is_current = index == current
		raw = token.raw
		# (every redirection holds a "<" or ">": most words are read without a call, as every word of the shell's history is read here)
		taken = 0 if target or ('>' not in raw and '<' not in raw) else _redirection(raw)
		if target or taken:
			roles.append((ROLE_REDIRECTION, None))
			target = taken == 2
			continue
		# a dash word: one that starts with "-" and holds more (no lone "-"), or the word being typed that starts with "-"
		dashed = text[:1] == '-' and (is_current or len(text) > 1)
		if pending is not None:
			option = pending
			pending = None
			# the word after a password option is its password, whatever it looks like: argparse stops
			# at "-p -secret", but the shell's history keeps the line, and a password is never another word.
			# mssh takes the word after -ea and -ia as their value (PASSED_ON_DESTS). argparse takes a dash
			# word as the value when it holds a space and names no option (-u "-o x"); mssh's -11 makes it
			# read negative numbers as options
			# (a word being typed in an open quote will hold more: "-I lanplus")
			passed_on = option.dest in PASSED_ON_DESTS and (takes_passed_on_value(option.dest, text, spec) or (is_current and token.open_quote))
			if not dashed or option.dest in PASSWORD_DESTS or passed_on or (' ' in text and not spec.names_option(text)):
				roles.append((ROLE_VALUE, option))
				continue
		if own:
			roles.append((ROLE_COMMAND, None))
			continue
		if text == '--' and not is_current and not after_separator:
			roles.append((ROLE_SEPARATOR, None))
			roles.end = index + 1
			after_separator = True
			continue
		if rule and have_hosts and not after_separator and (not dashed or not is_current and read_option_word(text, spec)[0] == 'positional'):
			# the command's first word, which alone says whether the command stands in quotes: the first that is not empty ("$SUDO" 'df -h' -q)
			rule = False
			if not _in_quotes(next((word.text for word in words[index:] if word.text.strip(' \t\r\n\'"')), text)) and _NO_REMOTE_COMMAND.isdisjoint(spec.given | _given_dests(words[:index], roles, spec, None)):
				own = True
				roles.end = index
				roles.append((ROLE_COMMAND, None))
				continue
		if dashed and not after_separator:
			if is_current and command_seen and not commands_quoted:
				roles.append((ROLE_COMMAND, None))
				continue
			option, attached = spec.lookup(text)
			if option is None and not is_current:
				# short options written together, the last one taking its value as the next word ('-qu root'): that word is its value,
				# as mssh's reading of the word has it (read_option_word); the cluster itself names no one option here
				cluster = read_option_word(text, spec)[1]
				if cluster and cluster[-1][1] is None and cluster[-1][0].nargs != '0':
					roles.append((ROLE_OPTION, None))
					pending = cluster[-1][0]
					continue
				# argparse gives unknown options to the commands
				roles.append((ROLE_COMMAND, None))
				# (a cluster that _command_start skips sets no command_seen: `mssh web1 -qj -q` is mssh's option -q, as the same line
				# with a command after it is read, and TAB offers no command word there, such as a command's `--password=hunter2` that
				# other lines hold)
				if have_hosts and (command_seen or not cluster or not _EXPANDED.isdisjoint(raw)):
					command_seen = True
					commands_quoted = False
				continue
			roles.append((ROLE_OPTION, option))
			if option is not None and attached is None and option.nargs != '0':
				pending = option
			continue
		if not have_hosts:
			have_hosts = True
			roles.append((ROLE_HOSTS, None))
		else:
			command_seen = True
			commands_quoted = commands_quoted and token.quoted
			roles.append((ROLE_COMMAND, None))
	return roles

# one host of a hosts argument, what stands between two separators (whitespace and , ; | / &), mssh's own text (multiSSH3._HOST_WORD, which
# says more): a network and the list in a range's [] stay whole
HOST_WORD = (r'(?:[^\s,;|/&]*@)?(?:\d+(?:\.\d+){3}/(?:\d\d?|(?:0|22[4-9]|2[34]\d|25[0-5])(?:\.\d+){1,3})'
	r'|[\da-fA-F]*:[\da-fA-F]*:[\da-fA-F:.]*/\d{1,3})(?![^\s,;|/&])'
	r'|(?=[^\s,;|/&])[^\s,;|/&\[]*(?:\[(?:\w[\w-]*(?:, *\w[\w-]*)+\])?[^\s,;|/&\[]*)*')
_HOST_WORD_RE = None

def _host_word():
	'''HOST_WORD's pattern, compiled at the first use.'''
	global _HOST_WORD_RE
	if _HOST_WORD_RE is None:
		import re
		_HOST_WORD_RE = re.compile(HOST_WORD)
	return _HOST_WORD_RE

def split_hosts(text):
	'''Split a hosts argument into host words, as mssh does.'''
	return _host_word().findall(text)

def _last_host_start(text):
	'''
	(cut, start) for the last host of a hosts text, as split_hosts splits: where its word starts (the text's end behind a
	separator, where a new one starts) and where its name does (after "user@"). A text that goes on to be one host is one:
	10.0.0.0/ of a network, node[1, of a list in [].
	'''
	cut = len(text)
	for whole in (text + '0' if text[-1:] == '/' else text, text + '0]'):
		for found in _host_word().finditer(whole):
			if found.end() == len(whole):
				cut = min(cut, found.start())
	return cut, text.rfind('@', cut) + 1 or cut

def words_as_typed(command):
	'''
	The words of a remote command with their quotes and escapes: each as it is typed among the
	unquoted command words of an mssh line, which mssh joins as they are into the remote command.
	'''
	return [token.raw for token in lex(command)]

def command_features(command):
	'''Features of one remote command: the command, its program and program plus first argument (words as typed).'''
	command = command.strip()
	if not command:
		return []
	words = words_as_typed(command)
	features = ['c:' + command]
	if words:
		features.append('p:' + words[0])
		if len(words) > 1 and words[1] not in ('|', '||', '&&', ';'):
			features.append('s:' + words[0] + ' ' + words[1])
	return features

def _mode(dests):
	dests = set(dests)
	# (mssh copies no files to a BMC: a copy, with -f or -fs, goes over ssh whatever -M says. -G with neither is no copy: with -M, mssh stops there,
	# or runs the line's command by ipmitool)
	if 'ipmi' in dests and not dests & {'file', 'file_sync'}:
		return 'ipmi'
	if 'gather_mode' in dests:
		return 'gather'
	if 'file_sync' in dests:
		return 'sync'
	if 'file' in dests:
		return 'push'
	return 'plain'

PATH_MODES = ('push', 'sync', 'gather')

def make_features(options, hosts, commands):
	'''
	The features of an invocation, used to find similar ones in history.

	Args:
		options (list): (OptionSpec, value or None) pairs; password values are never included
		hosts (str): The hosts argument as typed
		commands (list): Command strings

	Returns:
		list: Sorted feature strings, "<kind>:<text>"
	'''
	features = set()
	mode = _mode(option.dest for option, _ in options)
	for option, value in options:
		if option.dest in PASSWORD_DESTS:
			continue
		features.add('o:' + option.long)
		if value:
			features.add('v:{}={}'.format(option.dest, value))
	if hosts:
		features.add('h:' + hosts)
		for word in split_hosts(hosts):
			user, _, host = word.rpartition('@')
			if host:
				features.add('t:' + host)
			if user:
				features.add('v:username=' + user)
	if mode not in PATH_MODES:
		# (mssh's history keeps several commands apart with a ; behind each one-word command but the last: 'uptime;' 'df -h')
		commands = [command[:-1] if command[-1:] == ';' and not _in_quotes(command[:-1]) else command for command in commands[:-1]] + list(commands[-1:])
	# (not from a copy with -M: up to 6.90 mssh ran its words by ipmitool, so an older line of the history may hold no path there)
	for command in commands if mode not in PATH_MODES or 'o:--ipmi' not in features else ():
		if mode in PATH_MODES:
			# with -f / -fs / -G the commands are paths
			if command.strip():
				features.add('f:' + command.strip())
		else:
			features.update(command_features(command))
	features.add('m:' + mode)
	return sorted(feature for feature in features if '\0' not in feature and '\n' not in feature)

def _one_command(texts):
	'''
	The words behind the hosts as the one remote command that mssh makes of them where one of them starts with a "-" and the first is not in quotes
	(multiSSH3._one_command: joined with blanks, one with a blank in it and an empty one quoted again), or None: such a command is not told here.
	'''
	if len(texts) < 2 or _in_quotes(texts[0]) or not any(map(_dash_led, texts)):
		return None
	# (words in front that are empty or blank stay unquoted)
	start = next((at for at, text in enumerate(texts) if text.strip()), 0) or 1
	return ' '.join(texts[:start] + [_requoted(text) for text in texts[start:]])

def _requoted(text):
	'''A word of such a command as the remote shell gets it.'''
	if text.split() == [text] or text.split() == [text.lstrip()] and _dash_led(text.lstrip()):
		return text
	import shlex
	return shlex.quote(text)

def _join_commands(commands):
	'''Commands from command words: one of them all where mssh makes one (_one_command), else quoted words are commands, runs of unquoted words are one command.'''
	one = _one_command([text for text, _ in commands])
	if one is not None:
		return [one]
	joined = []
	run = []
	for text, quoted in commands:
		if quoted:
			if run:
				joined.append(' '.join(run))
				run = []
			joined.append(text)
		else:
			run.append(text)
	if run:
		joined.append(' '.join(run))
	return joined

def _attached(text, option):
	'''The value attached to an option word: -x=value, --long=value or -xVALUE (None if there is none).'''
	if text in option.strings or option.nargs == '0':
		return None
	if '=' in text:
		return text.partition('=')[2]
	if not text.startswith('--') and len(text) > 2:
		return text[2:]
	return None

def _command_start(words, roles, spec):
	'''
	Where the remote command's words start among an mssh's words: at the first command word after the hosts word that is not short
	options written together which mssh reads as its own (read_option_word, the same on every Python: -qj, -quroot, -qu=root, -qt5),
	or len(words). Such a word in front of the command's first word is no word of it for what TAB learns (_collect) and for the typed
	text (parse_context), which read it here, so they agree: `mssh web1 -qj uptime` runs `uptime`. After the command's first word such
	a word stays a word of the command (`mssh web1 rpm -qa`: TAB completes rpm's own flags), and so it does after the "--", which ends
	mssh's options (`mssh web1 -- -qj uptime` runs `-qj uptime`), and where the shell may expand it (_EXPANDED: `-qu=$X` may be more
	than one word). No role changes here: assign_roles gives a dash word typed right after such options an option's role (see there).
	'''
	placed = after = False
	for index, (token, (role, _)) in enumerate(zip(words, roles)):
		placed = placed or role == ROLE_HOSTS
		after = after or role == ROLE_SEPARATOR
		if placed and role == ROLE_COMMAND and (after or not (_dash_led(token.text) and _EXPANDED.isdisjoint(token.raw)
				and read_option_word(token.text, spec)[0] == 'options')):
			return index
	return len(words)

def _collect(words, roles, spec, skip=()):
	'''
	The options (with values), hosts and command words of a line, leaving out the words in skip. A command word before the hosts word (short
	options written together, `-qj`, which mssh reads as its options and assign_roles leaves a command's role) is no word of the remote
	command (`mssh -qj web1 uptime` gives the command `uptime`), and nor is such a word after the hosts word in front of the command's
	first word (_command_start: `mssh web1 -qj uptime`).
	'''
	options = []
	hosts = ''
	commands = []
	start = None         # where the remote command's words start (_command_start): asked once, at the first dash word among them
	for index, (token, (role, option)) in enumerate(zip(words, roles)):
		if index in skip:
			continue
		text = token.text
		if role == ROLE_OPTION and option is not None:
			options.append([option, _attached(text, option)])
		elif role == ROLE_VALUE:
			if options and options[-1][0] is option and options[-1][1] is None:
				options[-1][1] = text
			else:
				options.append([option, text])
		elif role == ROLE_HOSTS:
			hosts = text
		elif role == ROLE_COMMAND:
			# the remote command's words start where _command_start says: not before the hosts word, and not at short options written
			# together in front of the command's first word, which mssh reads as its own. A word that starts with no "-" is after the hosts
			# word (the first one is the hosts word), so it is the command's
			dashed = text[:1] == '-'
			if dashed and start is None:
				start = _command_start(words, roles, spec)
			if not dashed or index >= start:
				commands.append((text, token.quoted))
	return [(option, value) for option, value in options], hosts, commands

#%% ------------ One on one ----------------
def _one_host(name):
	return 1

def _names_several_hosts(hosts, alias_size, user=''):
	'''
	Whether a run on a hosts argument makes more than one login: it is a list, a range or a network, an alias of more (alias_size: a name -> how
	many hosts it stands for) or what the shell expands, or user, -u's value, names several users, each of which mssh logs in as to each host
	written with none of its own.
	'''
	words = set(split_hosts(hosts))
	users = bool(_EXPANSION_CHARS.intersection(user)) or _range_size(user) != 1
	return len(words) > 1 or any(_EXPANSION_CHARS.intersection(word) or '/' in word or _range_size(word) != 1
		or _ipv4_range(word.rpartition('@')[2]) or alias_size(word.rpartition('@')[2]) > 1 or users and '@' not in word for word in words)

def each_apart(words, roles, spec, default=False, alias_size=_one_host, hosts=None):
	'''
	Whether mssh takes each command word of a line, typed one by one, for the command of one host, and not all of them for one command: one on
	one (-11, or default, the config's) on a line that makes several logins (multiSSH3.run_command_on_hosts), where no word of the command starts with a
	"-" (multiSSH3._is_one_command). hosts: the hosts argument, else the line's.
	'''
	if not (default or any(option.dest == 'oneonone' for option in _flags_given(words, roles, spec))):
		return False
	if any(role == ROLE_COMMAND and _dash_led(token.text) and (index >= roles.end or not _may_be_msshs(token.text, spec))
			for index, (token, (role, _)) in enumerate(zip(words, roles))):
		# (a word of the command that starts with a "-": then they are one command)
		return False
	if hosts is None:
		hosts = next((token.text for token, (role, _) in zip(words, roles) if role == ROLE_HOSTS), '')
	users = [token.text if role == ROLE_VALUE else spec.lookup(token.text)[1] for token, (role, option) in zip(words, roles)
		if option is not None and option.dest == 'username']
	return _names_several_hosts(hosts, alias_size, next((user for user in reversed(users) if user), ''))

def line_features(words, spec, apart=None):
	'''
	Features of a complete mssh command line (program name excluded), as the shell's history holds it: none where the hosts word is not
	known (_hosts_word_known), where a quote is left open (the first line of an entry of several lines), or where a word holds options
	quoted together (options_in_one_word, the value of -ea and -ia apart), before the hosts word or after it: mssh stops there, and a part
	of such a word, or of the open text, may be a password (`web1 '-ia -P SECRET'`, `web1 'export PGPASSWORD=SECRET; psql -c "`).
	Of a line where a word of an unquoted command is mssh's option up to 6.91 and may be the command's now (tail -f FILE, uptime -q), what stands in front of
	the command alone: which of the two mssh took it for only mssh can say (line_roles), and it is not asked for a line of the history: 1,000 of them, at each
	key, would take it half a second. mssh's own history has the run as it was.
	apart(words, roles): each_apart with what the caller knows of the config and the aliases.
	'''
	roles = assign_roles(words, spec)
	if (words and words[-1].open_quote or not _hosts_word_known(words, roles, spec)
			or any(options_in_one_word(token.text, None if role == ROLE_VALUE else spec) and (option is None or option.dest not in PASSED_ON_DESTS)
				for token, (role, option) in zip(words, roles))):
		return []
	rule = assign_roles(words, spec, None, True)
	if rule != roles:
		words = words[:rule.end]
		roles = assign_roles(words, spec)
	options, hosts, commands = _collect(words, roles, spec)
	texts = [text for text, _ in commands]
	# a copy's words are paths, each one its own. Else they are learned as mssh runs them, however they were quoted here: one on one with several
	# logins each a command of its own, else one command of them all. Where a word holds a blank mssh runs each word as a command too (but
	# _one_command); the unquoted words beside it are still learned as one
	if _mode(option.dest for option, _ in options) in PATH_MODES:
		# (not where the copy's option stands behind a word of the command, rm -f A B, which mssh reads as a copy: they were meant for one)
		first = next((number for number, (role, _) in enumerate(roles) if role == ROLE_COMMAND and not _dash_led(words[number].text)), len(roles))
		if _mode(option.dest for _, option in roles[:first] if option is not None) not in PATH_MODES:
			texts = []
	elif not (apart(words, roles) if apart else each_apart(words, roles, spec)):
		texts = _join_commands(commands) if _one_command(texts) or any(len(text.split()) > 1 for text in texts) else [' '.join(texts)]
	return make_features(options, hosts, texts)

def _hosts_word_known(words, roles, spec):
	'''
	Whether the word the roles take for the hosts is the one mssh takes: it runs each word before it, its own options, each with the value
	it needs. Where it stops, the word may be a password (`mssh --passwd SECRET web1`, `mssh -ia -P SECRET web1`), and so may a part of
	a word of options and more quoted together ('-ia -P SECRET') or of a hosts word with a part that starts with "-" ('web1,-PSECRET').
	With no hosts word, mssh stops too where the last option still wants its value (`mssh -ia SECRET -t`).
	'''
	owed = False
	for token, (role, option) in zip(words, roles):
		text = token.text
		if owed and role != ROLE_VALUE:
			return False
		if role == ROLE_HOSTS:
			return not hosts_word_holds_options(text)
		if _dash_led(text.lstrip()) and text.split() != [text] and (option is None or option.dest not in PASSED_ON_DESTS):
			return False
		owed = False
		if role in (ROLE_OPTION, ROLE_COMMAND):
			verdict, readings = read_option_word(text, spec)
			if verdict != 'options':
				return False
			owed = readings[-1][1] is None and readings[-1][0].nargs in ('1', '+')
	return not owed

SLOT_OPTION = 'option'
SLOT_VALUE = 'value'
SLOT_HOSTS = 'hosts'
SLOT_COMMAND = 'command'

def _given_dests(words, roles, spec, current):
	'''
	The dests of the options a typed mssh line gives, but for the word being typed (words[current]): those of short options written together
	(-Gf, -qG; -Gp, of which assign_roles gives the password's alone), too, wherever mssh reads its options (Roles.end).
	'''
	dests = set()
	for index, (token, (role, option)) in enumerate(zip(words[:roles.end], roles)):
		if index == current:
			continue
		if option is not None:
			dests.add(option.dest)
		if role in (ROLE_OPTION, ROLE_COMMAND):
			dests.update(reading[0].dest for reading in read_option_word(token.text, spec)[1])
	return dests

def _flags_given(words, roles, spec):
	'''
	The flags a typed mssh line gives, in order: each word's own, or those written together in it (-qa, -Mq), a word to which assign_roles
	gives no one option. Where mssh reads its options (Roles.end).
	'''
	for token, (role, _) in zip(words[:roles.end], roles):
		if role in (ROLE_OPTION, ROLE_COMMAND):
			for option, _, _ in read_option_word(token.text, spec)[1]:
				if option.nargs == '0':
					yield option

def _mssh_says(name, typed, spec):
	'''
	What a function of multiSSH3 says of the texts of a typed line's words (name: _as_up_to_6_91, _refused_line_note): a text, or None. It is asked once for
	one line. '' where mssh cannot be asked: the line is then read as up to 6.91. None where mssh has no such function: every line is read by the rule then.
	'''
	typed = tuple(typed)
	if any('**' in text for text in typed):
		# (to answer, mssh looks for the files that such a word matches, in every folder below: for seconds, or for good, and the line editor asks at each key)
		return ''
	if (name, typed) not in spec.said:
		try:
			mssh = _import_mssh()
			ask = getattr(mssh, name, None)
			spec.said[name, typed] = ask(list(typed), mssh.get_parser()._option_string_actions) if ask is not None else None
		except (Exception, SystemExit) as e:
			_debug(lambda: 'mssh was not asked how it reads the line: {!r}'.format(e))
			spec.said[name, typed] = ''
	return spec.said[name, typed]

def _may_be_msshs(text, spec):
	'''
	Whether mssh up to 6.91 may have taken a word behind the first word of an unquoted command for its own: its options, also written together or, a one-dash
	one, with its value in one word ('-dt 5'), and a "--".
	'''
	return text == '--' or read_option_word(text, spec)[0] == 'options' or (text[:1] == '-' and text[1:2] != '-'
		and read_option_word(text.split()[0], spec)[0] == 'options')

def _for_mssh_to_say(behind, rule, spec):
	'''
	Whether mssh alone can say whose the words of a line are: where a word of an unquoted command may be an option of mssh's (behind: the texts from where the
	rule starts the command on; rule: the Roles by the rule of assign_roles). Not behind a "--".
	'''
	return (ROLE_SEPARATOR, None) not in rule[:rule.end] and any(_may_be_msshs(text, spec) for text in behind)

def _as_mssh_gets(token):
	'''A word of a typed line as mssh gets it: the shell puts this machine's home in the place of a "~" in front. What else it makes of a word is not known.'''
	return os.path.expanduser(token.text) if token.raw[:1] == '~' else token.text

def _wants_a_number(option):
	return option.default.replace('.', '', 1).isdigit()

def _whole_value(option, typed='', program=''):
	'''
	A value that mssh takes for option, in the place of one that is still typed: with the part typed so far it may stop (-r +, a path that is not there yet)
	and give the line to the command, which the whole value then changes. The part typed itself, where it cannot become what the option wants: a number
	(ls -t /srv), an encoding, which holds no "/" (test -e /srv).

	program: the command's first word. Whether a -f behind a program's path copies it goes by the file's name (multiSSH3._is_no_copy: /usr/bin/tool -f
	build/tool is a copy), so where a file of the program's name is here and goes on from the text typed, mssh is asked about that one.
	'''
	if option.dest == 'file' and '/' in program:
		same = typed[:_path_start(typed)] + os.path.basename(program)
		if same.startswith(typed) and os.path.lexists(os.path.expanduser(same)):
			return same
	never = typed.strip('+-.0123456789') if _wants_a_number(option) else option.dest == 'encoding' and '/' in typed
	return typed if never else option.default or ('/' if option.dest in PATH_DESTS else '1')

def _holds_password_option(text, spec):
	'''
	Whether a dash word is written as an option of mssh's that takes a password (-p, -pX, -qp, --password=X, --passwordX), or has a part so written,
	quoted together with others ('-u root -p X'), also with whitespace in front.
	'''
	for part in text.split() if _dash_led(text.lstrip()) else ():
		if part[:1] == '-':
			option = spec.lookup(part)[0]
			if option is not None and option.dest in PASSWORD_DESTS or _glued_password_name(part, spec):
				return True
	return False

# what mssh is told where only the shell can name the command's first word: a program by its folder that is not here (a lone -fs behind one that is here is
# mssh's: multiSSH3._is_no_copy)
_UNNAMED = '/bin/mssh-unnamed-program'

def _program_text(token, text):
	'''
	The command's first word as mssh is asked about it (text: as mssh gets it, but for what the shell makes of it): the plain path that exported variables make of
	it, the word itself where the shell makes nothing else of it (a lone [ or { too) or it ends in / (no program then), else _UNNAMED.
	'''
	import re
	# (fish writes a substitution as ( ) alone)
	bare = re.sub(r"\\.|'[^']*'", '', token.raw)
	if text.endswith('/') or text in ('[', '{') or _EXPANDED.isdisjoint(bare) and bare[:1] != '(':
		return text
	program = os.path.expandvars(text)
	return program if program[:1] == '/' and _PLAIN.issuperset(program) else _UNNAMED

def line_roles(words, spec, current=None):
	'''
	(the Roles of a typed line's words, None or what mssh says of a line that it runs as up to 6.91). (Until every line is read by the rule of assign_roles.)
	A line whose unquoted command has a word that may be an option of mssh's is run by that rule where mssh up to 6.91 did nothing with it, and else as
	before: mssh itself says which (multiSSH3._as_up_to_6_91). It takes 20 to 40 ms to load, so it is asked at a TAB and for the warnings, not at each key.

	current: at a TAB, the number of the word being typed. mssh is asked once, with the line whole, as it would run: the words behind the cursor too (up to
	what ends the command for the shell), and the word being typed as it stands, "/" where it is empty, or where it is an option's value up to 6.91
	(shutdown -r +) a whole value in its place (_whole_value). The line is read as before where one of the command's words is written as an option of mssh's
	for a password (_holds_password_option): TAB does with a password what it did.
	'''
	import re
	before = assign_roles(words, spec, current)
	rule = assign_roles(words, spec, current, True)
	end = len(words)
	if current is not None:
		if current < rule.end:
			# (the word stands in front of the command)
			return before, None
		# (the line editor and zsh hand over the whole line: what stands behind a | or a ; of the shell's is not mssh's)
		# (the word at the cursor ends the command where the mark is glued to it: /va;)
		end = next((index + (index == current) for index in range(current, end) if '\n' in _outer_view(words[index].raw)[0]), end)
	typed, behind = [], []
	for index, (token, (role, wants)) in enumerate(zip(words[:end], rule)):
		if role == ROLE_REDIRECTION:
			continue
		text = _as_mssh_gets(token)
		if role == ROLE_VALUE and '$' in text and _wants_a_number(wants):
			# (a number that only the shell knows, -t $T: a whole one in its place)
			text = _whole_value(wants)
		elif index < rule.end and '$' in text:
			# (in the option's own word too: --timeout=$T, -t$T)
			option, value = (read_option_word(text, spec)[1] or [(None, None)])[-1][:2]
			if value and '$' in value and _wants_a_number(option):
				text = text[:-len(value)] + _whole_value(option)
		if index == rule.end and index != current:
			# (whether a -f behind a program is mssh's hangs on which program it is: $HOME/bin/tool. One that only the shell can name, $(which tool), counts as a program,
			# so that a file's name goes in as the hosts read it: where the word is a copy's destination after all, $DEST, mssh finds no file of a name with a ; in it,
			# and says so)
			text = _program_text(token, text)
		if index == current:
			read, option = before[current]
			name, sign, value = text.partition('=') if read != ROLE_VALUE else ('', '', text)
			if read != ROLE_VALUE:
				verdict, readings = read_option_word(name, spec)
				option = readings[-1][0] if sign and verdict == 'options' else None
			# (one more word can make a copy a command: prog -f FILE start)
			text = name + sign + _whole_value(option, value, words[rule.end].text) if option is not None else text or '/'
		typed.append(text)
		if index >= rule.end:
			behind.append(text)
	if not _for_mssh_to_say(behind, rule, spec):
		return (rule if current is None else before), None
	if any(len(inner) > len(texts) for _, inner, texts in (_outer_view(token.raw) for token in words[:rule.end])):
		# (a substitution of this shell's still open in front of the command: what is read as the command here is inside it)
		return before, None
	if current is not None and any(_holds_password_option(token.text, spec) for token in words[rule.end:end]):
		return before, None
	said = _mssh_says('_as_up_to_6_91', typed, spec)
	return (rule, None) if said is None else (before, said)

def _remote_path(slot, option, mode, dests):
	'''
	Whether the word being typed is a path on the remote host, in a copy. With -f: the words after the hosts, where the files go. With -G:
	the values of -f and -fs, the files fetched. The words after the hosts are then this machine's, but not with -fs, which takes one
	path for both sides, nor where no -f is given: the -G may be the command's own (mssh web1 ls -G -q /path), which mssh runs on the
	hosts. (In front of the hosts, with no -f to follow, mssh stops at it.)
	'''
	if slot == SLOT_VALUE:
		return 'gather_mode' in dests and option.dest in ('file', 'file_sync')
	return slot == SLOT_COMMAND and (mode == 'push' or mode == 'gather' and ('file' not in dests or 'file_sync' in dests))

class Context(object):
	'''
	What the cursor is completing.

	slot: SLOT_OPTION, SLOT_VALUE, SLOT_HOSTS or SLOT_COMMAND
	option: the OptionSpec whose value is completed (SLOT_VALUE)
	prefix: the dequoted current word up to the cursor; value_start: where the slot's value
		starts in it (after "-x=")
	open_quote / quoted: the quote open at the cursor / whether the current word has quoting
	hosts: the hosts argument (another word); options: (OptionSpec, value) of the other words
	command_words / command_word_index / command_prefix: the remote command words up to the
		cursor, the index of the current one, and the text in front of them inside a quoted word
	whole: whether the current word is a quoted command, which mssh hands on whole (False for a quoted
		argument, which mssh joins with the command words before it)
	once: the current word as typed, where a name with a blank in it that goes on from it is read by this shell alone: mssh quotes it for the hosts; else None
	separated: whether a "--" stands before the word, behind which mssh reads no option of its own
	mode: plain, push, sync, gather or ipmi; features: features of every other slot
	remote: whether the word is a path on the remote host, in a copy (_remote_path)
	files: the OptionSpec of a file option whose value, behind an "=", the word holds where no slot says so: behind short options written
		together (-Gf=PATH), or behind a copy's paths (-G -f a h . --file=PATH), where a dash word keeps the slot of a command's; else None
	fold_start: where in prefix matching in any case may start: the last host, after mssh's last host
		separator (HOST_WORD) and "user@", a path's last part, the command word being completed;
		what comes before is matched as typed
	icase: how the word is matched in any case (a CaseFold: bash's completion-ignore-case), or None
	words / roles / dests: mssh's words, the current one too, with their roles (assign_roles), and the dests of the options the
		other words give (_given_dests): what the question to the host is read from (remote_question)
	apart: in a command, whether each of its words is a command of its own (each_apart)
	'''
	__slots__ = ('slot', 'option', 'prefix', 'value_start', 'open_quote', 'quoted', 'hosts', 'options', 'separated',
		'command_words', 'command_word_index', 'command_prefix', 'whole', 'once', 'mode', 'remote', 'files', 'features', 'fold_start', 'icase',
		'words', 'roles', 'dests', 'apart')

	def __init__(self, **values):
		for name in self.__slots__:
			setattr(self, name, values.get(name))

	@property
	def value(self):
		return self.prefix[self.value_start:]

_PIPELINE_MARKS = ('||', '&&', '|', ';', '$(', '`', '(')
# the marks of one character that a backslash in front of them can escape (a tuple: "in" of an empty string must be False). $( needs no
# entry: \$\( is an escaped ( behind an escaped $, and in \$( the ( is a mark of its own
_ESCAPABLE_MARKS = ('|', ';', '(', '`')
# The closed quotes of a remote command ($'...', '...' and "...", in the group). A backslash and the character it takes are matched too, so
# that a \' opens none, and so is all from a double quote on that holds more of a command than a plain $(...): its quotes nest ("$(ls | grep "a" zz)
_CLOSED_QUOTE = (r'''(?s)(\$'(?:\\.|[^'\\])*'|'[^']*'|"~*")|\\.|"~*(?:\$\(|`).*'''.replace('~', r'''(?:\\.|\$\([^()"'`]*\)|\$(?!\()|[^"\\$`])'''))
# a "&" that sends a command to the background: a blank behind it; no & (the mark &&), backslash, or > or < of a redirection in front
_BACKGROUND = r'(?<![&\\<>])&(?=\s)'

def _segment_start(text, shell=None):
	'''Where the last pipeline segment of a command string starts. text is the dequoted word (the remote command as mssh gets it, with the
	remote shell's own backslashes and quotes still in it). A mark in a quote that is closed is part of a word (grep 'a|b' zz); one in a
	quote still open counts, as the quoted text may be a command for the shell ssh or sh -c starts (ssh n2 'cd /tmp; sha1s).

	For every shell but zsh (and mssh's own editor) a plain search for the last mark, which reads no backslash, as in 6.50: those glues
	complete the engine's words, where a start inside a word works (ssh n2 ls\\|sha1s completes sha1sum), and a mark behind a backslash may
	be a name's (ls zz\\;1) or an operator written for another shell (ssh n2 cd /tmp\\;sha1s): nothing here tells which.

	For zsh, whose glue takes only where the word starts and completes zsh's own words, which read the backslash, a walk that agrees with
	them. A | ; ( or backtick behind a backslash (a run of such pairs is one) stays in a name only inside a word, where TAB writes it (zz;1 as
	zz\\;1): a character that is not a blank in front of the backslash, and a character or the text's end behind the mark. Anywhere else (a
	blank or the text's start in front, or a blank behind) it is read as 6.50 read it, as a mark that starts a command: ssh (also under
	sudo) and watch hand the text to a shell of their own, where a backslash is how an operator is written for it (ssh n2 ls \\| sha1sum,
	ssh n2 cd /tmp\\; sha1sum, echo `echo \\`sha1sum). An escaped & and then a & (cat zz\\&&systemctl rest; also cat zz\\&&&ls, through the
	&& of the last two) ends a command, as 6.50 read it by its search for &&. Any other backslash takes the next character with it.

	For every shell a & with a blank behind it (sleep 9 & tai) ends a command. No other & does: a typed a&b/ or a URL's ?a=1&b=2 is one
	word, as the glue has always read it.'''
	import re   # (no cost of its own: the line's hosts word is split with it too, _host_word)
	text = re.sub(_CLOSED_QUOTE, lambda found: 'x' * len(found.group()) if found.group(1) else found.group(), text)
	background = max([0] + [found.end() for found in re.finditer(_BACKGROUND, text)])
	if shell != 'zsh':
		start = background
		for mark in _PIPELINE_MARKS:
			at = text.rfind(mark)
			if at >= 0 and at + len(mark) > start:
				start = at + len(mark)
		return start
	start = at = 0
	while at < len(text):
		if text[at] == '\\':
			if text.startswith('\\&&', at) and not text.startswith('\\&&&', at):
				at += 3
				start = at
				continue
			end = at
			while text[end:end + 1] == '\\' and text[end + 1:end + 2] in _ESCAPABLE_MARKS:
				end += 2
			if end == at:
				at += 2
			elif at and not text[at - 1].isspace() and (end == len(text) or not text[end].isspace()):
				at = end
			else:
				start = at = end
			continue
		for mark in _PIPELINE_MARKS:
			if text.startswith(mark, at):
				at += len(mark)
				start = at
				break
		else:
			at += 1
	return max(start, background)

def parse_context(before, after, spec, shell=None, apart=None, ask=True):
	'''
	What the cursor completes in an mssh command line, with the rest of the line as features.

	Args:
		before (str): The line up to the cursor, starting with the program name
		after (str): The line after the cursor
		spec (ParserSpec): The mssh options
		shell (str): The shell that asks ('zsh' reads a quoted command's backslashes as zsh does: _segment_start)
		apart: apart(words, roles), whether each command word is a command of its own (each_apart)
		ask (bool): whether mssh may be asked how it reads the line (line_roles); else it is read as up to 6.91

	Returns:
		Context, or None when the cursor is on the program name, or on a redirection or its target (`mssh -p 2> `): the shell's
		word, where mssh offers nothing (no host, no password)
	'''
	cursor = split_at_cursor(before, after, True)
	if not cursor.before:
		return None
	words = cursor.before[1:] + [cursor.current] + cursor.after
	current = len(cursor.before) - 1
	roles, said = line_roles(words, spec, current) if ask else (assign_roles(words, spec, current), '')
	role, option = roles[current]
	if role == ROLE_REDIRECTION:
		return None
	prefix = cursor.prefix
	value_start = 0
	if role == ROLE_OPTION:
		name, sep, _ = prefix.partition('=')
		found = spec.lookup(name)[0] if sep else None
		if found is not None and found.nargs != '0':
			slot, option, value_start = SLOT_VALUE, found, len(name) + 1
		else:
			slot, option = SLOT_OPTION, None
	elif role == ROLE_VALUE:
		slot = SLOT_VALUE
	elif role == ROLE_HOSTS:
		slot = SLOT_HOSTS
	else:
		slot = SLOT_COMMAND
	skip = {current}
	command_words = command_word_index = command_prefix = whole = once = None
	alone = False
	if slot == SLOT_COMMAND:
		# the command words without whitespace the current word continues, all of them where mssh makes them one command; argparse drops a "--" between
		# them up to 6.91 (one on one on several hosts, where each word is the command of its host, it continues none)
		alone = bool(apart and apart(words, roles))
		start = min(_command_start(words, roles, spec), current)
		front = [token.text for token, (role, _) in zip(words[start:current], roles[start:current]) if role == ROLE_COMMAND]
		one = _one_command(front) is not None
		def joins(index):
			if alone:
				return False
			role = roles[index][0]
			# (mssh joins every command word without whitespace, quoted or not: grep 'a' "zz is one command, and zz a would be
			# two words of it)
			# (a redirection and its target, which the shell takes out, are between them: `systemctl 2>/dev/null res` is `systemctl res`)
			# (nor does one command take in a quoted word that holds a password option of mssh's: it goes to no completion function, as up to 6.91)
			return role in (ROLE_SEPARATOR, ROLE_REDIRECTION) or (role == ROLE_COMMAND
				and (one and not _holds_password_option(words[index].text, spec) or _joinable(words[index].text)))
		first = current
		while first > 0 and joins(first - 1):
			first -= 1
		while first < current and roles[first][0] == ROLE_REDIRECTION:
			first += 1
		# short options written together in front of the command's first word are mssh's own, no words of the command (_command_start)
		first = max(first, start)
		# a word in a quote of its own after such words, without whitespace (mssh splits a word as _joinable): a quoted
		# argument, which mssh joins with them. Holding whitespace it is a command of its own, as a quoted command is
		whole = cursor.current.quoted and not (first < current and len(prefix.split()) <= 1)
		if whole:
			# the words as the remote shell's text, as for a command typed as words (mssh's words): the glue reads the current
			# one as the remote shell does (zz\&a names zz&a)
			start = _segment_start(prefix, shell)
			segment = split_at_cursor(prefix[start:], '')
			command_words = [token.raw for token in segment.before] + [segment.current.raw]
			command_word_index = len(segment.before)
			command_prefix = prefix[:len(prefix) - len(segment.current.raw)]
		else:
			last = current
			while last + 1 < len(words) and joins(last + 1):
				last += 1
			skip = set(range(first, last + 1))
			typed = [_requoted(token.text) if one else token.text for token, (role, _) in zip(words[first:current], roles[first:current])
				if role not in (ROLE_SEPARATOR, ROLE_REDIRECTION)]
			command_words = typed + [prefix]
			command_word_index = len(typed)
			command_prefix = ''
			# (where a word up to this one starts with a "-", mssh quotes one with a blank in it for the hosts by itself (_one_command). Not known behind a word that
			# is written for two shells and has no blank yet: zz\\\&a)
			raw = lex(before + CURSOR)[-1].raw[:-1]
			if (said is None and not (alone or cursor.current.quoted) and (raw == prefix or prefix.split() != [prefix]) and _one_command(front + [prefix])
					and roles == assign_roles(words, spec, current, True)
					# (and, for a word that starts with a "-", mssh reads the line the same once the word holds a blank: argparse then takes it for no option. Asked for
					# such a word alone, as mssh is asked about a line once)
					and (not _dash_led(prefix) or line_roles(words[:current] + [Token(prefix + ' x', raw + '\\ x' + cursor.current.raw[len(raw):])] + words[current + 1:], spec, current) == (roles, None))):
				once = raw
	options, hosts, commands = _collect(words, roles, spec, skip)
	mode = _mode(option.dest for option, _ in options)
	dests = _given_dests(words, roles, spec, current)
	if mode in PATH_MODES:
		# (a copy by an option of its own. A line that only short options written together make one (-qG, -qfFILE) stays a remote command's:
		# its names keep the directories typed too, and with an older glue as well. Nor does a -M written so end a -G without -f here: the words
		# behind the hosts would be a command's, with the passwords its history holds, which 6.79 did not offer for them)
		mode = _mode(dests - {'ipmi'})
	name, sep, _ = prefix.partition('=')
	files = None
	if sep and (slot == SLOT_OPTION or slot == SLOT_COMMAND and current < roles.end):
		# mssh takes the path there for the option's value (Context.files). The word keeps its slot: mssh's old values of the option, whose names
		# can hold a password, come in no new place
		readings = read_option_word(name, spec)[1]
		if readings and readings[-1][1] is None and (readings[-1][0].dest in PATH_DESTS or readings[-1][0].dest == 'identity_file'):
			files = readings[-1][0]
			dests.update(reading[0].dest for reading in readings)
	return Context(slot=slot, option=option, prefix=prefix, value_start=value_start, separated=(ROLE_SEPARATOR, None) in roles[:current],
		open_quote=cursor.open_quote, quoted=cursor.current.quoted, hosts=hosts, options=options,
		command_words=command_words, command_word_index=command_word_index, command_prefix=command_prefix, whole=whole, once=once,
		mode=mode, remote=_remote_path(SLOT_VALUE if files else slot, files or option, mode, dests), files=files,
		words=words, roles=roles, dests=dests, apart=alone,
		features=make_features(options, hosts, [text for text, _ in commands] if alone else _join_commands(commands)),
		fold_start=_fold_start(slot, option, prefix, value_start, cursor.current.quoted, command_prefix, mode))

def _fold_start(slot, option, prefix, value_start, quoted, command_prefix, mode):
	'''
	Where in prefix matching in any case may start (Context.fold_start), as readline matches: the last
	host of a hosts list (after mssh's last host separator and "user@": _last_host_start), the last part
	of a path (readline's file names), the command word being completed; never the words, hosts or
	directories before it.
	'''
	if slot == SLOT_OPTION:
		return 0
	if slot == SLOT_HOSTS or (slot == SLOT_VALUE and option.dest == 'skip_hosts'):
		return value_start + _last_host_start(prefix[value_start:])[1]
	if slot == SLOT_VALUE:
		return value_start + _path_start(prefix[value_start:])
	if mode in PATH_MODES or not quoted:
		return _path_start(prefix)
	# a quoted command: its current word, unless where it starts is unknown
	if command_prefix is None:
		return len(prefix)
	return len(command_prefix) + _path_start(prefix[len(command_prefix):])

#%% ------------ History ----------------
class HistoryEntry(object):
	'''One ~/.mssh_history line: when it ran, its options, its hosts as recorded and its commands.'''
	__slots__ = ('ts', 'options', 'option_texts', 'hosts', 'commands')

	def __init__(self, ts, options, hosts, commands, option_texts=None):
		self.ts = ts
		self.options = options
		self.option_texts = option_texts if option_texts is not None else [option.strings[0] for option, _ in options]
		self.hosts = hosts
		self.commands = commands

	def features(self, alias_size=_one_host):
		commands = [command for command in self.commands if command.strip()]
		# one on one mssh records the words typed one by one as they were typed, and runs them as one command where the line names one host
		# (-11 is in the line then, whoever turned it on)
		if (len(commands) > 1 and all(len(command.split()) == 1 for command in self.commands)
				and any(option.dest == 'oneonone' for option, _ in self.options) and _mode(option.dest for option, _ in self.options) not in PATH_MODES
				and not _names_several_hosts(self.hosts, alias_size,
					next((value for option, value in reversed(self.options) if option.dest == 'username' and value), ''))):
			commands = [' '.join(commands)]
		return make_features(self.options, self.hosts, commands)

def history_options(field, spec):
	'''
	The options field of a ~/.mssh_history line.

	Returns:
		tuple: ((OptionSpec, value or None) pairs, the option strings as written)
	'''
	options = []
	texts = []
	tokens = lex(field)
	index = 0
	while index < len(tokens):
		text = tokens[index].text
		option, attached = spec.lookup(text)
		index += 1
		if option is None:
			continue
		name = text
		if attached is not None:
			# the option string without the value written into its word: -u=root and -uroot are -u
			name = text[:len(text) - len(attached)]
			if name.endswith('='):
				name = name[:-1]
		if attached is None and option.nargs in ('1', '+') and index < len(tokens):
			attached = tokens[index].text
			index += 1
		options.append((option, attached))
		texts.append(name)
	return options, texts

def parse_history_line(line, spec):
	'''
	Parse a ~/.mssh_history line: <ts>\\t<program>\\t<options>\\t<hosts>\\t<commands>.

	Returns:
		HistoryEntry, or None for a line in another format
	'''
	fields = line.rstrip('\r\n').split('\t')
	if len(fields) != 5:
		return None
	try:
		ts = int(fields[0])
	except ValueError:
		return None
	if not 0 <= ts < 10 ** 11:
		return None
	options, texts = history_options(fields[2], spec)
	host_tokens = lex(fields[3])
	hosts = host_tokens[0].text if host_tokens else ''
	if hosts == 'EMPTY_HOSTS':
		hosts = ''
	return HistoryEntry(ts, options, hosts, [token.text for token in lex(fields[4])], texts)

#%% ------------ Index storage (NSV) ----------------
INDEX_MAGIC = 'MSSHCIDX'
INDEX_FORMAT = '3'
INDEX_NAME = 'complete-index.v1.nsv'

class IndexCorrupt(Exception):
	'''The index file is not a complete index this version can read.'''

def _is_control(char):
	'''
	Whether char is a control character: C0, DEL, C1, or a byte 0x80-0x9f that was not UTF-8
	(surrogateescape reads it as U+DC80-U+DC9F and writes the byte back: a C1 control, such as CSI,
	on a terminal that takes 8-bit controls). Other bytes that are not UTF-8 are no control.
	'''
	code = ord(char)
	return code < 32 or 127 <= code < 160 or 0xdc80 <= code < 0xdca0

def _has_control(text):
	'''Whether text holds a control character (_is_control): such text never goes on a command line or the screen.'''
	# nearly all text is printable, which one scan in C settles (the picker checks every history line)
	return not text.isprintable() and any(_is_control(char) for char in text)

def _printable(text):
	'''text with each control character (_is_control) shown as ?: safe to draw.'''
	if text.isprintable():
		return text
	return ''.join('?' if _is_control(char) else char for char in text)

def safe_field(text):
	'''Whether text can be stored in an NSV field (no NUL, no newline).'''
	return '\0' not in text and '\n' not in text

def write_nsv(path, header, sections):
	'''
	Write an index file atomically (a temporary file in the same directory, then os.replace).

	Row 0 holds the magic, the format, "key=value" header fields and "@section=start,count"
	entries; every other row is a section row with its fields joined by NUL.

	Args:
		path (str): Where to write, mode 0600
		header (dict): str -> str
		sections (list): (name, rows) pairs, rows a list of lists of str

	Raises:
		ValueError: a field holds NUL or a newline
	'''
	import tempfile
	body = []
	table = []
	row_number = 1
	for name, rows in sections:
		table.append('@{}={},{}'.format(name, row_number, len(rows)))
		row_number += len(rows)
		for row in rows:
			for field in row:
				if not safe_field(field):
					raise ValueError('field {!r} of section {} holds NUL or a newline'.format(field[:40], name))
			body.append('\0'.join(row))
	head = [INDEX_MAGIC, INDEX_FORMAT] + ['{}={}'.format(key, value) for key, value in sorted(header.items())] + table
	for field in head:
		if not safe_field(field):
			raise ValueError('header field {!r} holds NUL or a newline'.format(field[:40]))
	data = '\0'.join(head) + '\n' + ''.join(row + '\n' for row in body)
	fd, temporary = tempfile.mkstemp(prefix='.complete-index.', dir=os.path.dirname(path) or '.')
	try:
		with os.fdopen(fd, 'w', encoding='utf-8', errors='surrogateescape', newline='') as f:
			f.write(data)
			f.flush()
			os.fsync(f.fileno())
		os.replace(temporary, path)
	except BaseException:
		try:
			os.unlink(temporary)
		except OSError:
			pass
		raise

class NsvIndex(object):
	'''An index file split into rows; a row is only split into fields when it is read.'''
	def __init__(self, data):
		self.rows = data.split('\n')
		head = self.rows[0].split('\0')
		if len(head) < 2 or head[0] != INDEX_MAGIC:
			raise IndexCorrupt('not an mssh completion index')
		if head[1] != INDEX_FORMAT:
			raise IndexCorrupt('index format {!r}, this version reads {!r}'.format(head[1], INDEX_FORMAT))
		self.header = {}
		self.sections = {}
		total = 1
		for field in head[2:]:
			key, sep, value = field.partition('=')
			if not sep:
				raise IndexCorrupt('bad header field {!r}'.format(field[:40]))
			if key.startswith('@'):
				start, _, count = value.partition(',')
				try:
					start, count = int(start), int(count)
				except ValueError:
					raise IndexCorrupt('bad section entry {!r}'.format(field[:40])) from None
				self.sections[key[1:]] = (start, count)
				total += count
			else:
				self.header[key] = value
		# a complete file ends with a newline, leaving one empty string after the last row
		if len(self.rows) != total + 1 or self.rows[-1] != '':
			raise IndexCorrupt('truncated index')
		for start, count in self.sections.values():
			if start < 1 or start + count > total:
				raise IndexCorrupt('section outside the index')
		self._single = {}

	@classmethod
	def load(cls, path):
		with open(path, 'r', encoding='utf-8', errors='surrogateescape', newline='') as f:
			return cls(f.read())

	def count(self, name):
		return self.sections.get(name, (0, 0))[1]

	def row(self, name, index):
		start, count = self.sections[name]
		if not 0 <= index < count:
			raise IndexError('row {} of section {} ({} rows)'.format(index, name, count))
		line = self.rows[start + index]
		return line.split('\0') if line else []

	def single(self, name):
		'''A section stored as one row, split once and kept.'''
		cached = self._single.get(name)
		if cached is None:
			cached = self.row(name, 0) if self.count(name) else []
			self._single[name] = cached
		return cached

#%% ------------ Knowledge ----------------
HALF_LIFE = 7 * 24 * 3600.0
USE_FLOOR = 0.1   # what any use keeps counting however old: frequency outlives recency

def decay(age):
	'''Factor for weights age seconds old: halves every HALF_LIFE.'''
	if age <= 0:
		return 1.0
	return 0.5 ** (age / HALF_LIFE)

def use_weight(age):
	'''Weight of one use age seconds ago: USE_FLOOR plus a recency part that halves every HALF_LIFE.'''
	return USE_FLOOR + decay(age)

def _prefix_range(sorted_items, prefix):
	'''(lo, hi): sorted_items[lo:hi] are the items starting with prefix.'''
	lo = bisect_left(sorted_items, prefix)
	hi = lo
	while hi < len(sorted_items) and sorted_items[hi].startswith(prefix):
		hi += 1
	return lo, hi

# letters lowering to a letter whose upper and title case are others (str has no way back from k to KELVIN
# SIGN), by that lower case letter; the tests hold them against each Python's Unicode data
_CASE_EXTRAS = {'i': '\u0130', 'k': '\u212a', '\u00df': '\u1e9e', '\u00e5': '\u212b', '\u03b8': '\u03f4', '\u03c9': '\u2126'}

# str.isascii came with Python 3.7
_isascii = getattr(str, 'isascii', None) or (lambda text: not text or max(text) < '\x80')

class CaseFold(object):
	"""
	How readline's completion-ignore-case compares characters in the shell's locale: a character at a time,
	each lowered. In a UTF-8 locale by towlower: the I with a dot lowers to an i and a dot and counts as an
	i, the dotless i is no I; Turkish locales and those copying them (turkic) lower I to the dotless i and
	the I with a dot to i. In other locales by tolower on bytes, of which only ASCII letters reach the
	engine as letters (ascii); a Turkish one lowers I to a dotless i that is none, so I and i match only
	themselves there. An instance is what a query's icase holds.
	"""
	__slots__ = ('ascii', 'turkic', '_variants')

	def __init__(self, ascii=False, turkic=False):
		self.ascii = ascii
		self.turkic = turkic
		self._variants = {}   # char -> variants(char)

	def lower(self, char):
		"""The character readline compares for char."""
		if self.ascii:
			return char.lower() if 'A' <= char <= 'Z' and not (self.turkic and char == 'I') else char
		if self.turkic and (char == 'I' or char == '\u0130'):
			return '\u0131' if char == 'I' else 'i'
		return char.lower()[0]

	def variants(self, char):
		"""The characters matching char, char included, sorted in one string: those lowering as it does."""
		variants = self._variants.get(char)
		if variants is None:
			lower = self.lower(char)
			near = {char, lower, lower.upper(), lower.title()}
			near.update(_CASE_EXTRAS.get(lower, ''))
			variants = ''.join(sorted(other for other in near if len(other) == 1 and self.lower(other) == lower))
			self._variants[char] = variants
		return variants

	def same(self, text, word):
		"""Whether text and word, as long, differ only in case."""
		if not self.turkic and _isascii(text) and _isascii(word):
			# ASCII characters are each other's variants when their upper cases are one
			return text.upper() == word.upper()
		for char, typed in zip(text, word):
			if char != typed and char not in self.variants(typed):
				return False
		return True

UNICODE_CASE = CaseFold()
_CASE_KINDS = {(False, False): UNICODE_CASE}   # (ascii, turkic) -> CaseFold, sharing what each learned

def case_fold(flags):
	"""
	How a request with icase=1 is matched in any case: a CaseFold, or None for not at all.

	bash's glue sends utf8 and turkic, measured in the running shell (whether bash counts a two-byte
	UTF-8 character as one, whether it lowers I to another letter than i): readline compares in the
	locale bash runs in, whatever the variables name (zsh's glue measures them too, with icase=0).
	An older glue gets what its own engine did, as an installed glue file stays until mssh --completion
	install runs again: 6.36's sent icase alone, read once per shell, and its engine matched in the case typed.
	"""
	measured = _shell_locale(flags)
	if not measured:
		return None
	kind = (not measured[0], measured[1])
	fold = _CASE_KINDS.get(kind)
	if fold is None:
		fold = _CASE_KINDS[kind] = CaseFold(*kind)
	return fold

def _ignored_case(flags):
	'''How a request's words are matched where its shell ignores the case (icase=1: case_fold), None where it does not.'''
	return case_fold(flags) if flags.get('icase') == '1' else None

def _shell_locale(flags):
	"""
	(utf8, turkic) of the locale the shell runs in, as the measure bash's and zsh's glues make in the
	shell says (utf8=, turkic=); None where the flags say nothing of it (fish, which names its variables
	instead: _measured_utf8; older glues).
	"""
	if 'utf8' in flags:
		return flags['utf8'] == '1', flags.get('turkic') == '1'
	return None

# fish's glue names fish's locale variables in these request flags
_NAMED_VARIABLES = ('lc_all', 'lc_ctype', 'lang')

def _measured_utf8(request):
	"""
	Whether the shell runs in a UTF-8 locale, as its glue's request says, None where it says nothing (an
	older glue: Engine.unicode then draws ASCII). bash's and zsh's glues measure it in the shell
	(_shell_locale). fish's names the LC_ALL, LC_CTYPE and LANG fish exports (lc_all=, lc_ctype=, lang=,
	escaped as in URLs): the first one set says it by its name (en_US.UTF-8, C.utf8, macOS's UTF-8). A
	measure would not: in a single-byte locale fish takes a UTF-8 one for its own reading.
	"""
	measured = _shell_locale(request.flags)
	if measured is not None:
		return measured[0]
	if 'lang' not in request.flags:
		return None
	name = next((request.flags[flag] for flag in _NAMED_VARIABLES if request.flags.get(flag)), '')
	if '%' in name:
		from urllib.parse import unquote
		name = unquote(name, errors='surrogateescape')
	codeset = name.partition('.')[2] if '.' in name else name
	return codeset.partition('@')[0].lower().replace('-', '') == 'utf8'

def _starts(text, prefix, icase=None, start=0):
	"""
	Whether text starts with prefix; with icase (a CaseFold) with prefix[start:] in any case, as icase
	compares.
	"""
	if text.startswith(prefix):
		return True
	if not icase or len(text) < len(prefix) or not text.startswith(prefix[:start]):
		return False
	return icase.same(text[start:len(prefix)], prefix[start:])

def _prefix_ranges(sorted_items, prefix, icase=None, start=0):
	'''
	[(lo, hi)] in order: the runs of sorted_items starting with prefix, with icase (a CaseFold) with
	prefix[start:] in any case (as _starts matches). Each spelling of it is followed one character at a time,
	and only while some item starts with it, so the spellings tried are few however long the prefix.
	'''
	if not icase or start >= len(prefix):
		return [_prefix_range(sorted_items, prefix)]
	spellings = [prefix[:start]]
	for typed in prefix[start:]:
		spellings = [spelling + char for spelling in spellings for char in icase.variants(typed) if _starts_some(sorted_items, spelling + char)]
	return sorted(_prefix_range(sorted_items, spelling) for spelling in spellings)

class MemoryKnowledge(object):
	'''
	Records held in memory: identical invocations share one record whose weight sums their uses.

	Used for the history tail not yet in the index, the shell's history, the replay evaluation,
	and by the builder to aggregate records before writing them. shell: it holds the shell's
	history, where most runs are also in mssh's.
	'''
	def __init__(self):
		self.shell = False
		self.records = []
		self._by_features = {}
		self._postings = {}
		self._weights = {}
		self._uses = {}
		self._sorted = None

	def add(self, features, weight, ts=0):
		'''Add one use of an invocation with these features, at unix time ts (0 if unknown).'''
		key = tuple(features)
		rid = self._by_features.get(key)
		if rid is None:
			rid = len(self.records)
			self._by_features[key] = rid
			self.records.append([0.0, list(features)])
			for feature in features:
				self._postings.setdefault(feature, []).append(rid)
			self._sorted = None
		self.records[rid][0] += weight
		for feature in features:
			self._weights[feature] = self._weights.get(feature, 0.0) + weight
			count, last = self._uses.get(feature, (0, 0))
			self._uses[feature] = (count + 1, max(last, ts))

	def add_history(self, lines, spec, now, own=('o:--skip_unreachable',), alias_size=_one_host):
		'''
		Add ~/.mssh_history lines, each weighted by its age.

		own: the option features that state the mssh config's default (_states_the_default). mssh writes such a flag into every line it
		records (-su or -nsu, and a flag that the config turns on), so it is mssh's own word, no choice of the operator's, and teaches
		nothing; as given here, the stock config's. alias_size: a name of a hosts argument -> how many hosts it stands for.
		'''
		for line in lines:
			entry = parse_history_line(line, spec)
			if entry is not None:
				self.add([feature for feature in entry.features(alias_size) if feature not in own], use_weight(now - entry.ts), entry.ts)

	def record_count(self):
		return len(self.records)

	def feature_range(self, prefix, icase=None, start=0):
		if self._sorted is None:
			self._sorted = sorted(self._postings)
		return [(text, text) for lo, hi in _prefix_ranges(self._sorted, prefix, icase, start) for text in self._sorted[lo:hi]]

	def feature_key(self, text):
		return text if text in self._postings else None

	def postings(self, key):
		return self._postings[key]

	def record(self, rid):
		weight, features = self.records[rid]
		return weight, features

	def feature_weight(self, key):
		return self._weights.get(key, 0.0)

	def feature_uses(self, key):
		'''(times used, last used unix time) of a feature.'''
		return self._uses.get(key, (0, 0))

class SnapshotKnowledge(object):
	'''The records stored in the index, read lazily, with weights decayed to now.'''
	def __init__(self, index, now):
		self.index = index
		self.features = index.single('features')
		built = float(index.header.get('built', now) or now)
		self.scale = decay(now - built)
		self._weights = None

	def record_count(self):
		return self.index.count('records')

	def feature_range(self, prefix, icase=None, start=0):
		return [(key, self.features[key]) for lo, hi in _prefix_ranges(self.features, prefix, icase, start) for key in range(lo, hi)]

	def feature_key(self, text):
		key = bisect_left(self.features, text)
		return key if key < len(self.features) and self.features[key] == text else None

	def postings(self, key):
		return [int(rid) for rid in self.index.row('postings', key)]

	def record(self, rid):
		row = self.index.row('records', rid)
		return float(row[0]) * self.scale, [self.features[int(key)] for key in row[1:]]

	def feature_weight(self, key):
		if self._weights is None:
			self._weights = self.index.single('fweights')
		return float(self._weights[key]) * self.scale

	def feature_uses(self, key):
		'''(times used, last used unix time) of a feature.'''
		return int(self.index.single('fcounts')[key]), int(self.index.single('flast')[key])

#%% ------------ Ranking ----------------
BETA = 0.1                  # weight of plain frecency next to similarity with the line
KIND_WEIGHTS = {}           # feature kind ('h', 't', 'v', 'c', ...) -> weight, 1.0 when absent
COMMON_SHARE = 0.5          # a feature in more than this share of the records carries no context
MAX_CONTEXT_RECORDS = 20000 # records read per query for context

def score_features(knowledges, prefix, line_features, deadline=None, icase=None, start=0):
	'''
	Score every feature starting with prefix (e.g. "c:sys") in the given knowledge; with icase (a CaseFold), with
	prefix[start:] in any case (the word typed, after the kind of feature and the words before it).

	score(c) = BETA * frecency(c) + sum over records r holding c of log(1 + weight(r)) * sim(r, line),
	where sim sums idf(f) * KIND_WEIGHTS[kind of f] over the features f shared by r and the line.
	Features in more than COMMON_SHARE of the records are left out of sim; frequency counts
	logarithmically there, so matching the line beats being used often.

	Returns:
		dict: feature text -> score
	'''
	scores = {}
	for knowledge in knowledges:
		for key, text in knowledge.feature_range(prefix, icase, start):
			scores[text] = scores.get(text, 0.0) + BETA * knowledge.feature_weight(key)
	if not scores or not line_features:
		return scores
	total = sum(knowledge.record_count() for knowledge in knowledges)
	similarity = [dict() for _ in knowledges]
	for feature in line_features:
		lists = []
		for knowledge in knowledges:
			key = knowledge.feature_key(feature)
			lists.append(knowledge.postings(key) if key is not None else [])
		df = sum(len(rids) for rids in lists)
		if not df or df > COMMON_SHARE * total:
			continue
		weight = math.log(1.0 + float(total) / df) * KIND_WEIGHTS.get(feature[0], 1.0)
		for sim, rids in zip(similarity, lists):
			for rid in rids:
				sim[rid] = sim.get(rid, 0.0) + weight
	touched = 0
	for knowledge, sim in zip(knowledges, similarity):
		for rid, value in sim.items():
			touched += 1
			if touched > MAX_CONTEXT_RECORDS or (deadline is not None and touched % 256 == 0 and time.monotonic() > deadline):
				return scores
			weight, features = knowledge.record(rid)
			for text in features:
				# the features starting with prefix are those found above, as every feature of a record is one of
				# its knowledge's: looked up, they match as the ranges did (icase, start) for what startswith cost
				if text in scores:
					scores[text] += math.log1p(weight) * value
	return scores

#%% ------------ Another way to a host ----------------
# mssh lists a host that is down under the way it took there (the address that -pre makes, a mark of -ea's route), and asks ssh about a name
# that goes through a jump host: on such a line the plain name says nothing. Which words of -ea name a route multiSSH3._ea_route says; a query
# does not import multiSSH3, so that reading stands here too, and a test compares the two

# ssh's letters that take a value and those that take none, and the route's letters and -o names (multiSSH3._SSH_OPTIONS_WITH_VALUE,
# _SSH_FLAGS, _ROUTE_LETTERS, _ROUTE_RE)
_SSH_VALUE_LETTERS = 'BbcDEeFIiJLlmOoPpQRSWw'
_SSH_FLAG_LETTERS = '1246ACGKMNTVXYafgknqstvxy'
_ROUTE_LETTERS = {'p': 'port', 'J': 'proxyjump', 'F': 'config', 'b': 'bindaddress', 'B': 'bindinterface'}
_ROUTE_OPTION = r'\s*(Port|HostName|ProxyJump|ProxyCommand|BindAddress|BindInterface|AddressFamily)[\s=]'
# with one of these a run asks ssh about its names, or takes them as typed (multiSSH3._ask_ssh_with)
_ASKED_ROUTES = frozenset(('proxyjump', 'proxycommand', 'config', 'hostname'))

def ea_route(text):
	'''
	The options in -ea's text that say how ssh gets to a host, by the names ssh's config gives them ('config' for -F), as multiSSH3._ea_route
	reads them; empty where ssh goes as it does without -ea.
	'''
	import re
	import shlex
	lexer = shlex.shlex(text, posix=True)
	lexer.whitespace_split = True
	lexer.commenters = ''
	try:
		words = list(lexer)
	except ValueError:
		words = text.split()
	found = set()
	index = 0
	while index < len(words):
		word = words[index]
		index += 1
		if len(word) < 2 or word[0] != '-' or word[1] == '-':
			continue
		# ssh's flags, then at most one letter that takes a value, in the same word or the next
		at = next((at for at in range(1, len(word)) if word[at] in _SSH_VALUE_LETTERS), len(word))
		flags, letter, value = word[1:at], word[at:at + 1], word[at + 1:]
		if any(flag not in _SSH_FLAG_LETTERS for flag in flags) or letter in ('p', 'P') and len(value) == 1 and value.isdigit():
			continue
		alone = True
		if letter and not value and index < len(words) and not words[index].startswith('-'):
			value, alone = words[index], False
			index += 1
		if letter == 'P' and value.isdigit():
			letter = 'p'
		option = re.match(_ROUTE_OPTION, value, re.IGNORECASE) if letter == 'o' else None
		name = option.group(1).lower() if option else _ROUTE_LETTERS.get(letter) if value else None
		# (rsync's own words that read as ssh's, -B SIZE, -pt, -aFFz: _ea_route says how mssh tells them)
		if name and (letter == 'B' and value.isdigit() or letter == 'p' and not value.isdigit() or alone and (len(value) == 1
				or letter == 'F' and value.lower() != 'none' and value[0] not in './~')):
			name = None
		if name or '4' in flags or '6' in flags:
			found.add(name or 'addressfamily')
	return frozenset(found)

def _config_route(mssh, parser):
	'''
	What the mssh config's DEFAULT_EXTRA_ARGS says of the way to a host (mssh's own reading, on the side that imports it): the mark that mssh puts
	behind a host's name on its list of unreachable ones for this route ('' for none), then the route's options by name alone, as a ProxyCommand
	can hold a password.
	'''
	return [mssh._listed_as('', '', None, parser.get_default('extraargs'))] + sorted({name for name, _ in mssh._ea_route(parser.get_default('extraargs'))})

#%% ------------ Hosts ----------------
SRC_HOSTS_FILE, SRC_SSH_CONFIG, SRC_KNOWN_HOSTS, SRC_ARP, SRC_HISTORY, SRC_ALIAS = 1, 2, 4, 8, 16, 32

class HostTable(object):
	'''Hosts, aliases and host groups from the index; empty without one.'''
	def __init__(self, index=None):
		self.index = index
		self.names = index.single('host_names') if index is not None else []
		self.alias_names = index.single('alias_names') if index is not None else []
		# mssh's unreachable list, which engine_for reads for each request (read_unavailable): every run's end changes it
		self.unavailable = frozenset()
		self._groups = None

	def names_with_prefix(self, prefix, icase=None, start=0):
		return [name for lo, hi in _prefix_ranges(self.names, prefix, icase, start) for name in self.names[lo:hi]]

	def aliases_with_prefix(self, prefix, icase=None, start=0):
		return [(index, self.alias_names[index]) for lo, hi in _prefix_ranges(self.alias_names, prefix, icase, start) for index in range(lo, hi)]

	def sources(self, name):
		'''The SRC_* bits of a host name in the table, 0 for a name it does not hold.'''
		number = bisect_left(self.names, name)
		if number >= len(self.names) or self.names[number] != name:
			return 0
		return int(self.index.row('host_meta', number)[0])

	def alias_index(self, name):
		index = bisect_left(self.alias_names, name)
		return index if index < len(self.alias_names) and self.alias_names[index] == name else None

	def alias_members(self, index):
		'''Member host names of the alias at index.'''
		return [self.names[int(member)] for member in self.index.row('aliases', index)[1:]]

	def alias_member_users(self, index):
		'''The user each member of the alias at index is written with (user@host), '' for none.'''
		users = self.index.row('alias_users', index)
		return users + [''] * (self.alias_size(index) - len(users))

	def alias_size(self, index):
		return len(self.index.row('aliases', index)) - 1

	def named(self, name):
		'''How many hosts a name of a hosts argument stands for, as the index knows: an alias's members, else 1.'''
		number = self.alias_index(name)
		return 1 if number is None else self.alias_size(number)

	def groups(self):
		'''(range text, member names) of the host groups found when the index was built.'''
		if self._groups is None:
			self._groups = []
			if self.index is not None:
				for number in range(self.index.count('groups')):
					row = self.index.row('groups', number)
					self._groups.append((row[0], [self.names[int(member)] for member in row[1:]]))
		return self._groups

_DIGITS = '0123456789'

def _is_digits(text):
	return bool(text) and all(char in _DIGITS for char in text)

def compact_names(names):
	'''
	Compact host names into range strings: node001..node512 -> node[001-512].

	Names that differ only in their last run of digits (with the same number of digits) are
	grouped, and each run of consecutive numbers becomes one range. Digits all members of a run
	share stay in front of the range, so the range text starts with every prefix they share.

	Returns:
		list: Range strings and names that did not group, sorted
	'''
	buckets = {}
	singles = []
	for name in names:
		end = len(name)
		while end > 0 and name[end - 1] not in _DIGITS:
			end -= 1
		start = end
		while start > 0 and name[start - 1] in _DIGITS:
			start -= 1
		if start == end:
			singles.append(name)
			continue
		key = (name[:start], end - start, name[end:])
		buckets.setdefault(key, []).append(int(name[start:end]))
	out = list(singles)
	for (stem, width, tail), numbers in buckets.items():
		numbers.sort()
		low = previous = numbers[0]
		for number in numbers[1:] + [None]:
			if number is not None and number == previous + 1:
				previous = number
				continue
			out.append(_range_text(stem, width, tail, low, previous))
			if number is not None:
				low = previous = number
	return sorted(out)

def _range_text(stem, width, tail, low, high):
	low_text = '{:0{}d}'.format(low, width)
	high_text = '{:0{}d}'.format(high, width)
	if low == high:
		return stem + low_text + tail
	common = 0
	while common < width - 1 and low_text[common] == high_text[common]:
		common += 1
	return '{}{}[{}-{}]{}'.format(stem, low_text[:common], low_text[common:], high_text[common:], tail)

def expand_ranges(text, limit=100000):
	'''
	Expand [a-b] and [a,b] number ranges in a host name, the common part of mssh's range syntax.

	Text with letter or hex ranges, or that would expand to more than limit names, is returned
	as it is (in a one-item list), without writing it out (node[1-10000000] took 1.5 s).
	'''
	count = _range_size(text)
	if count is None or count > limit:
		return [text]
	# none: n[1-999999999][5-1] would be walked name by name to find that out
	return list(_range_names(text)) if count else []

def range_union(texts, limit, budget):
	'''
	What expand_ranges(text, limit) gives for each of texts, as one set, writing each name once:
	the number ranges of texts with one [...] are merged first, so hundreds of overlapping wide
	ranges cost what the hosts they cover cost, not what all their members cost. Writing stops
	after budget names (no deadline: the answer must not depend on how fast the machine is);
	texts come most important first, and the merged numbers are written in the order texts
	first name them, then the texts with more [...].
	'''
	names = set()
	spans = {}   # (text before the [, text after the ], digits) -> [(low, high)] of the a-b parts
	order = []   # keys of spans, as texts first name them
	other = []   # texts with more than one [...]: expand_ranges takes them apart
	for text in texts:
		start = text.find('[')
		end = text.find(']', start + 1)
		if start < 0 or end < 0 or '[' in text[end + 1:]:
			other.append(text)
			continue
		head, tail, body = text[:start], text[end + 1:], text[start + 1:end]
		if '[' in body:
			# a value holding a [ is read again as a range
			other.append(text)
			continue
		parts = []
		count = 0
		# expand_ranges' reading of the parts: a-b with digits, or one value
		for part in body.split(','):
			low, sep, high = part.strip().partition('-')
			if sep and _is_digits(low) and _is_digits(high):
				parts.append((low, high))
				count += max(int(high) - int(low) + 1, 0)
			elif not sep and part.strip():
				parts.append((part.strip(), None))
				count += 1
			else:
				count = None
				break
		if count is None or count > limit:
			# given back whole (letters, hex, past the limit)
			names.add(text)
			continue
		for low, high in parts:
			if high is None:
				names.add(head + low + tail)
				continue
			key = (head, tail, min(len(low), len(high)))
			if key not in spans:
				spans[key] = []
				order.append(key)
			spans[key].append((int(low), int(high)))
	written = 0
	for key in order:
		head, tail, width = key
		merged = []
		for low, high in sorted(spans[key]):
			if low > high:
				continue
			if merged and low <= merged[-1][1] + 1:
				merged[-1][1] = max(merged[-1][1], high)
			else:
				merged.append([low, high])
		for low, high in merged:
			if written >= budget:
				return names
			last = min(high, low + budget - written - 1)
			names.update('{}{:0{}d}{}'.format(head, number, width, tail) for number in range(low, last + 1))
			written += last - low + 1
	for text in other:
		if written >= budget:
			break
		members = expand_ranges(text, limit)
		names.update(members)
		# a range past the limit comes back whole after about the limit's worth of names
		count = _range_size(text)
		written += max(len(members), min(count, limit) if count is not None else 0)
	return names

#%% ------------ Cache directory ----------------
def _private_dir(path):
	'''
	Whether path is a directory only we control, creating it (mode 0700).

	Same rules as multiSSH3._private_dir: not a symlink, owned by us, not accessible to others.
	'''
	import stat
	try:
		os.mkdir(path, 0o700)
	except FileExistsError:
		pass
	except OSError:
		return False
	try:
		st = os.lstat(path)
	except OSError:
		return False
	if not stat.S_ISDIR(st.st_mode):
		return False
	if not hasattr(os, 'getuid'):
		return True
	if st.st_uid != os.getuid() or st.st_mode & 0o022:
		return False
	if st.st_mode & 0o077:
		try:
			os.chmod(path, 0o700)
			st = os.lstat(path)
		except OSError:
			return False
	return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077

def _owned_and_not_writable_by_others(path):
	if not hasattr(os, 'getuid'):
		return True
	try:
		st = os.stat(path)
	except OSError:
		return False
	return st.st_uid == os.getuid() and not st.st_mode & 0o022

# as in multiSSH3 (tests point them elsewhere)
_RUN_USER_ROOT = '/run/user'
_SHM_DIR = '/dev/shm'

def cache_dir():
	'''
	mssh's private runtime directory, where mssh's unreachable list (UNAVAILABLE_NAME) and the index live, or None.

	Exactly as multiSSH3.runtime_dir picks it: $XDG_RUNTIME_DIR/multiSSH3 when that runtime dir
	is ours, /run/user/<uid>/multiSSH3, /dev/shm/multiSSH3-<uid>, then <tempdir>/multiSSH3-<uid>.
	'''
	if hasattr(os, 'getuid'):
		user_id = os.getuid()
	else:
		import getpass
		user_id = getpass.getuser()
	candidates = []
	runtime_dir = os.environ.get('XDG_RUNTIME_DIR')
	if runtime_dir and _owned_and_not_writable_by_others(runtime_dir):
		candidates.append(os.path.join(runtime_dir, 'multiSSH3'))
	if hasattr(os, 'getuid'):
		run_user = os.path.join(_RUN_USER_ROOT, str(user_id))
		if _owned_and_not_writable_by_others(run_user):
			candidates.append(os.path.join(run_user, 'multiSSH3'))
		if os.path.isdir(_SHM_DIR):
			candidates.append(os.path.join(_SHM_DIR, 'multiSSH3-{}'.format(user_id)))
	for directory in candidates:
		if _private_dir(directory):
			return directory
	# the temporary directory only where none of those is usable: importing tempfile cost each grey-text request 4 to 5 ms
	# (measured on Python 3.6 and 3.14 with bytecode, 2026-12-15)
	import tempfile
	directory = os.path.join(tempfile.gettempdir(), 'multiSSH3-{}'.format(user_id))
	return directory if _private_dir(directory) else None

def _traceback():
	'''The traceback of the exception being handled, for the debug log.'''
	import traceback
	return traceback.format_exc().rstrip()

def _debug(message):
	'''
	Append a line to <cache dir>/complete.log when MSSH_COMPLETE_DEBUG=1 (kept under 256 KB), in UTF-8
	whatever the locale. message may be a function making it, called only then: what it costs (and a
	failure making it) is the log's alone. Never raises: pick and edit log after their answer is
	written too, where nothing may change the exit status.
	'''
	if os.environ.get('MSSH_COMPLETE_DEBUG') != '1':
		return
	try:
		if callable(message):
			try:
				message = message()
			except Exception as e:
				message = 'cannot make a debug message: {!r}'.format(e)
		directory = cache_dir()
		if directory is None:
			return
		path = os.path.join(directory, 'complete.log')
		try:
			if os.path.getsize(path) > 256 * 1024:
				with open(path, 'rb') as f:
					f.seek(-128 * 1024, os.SEEK_END)
					kept = f.read()
				with open(path, 'wb') as f:
					# from the line after the cut, which may fall inside a line or a UTF-8 character
					f.write(kept[kept.find(b'\n') + 1:])
		except OSError:
			pass
		# a lone surrogate (a byte that was not UTF-8, read with surrogateescape) is written as \udcXX
		with os.fdopen(os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600), 'a', encoding='utf-8', errors='backslashreplace') as f:
			f.write('{:.3f} {} {}\n'.format(time.time(), os.getpid(), message))
	except Exception:
		# the log is lost, nothing else: no usable temporary directory (cache_dir lists it, and
		# tempfile.gettempdir raises FileNotFoundError then), a full disk, a message that is no text
		pass

#%% ------------ Index sources ----------------
def _ssh_config_words(line):
	'''
	The keyword (lower case) and arguments of an ssh config line, split as ssh splits them.

	The keyword ends at blanks or one "="; arguments are split at blanks, may be quoted with " or '
	and escape a quote, a backslash or (unquoted) a space with a backslash; an argument starting
	with # starts a comment. Returns ('', []) for an empty or comment line, and for a line ssh
	rejects (an unterminated quote).
	'''
	line = line.lstrip(' \t').rstrip(' \t\r\n\f')
	end = 0
	while end < len(line) and line[end] not in ' \t=':
		end += 1
	keyword = line[:end].lower()
	if not keyword or keyword.startswith('#'):
		return '', []
	# one "=" may stand between the keyword and the arguments, blanks around it or not
	rest = line[end:].lstrip(' \t')
	if rest.startswith('='):
		rest = rest[1:]
	args = []
	index = 0
	while index < len(rest):
		if rest[index] in ' \t':
			index += 1
			continue
		if rest[index] == '#':
			break
		arg = []
		quote = ''
		while index < len(rest):
			char = rest[index]
			if char == '\\' and index + 1 < len(rest) and (rest[index + 1] in '\'"\\' or (not quote and rest[index + 1] == ' ')):
				arg.append(rest[index + 1])
				index += 2
				continue
			if not quote and char in ' \t':
				break
			if not quote and char in '"\'':
				quote = char
			elif char == quote:
				quote = ''
			else:
				arg.append(char)
			index += 1
		if quote:
			return '', []
		args.append(''.join(arg))
	return keyword, args

def read_ssh_config(path, base_dir, names, users, read, controls=None, execs=None):
	'''
	Add the Host names (no patterns), User and ControlPath values of an ssh config file and the files it Includes.

	Args:
		path (str): The config file
		base_dir (str): Where relative Include paths start (~/.ssh or /etc/ssh)
		names (set), users (set): Filled in
		read (list): Paths read so far, appended to (also stops Include loops)
		controls (set): Filled in with the ControlPath values, if given ("none", which turns sharing off, is none)
		execs (set): Filled in with the Match lines that run a command (exec), if given, without the blanks around them, and with what is not
			read here and may hold or be one: the Include lines that name a file by a ${VAR} or a % token, and the Match and Include lines
			that cannot be split here (a stray quote, a quoted keyword)
	'''
	import glob
	path = os.path.expanduser(path)
	if path in read:
		return
	try:
		f = open(path, encoding='utf-8', errors='replace')
	except OSError:
		return
	read.append(path)
	with f:
		for line in f:
			key, args = _ssh_config_words(line)
			# (ssh reads some of these: OpenSSH 7.4 and 8.0 a line with a stray quote, up to 10.6 a quoted keyword)
			if execs is not None and (not key or key[:1] == '"') and line.lstrip(' \t"').lower().startswith(('match', 'include')):
				execs.add(line.strip())
			if key == 'host':
				for pattern in args:
					if pattern and not any(char in pattern for char in '*?!'):
						names.add(pattern)
			elif key == 'user' and args and args[0]:
				users.add(args[0])
			elif key == 'controlpath' and controls is not None and args and args[0].lower() != 'none':
				controls.add(args[0])
			elif key == 'match' and execs is not None and any(arg.lstrip('!').partition('=')[0].lower() == 'exec' for arg in args):
				execs.add(line.strip())
			elif key == 'include':
				for pattern in args:
					if execs is not None and ('$' in pattern or '%' in pattern):
						execs.add(line.strip())   # (from OpenSSH 9.9 on ssh expands these: the file may hold such a line)
					pattern = os.path.expanduser(pattern)
					if not os.path.isabs(pattern):
						pattern = os.path.join(base_dir, pattern)
					for included in sorted(glob.glob(pattern)):
						read_ssh_config(included, base_dir, names, users, read, controls, execs)

def read_known_hosts(path):
	'''Host names in a known_hosts file; hashed entries and patterns are skipped.'''
	names = set()
	try:
		with open(os.path.expanduser(path), encoding='utf-8', errors='replace') as f:
			for line in f:
				fields = line.split()
				if fields and fields[0].startswith('@'):
					fields = fields[1:]
				if not fields or fields[0].startswith('#'):
					continue
				for entry in fields[0].split(','):
					if entry.startswith('|'):
						continue
					if entry.startswith('['):
						entry = entry[1:].split(']', 1)[0]
					if entry and not any(char in entry for char in '*?!'):
						names.add(entry)
	except OSError:
		pass
	return names

def read_arp():
	'''IPv4 addresses in the neighbour (ARP) table.'''
	addresses = set()
	try:
		with open('/proc/net/arp') as f:
			next(f, None)
			for line in f:
				fields = line.split()
				# IP address, HW type, Flags, HW address, ...: flags 0x0 is an incomplete entry
				if len(fields) >= 4 and fields[2] != '0x0':
					addresses.add(fields[0])
		return addresses
	except OSError:
		pass
	if sys.platform == 'darwin':
		import subprocess
		try:
			output = subprocess.run(['arp', '-an'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2).stdout
		except (OSError, subprocess.SubprocessError):
			return addresses
		for line in output.decode('utf-8', 'replace').splitlines():
			if '(' in line and ')' in line and 'incomplete' not in line:
				addresses.add(line.split('(', 1)[1].split(')', 1)[0])
	return addresses

def read_history(path, start=0):
	'''
	The complete lines of a history file from byte offset start.

	Returns:
		tuple: (lines, offset after the last complete line, inode or None)
	'''
	try:
		with open(path, 'rb') as f:
			inode = os.fstat(f.fileno()).st_ino
			f.seek(start)
			data = f.read()
	except OSError:
		return [], start, None
	cut = data.rfind(b'\n') + 1
	text = data[:cut].decode('utf-8', 'surrogateescape')
	return [line for line in text.split('\n') if line], start + cut, inode

def _is_ip(text):
	import ipaddress
	try:
		ipaddress.ip_address(text)
		return True
	except ValueError:
		return False

def _in_environ(name):
	'''Whether name is an environment variable. A name the locale cannot encode (Python 3.6 in the C locale) is none.'''
	try:
		return name in os.environ
	except UnicodeEncodeError:
		return False

_ALIAS_VALUE_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-,[]@*?:$ \t')
# An alias of more hosts than this, a /16 network's, is left out of the index. With that many the build takes 1.4 s, with four times as
# many 29 s (mssh's compaction takes the most), with a million minutes, each time the env file changes; and each TAB reads them all
ALIAS_HOSTS_LIMIT = 1 << 16

def collect_aliases(mssh, history_tokens, known):
	'''
	Host aliases: env file variables that look like host lists, and environment variables used as hosts.

	An env file variable counts when it was used as a host, when its value, of one word, holds a ","
	or a range, or when everything it expands to is an IP address or a known host. Values with other
	characters (paths, prompts, ...) never count, nor does a network: a no_proxy's or a SUBNET's
	addresses would stand at TAB in place of the few hosts known in it. A variable whose name says
	that it holds a secret (MYPASS='hunter2,x9') counts only once it was used as a host.

	Returns:
		dict: name -> (source, member host names, the user each member is written with or '')
	'''
	import re
	def expand(name):
		'''(member host names, their users, no password behind a ":"): mssh keeps a member's user@ over -u. None of an alias past ALIAS_HOSTS_LIMIT.'''
		members, users = [], []
		expanded = mssh.expand_hostnames_local([name])[0]
		for member in expanded if len(expanded) <= ALIAS_HOSTS_LIMIT else ():
			user, _, host = member.rpartition('@')
			members.append(host)
			users.append(user.partition(':')[0])
		return members, users
	aliases = {}
	try:
		variables = mssh.readEnvFromFile()
	except Exception:
		variables = {}
	for name, value in variables.items():
		if not name.isidentifier() or not value or not set(value) <= _ALIAS_VALUE_CHARS:
			continue
		if name not in history_tokens and re.search('(?i)pass|pwd|secret|token|(?:^|_)key$', name):
			continue
		members, users = expand(name)
		if not members or members == [name]:
			continue
		# (with a blank in it, a value is as often a program's options or a line of text as a list: it says nothing by its "," or "[")
		if name in history_tokens or value.split() == [value] and (',' in value or '[' in value) or all(_is_ip(member) or member in known for member in members):
			aliases[name] = ('env_file', members, users)
	for name in history_tokens:
		if name in aliases or not name.isidentifier() or not _in_environ(name):
			continue
		members, users = expand(name)
		if members and members != [name]:
			aliases[name] = ('env', members, users)
	return aliases

def file_signature(path):
	'''[path, inode, size, mtime_ns] of a file, or [path] if it cannot be read.'''
	try:
		st = os.stat(path)
	except OSError:
		return [path]
	return [path, str(st.st_ino), str(st.st_size), str(st.st_mtime_ns)]

def _import_mssh():
	'''
	Import multiSSH3, also when both files were copied somewhere by hand.

	The multiSSH3.py beside this file is loaded from its path and registered as multiSSH3, which
	puts that directory on no sys.path: a file in it named as a standard module (ipaddress.py) would
	hide that module from multiSSH3's own imports. With no such file beside this one, multiSSH3 is
	imported as installed.
	'''
	if 'multiSSH3' in sys.modules:
		return sys.modules['multiSSH3']
	path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'multiSSH3.py')
	if not os.path.isfile(path):
		import multiSSH3
		return multiSSH3
	import importlib.util
	spec = importlib.util.spec_from_file_location('multiSSH3', path)
	module = importlib.util.module_from_spec(spec)
	sys.modules['multiSSH3'] = module
	try:
		spec.loader.exec_module(module)
	except BaseException:
		sys.modules.pop('multiSSH3', None)
		raise
	return module

#%% ------------ Building the index ----------------
MAX_RECORDS = 50000
RANGE_MEMBERS_LIMIT = 4096   # a range typed before adds its members as hosts up to this many
# as multiSSH3._HOSTS_PER_NAME_LIMIT, a test compares them: mssh rejects a name that stands for more. A copy, as importing multiSSH3
# in each query to ask takes 36 ms where the engine takes 11
HOSTS_PER_NAME_LIMIT = 1 << 20

def serialize_knowledge(memory):
	'''
	The features, records, postings and feature weight rows of the heaviest MAX_RECORDS records.

	Returns:
		tuple: (features, record rows, posting rows, fweights row, fcounts row, flast row)
	'''
	records = sorted(memory.records, key=lambda record: -record[0])[:MAX_RECORDS]
	features = sorted({feature for _, record_features in records for feature in record_features if safe_field(feature)})
	feature_id = {feature: number for number, feature in enumerate(features)}
	record_rows = []
	postings = [[] for _ in features]
	weights = [0.0] * len(features)
	for rid, (weight, record_features) in enumerate(records):
		ids = sorted(feature_id[feature] for feature in record_features if feature in feature_id)
		record_rows.append(['%.6g' % weight] + [str(number) for number in ids])
		for number in ids:
			postings[number].append(str(rid))
			weights[number] += weight
	uses = [memory.feature_uses(feature) for feature in features]
	return (features, record_rows, postings, ['%.6g' % weight for weight in weights],
		[str(count) for count, _ in uses], [str(last) for _, last in uses])

# The options that leave ssh's way to a host as it is: which hosts, as which user, by which ssh with which options. On a line that gives
# others TAB does not ask the host for its file names (remote_question): -ea, -pre, -X, -11, --config_file, --script, those
# for env files (they say what an alias stands for), and those of lines that run nothing. Nor on one with --host_file, which is among these
# as a config may set one for all runs (_asks_as_the_run). An option in neither list fails a test
# (tests/test_complete_remote.py, which holds the others); one the engine does not know is one of the others
ASK_DESTS = frozenset(('username', 'password', 'identity_file', 'use_key', 'file', 'file_sync', 'scp', 'gather_mode', 'timeout',
	'use_script_timeout', 'repeat', 'interval', 'ipmi', 'ipmi_interface_ip_prefix', 'ipmi_username', 'ipmi_password', 'ipmi_args', 'ipmi_method',
	'ipmi_retry_lockout_time', 'no_watch', 'window_width', 'window_height', 'single_window', 'error_only', 'no_output', 'return_zero',
	'max_connections', 'json', 'success_hosts', 'greppable', 'skip_unreachable', 'unavailable_host_expiry', 'debug', 'copy_id',
	'no_history', 'history_file', 'encoding', 'diff_display_threshold', 'force_truecolor', 'host_file'))

def _given_by_config(mssh):
	'''The options of _NO_REMOTE_COMMAND that mssh's config gives every line (index builder side): the words behind the hosts are no command then.'''
	return [dest for dest, given in (('file_sync', mssh.DEFAULT_FILE_SYNC), ('ipmi', mssh.DEFAULT_IPMI)) if given]

def _asks_as_the_run(mssh, parser):
	'''
	Whether mssh's config leaves ssh's way to a host as it is (index builder side): it turns on none of the options outside ASK_DESTS
	(DEFAULT_EXTRA_ARGS, a list too, is -ea's default), and mssh runs the ssh the PATH finds, not one of its own (_sshPath).
	'''
	import argparse
	import shutil
	ssh = mssh._binPaths.get('ssh')
	return bool(ssh) and ssh == shutil.which('ssh') and all(not action.default or action.default == argparse.SUPPRESS
		for action in parser._actions if action.option_strings and action.dest not in ASK_DESTS)

def build_index(directory, now=None, mssh=None):
	'''
	Read every source and write the index into directory.

	Returns:
		str: The index path
	'''
	now = time.time() if now is None else now
	mssh = mssh or _import_mssh()
	parser = mssh.get_parser()
	spec = spec_from_parser(parser)
	history_path = os.path.expanduser(mssh.DEFAULT_HISTORY_FILE)
	lines, offset, inode = read_history(history_path)
	flag_sets, flag_defaults = flag_settings(parser)
	memory = MemoryKnowledge()
	# (as many hosts as mssh makes of a name: an alias's members, one of any other)
	memory.add_history(lines, spec, now, _states_the_default(spec, flag_sets, flag_defaults),
		lambda name: len(mssh.expand_hostnames_local([name])[0]))
	features, record_rows, postings, fweights, fcounts, flast = serialize_knowledge(memory)
	history_tokens = {feature[2:] for feature in features if feature.startswith('t:')}
	hosts = {}
	def add(name, source, address=''):
		# mssh splits a hosts word where a separator is: a name holding one (machine/.host in
		# systemd's ssh config) is never one host, nor is a network, which groups would write as 10.0.[0-1].0/24: mssh reads no such text
		if not name or not safe_field(name) or '/' in name or not _host_word().fullmatch(name):
			return
		entry = hosts.setdefault(name, [0, ''])
		entry[0] |= source
		if address and not entry[1]:
			entry[1] = address
	# mssh's own reading, so the names marked as from the hosts file are the ones it finds there
	for name, address in mssh.read_hosts_file(mssh.DEFAULT_HOST_FILE).items():
		add(name, SRC_HOSTS_FILE, address)
	ssh_names, users, ssh_paths, controls, execs = set(), set(), [], set(), set()
	# (ssh finds the user's config and the known hosts by the account, not by HOME, and what that config includes by HOME. The last is mssh's own, where
	# ssh puts each host that mssh connects to while host keys are not checked)
	user_config, *known_hosts = map(mssh._ssh_expanded_path, ('~/.ssh/config', '~/.ssh/known_hosts', mssh._KNOWN_HOSTS_FILE))
	read_ssh_config(user_config, os.path.expanduser('~/.ssh'), ssh_names, users, ssh_paths, controls, execs)
	read_ssh_config('/etc/ssh/ssh_config', '/etc/ssh', ssh_names, users, ssh_paths, controls, execs)
	for name in ssh_names:
		add(name, SRC_SSH_CONFIG)
	for path in known_hosts:
		for name in read_known_hosts(path):
			add(name, SRC_KNOWN_HOSTS)
	for address in read_arp():
		add(address, SRC_ARP, address)
	aliases = collect_aliases(mssh, history_tokens, set(hosts) | history_tokens)
	for name in history_tokens:
		if name in aliases:
			continue
		if '[' in name:
			# the members of a range typed before, so they complete one by one (e.g. for -X)
			members = expand_ranges(name, limit=RANGE_MEMBERS_LIMIT)
			if members != [name]:
				for member in members:
					add(member, SRC_HISTORY)
			continue
		add(name, SRC_HISTORY)
	for _, members, _ in aliases.values():
		for member in members:
			add(member, SRC_ALIAS)
	names = sorted(hosts)
	host_number = {name: number for number, name in enumerate(names)}
	alias_names = sorted(aliases)
	alias_rows = []
	# the user of each member in alias_rows, '' for none; a row without any is left empty
	alias_user_rows = []
	for name in alias_names:
		source, members, member_users = aliases[name]
		kept = [(member, user) for member, user in zip(members, member_users) if member in host_number]
		alias_rows.append([source] + [str(host_number[member]) for member, _ in kept])
		alias_user_rows.append([user for _, user in kept] if any(user for _, user in kept) else [])
	group_rows = []
	for text in mssh.compact_hostnames_local(names):
		if '[' in text and safe_field(text):
			members = [host_number[member] for member in getattr(mssh, '__expand_hostname')(text, validate=False) if member in host_number]
			if len(members) > 1:
				group_rows.append([text] + [str(number) for number in sorted(members)])
	env_files = [os.path.expanduser(os.path.expandvars(path)) for path in (mssh._env_files or mssh.DEFAULT_ENV_FILES)]
	sources = [history_path, mssh.DEFAULT_HOST_FILE, user_config, '/etc/ssh/ssh_config'
		] + known_hosts + ssh_paths + env_files + [os.path.expanduser(path) for path in mssh.CONFIG_FILE_CHAIN]
	sources += [os.path.abspath(mssh.__file__), os.path.abspath(__file__)]
	seen = set()
	source_rows = []
	for path in sources:
		# (a relative one, as a config may give for the env files and the hosts file, names another file in each folder: a query would never
		# find it as the build, run from "/", did, and every TAB would start a rebuild)
		if os.path.isabs(path) and path not in seen and safe_field(path):
			seen.add(path)
			source_rows.append(file_signature(path))
	header = {
		'built': repr(now),
		'arp_at': repr(now),
		'engine': version,
		'mssh_version': str(getattr(mssh, 'version', '')),
		'history': history_path,
		'history_offset': str(offset),
		'history_ino': str(inode or ''),
	}
	sections = [
		('spec', spec.to_rows()),
		# asks: whether TAB may ask a host for its file names: ssh shares connections here, mssh's config leaves ssh's way as it is, and ssh -G
		# would run no command of the config's but those of mssh's own block, which look at local folders, and `true` (FreeIPA's client writes
		# `Match exec true` into the system's ssh config of every machine it enrols)
		('config', [['users'] + sorted(user for user in users if safe_field(user))] + _flag_rows(flag_sets, flag_defaults)
			+ [['asks', str(int(bool(controls) and execs <= {'Match exec true'}.union(line.strip() for line in mssh._control_master_block().split('\n'))
				and _asks_as_the_run(mssh, parser)))], ['given'] + _given_by_config(mssh), ['route'] + _config_route(mssh, parser)]),
		('sources', source_rows),
		('features', [features]),
		('fweights', [fweights]),
		('fcounts', [fcounts]),
		('flast', [flast]),
		('postings', postings),
		('records', record_rows),
		('host_names', [names]),
		('host_meta', [[str(hosts[name][0]), hosts[name][1]] for name in names]),
		('alias_names', [alias_names]),
		('aliases', alias_rows),
		('alias_users', alias_user_rows),
		('groups', group_rows),
		# option combinations main() ignores: [option, kind, why, others...]
		('no_effect', [[option, kind, why] + list(others) for option, kind, others, why in mssh.OPTION_NO_EFFECT]),
	]
	path = os.path.join(directory, INDEX_NAME)
	write_nsv(path, header, sections)
	return path

#%% ------------ Freshness ----------------
TAIL_LIMIT_BYTES = 64 * 1024
TAIL_LIMIT_ENTRIES = 500
ARP_TTL = 300.0
LOCK_NAME = 'complete-index.lock'
FAILED_NAME = 'complete-index.failed'  # touched by a rebuild that failed: the next starts RETRY_AFTER later
RETRY_AFTER = 60.0
FIRST_BUILD_BUDGET = 2.0    # seconds the picker and the editor (no deadline) wait for the first index
FIRST_BUILD_RESERVE = 0.1   # a query stops waiting for the first index this long before its deadline

def check_freshness(index, now):
	'''
	Whether the index still matches its sources, and the history lines it lacks.

	Returns:
		tuple: ('fresh' | 'rebuild', history lines appended since the index was built).
			Such lines make the index stale: a range or an alias in them, used for the first time, is known only to a rebuilt one. They are
			given where they are few enough to merge in memory and the history file is the one indexed: the first query after a run knows it.
	'''
	history = index.header.get('history', '')
	stale = False
	for number in range(index.count('sources')):
		row = index.row('sources', number)
		if row and row[0] != history and file_signature(row[0]) != row:
			stale = True
			break
	try:
		stale = stale or now - float(index.header.get('arp_at', '0')) > ARP_TTL
	except ValueError:
		stale = True
	try:
		offset = int(index.header.get('history_offset', '0'))
	except ValueError:
		return 'rebuild', []
	try:
		st = os.stat(history)
	except OSError:
		return ('rebuild', []) if offset or stale else ('fresh', [])
	if str(st.st_ino) != index.header.get('history_ino', '') and offset:
		return 'rebuild', []
	if st.st_size < offset:
		return 'rebuild', []
	if st.st_size - offset > TAIL_LIMIT_BYTES:
		return 'rebuild', []
	lines, _, _ = read_history(history, offset)
	if len(lines) > TAIL_LIMIT_ENTRIES:
		return 'rebuild', []
	return 'rebuild' if stale or lines else 'fresh', lines

def rebuild_failed(directory):
	"""Whether the last rebuild failed, less than RETRY_AFTER ago (a failure that repeats, a full runtime
	directory or multiSSH3.py missing, would otherwise cost a full rebuild on every query)."""
	try:
		return time.time() - os.stat(os.path.join(directory, FAILED_NAME)).st_mtime < RETRY_AFTER
	except OSError:
		return False

def _spawn_detached(directory, lock_name, command):
	"""
	Start `mssh-complete <command>` detached unless one is running. Returns whether one was started.

	It inherits the flock taken here on the lock file and holds it until it exits, however it ends: the
	kernel releases it, so no lock is ever stale or taken over, and one runs at a time.
	"""
	import subprocess
	try:
		fd = os.open(os.path.join(directory, lock_name), os.O_WRONLY | os.O_CREAT, 0o600)
	except OSError:
		return False
	try:
		if fcntl:
			fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		subprocess.Popen(module_command() + [command], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
			stderr=subprocess.DEVNULL, pass_fds=(fd,) if fcntl else (), start_new_session=True, cwd='/')
		return True
	except OSError as e:
		# held by one running (EWOULDBLOCK), or it could not start
		_debug(lambda: 'not starting {}: {!r}'.format(command, e))
		return False
	finally:
		os.close(fd)

def spawn_rebuild(directory):
	"""Start a detached `rebuild` unless one is running or the last one failed. Returns whether one was started."""
	return not rebuild_failed(directory) and _spawn_detached(directory, LOCK_NAME, 'rebuild')

def _load_index(path):
	try:
		return NsvIndex.load(path)
	except (OSError, IndexCorrupt, ValueError) as e:
		_debug(lambda: 'index not usable: {!r}'.format(e))
		return None

def load_for_query(directory, now, deadline=None):
	'''
	The index to answer from and the history lines it is missing.

	Starts a rebuild when the index is stale. Without an index, starts the first build and waits for
	it up to FIRST_BUILD_BUDGET; with a deadline (time.monotonic()), only until FIRST_BUILD_RESERVE
	before it: the shell stops waiting at its deadline, so the query then answers without the index
	while the build goes on. It stops waiting when that build failed (the next one starts RETRY_AFTER
	later).

	Returns:
		tuple: (NsvIndex or None, history tail lines)
	'''
	path = os.path.join(directory, INDEX_NAME)
	index = _load_index(path)
	if index is None:
		spawn_rebuild(directory)
		until = time.monotonic() + FIRST_BUILD_BUDGET
		if deadline is not None:
			until = min(until, deadline - FIRST_BUILD_RESERVE)
		while index is None and not rebuild_failed(directory):
			left = until - time.monotonic()
			if left <= 0:
				break
			time.sleep(min(0.02, left))
			if os.path.exists(path):
				index = _load_index(path)
		if index is None:
			return None, []
	state, tail = check_freshness(index, now)
	if state == 'rebuild':
		spawn_rebuild(directory)
	return index, tail

#%% ------------ Host state ----------------
HOST_STATE_NAME = 'host-state.tsv'
# mssh's unreachable list in its runtime directory, as multiSSH3._UNAVAILABLE_HOSTS_FILE names it (read_unavailable)
UNAVAILABLE_NAME = 'unavailable_hosts.v2.csv'
# what mssh's last runs left, as multiSSH3._JUST_USED_FILE and _LAST_FAILED_FILE name them (read_just_used, read_last_failed)
JUST_USED_NAME = 'just-used.v1'
LAST_FAILED_NAME = 'last-failed.v1'
# seconds the hosts that failed are offered: in the history tests/replay.py was tuned with, most hosts arguments used again came within an hour
LAST_FAILED_SHOWN = 3600.0
PROBE_QUEUE_NAME = 'probe-queue'
PROBE_LOCK_NAME = 'probe.lock'
VALIDITY_FRESH = 600.0  # seconds a valid / invalid answer stays fresh
UNSURE_FRESH = 60.0     # seconds an unsure answer stays fresh
PING_FRESH = 60.0       # seconds a ping result stays fresh (a host on the line is pinged again after)
ANSWER_KEEP = 86400.0   # seconds the prober keeps when a host last answered ping, at least (answer_horizon)
ANSWER_ROWS = 10000     # at most this many hosts are kept only for when they last answered, the latest (prune_host_states)

def boot_id():
	'''An identifier of the current boot, or None where the system has none.'''
	try:
		with open('/proc/sys/kernel/random/boot_id') as f:
			return f.read().strip() or None
	except OSError:
		return None

class HostState(object):
	'''
	What the prober learned about one host. Times are wall-clock seconds.

	validity: 'valid', 'invalid' or 'unsure' (multiSSH3.host_validity), '' when never checked;
	ping: 'answer', 'silent', 'none' (could not ping) or '' when never pinged;
	answered_at: when the host last answered ping (0 when never).
	'''
	__slots__ = ('validity', 'checked_at', 'ping', 'pinged_at', 'answered_at')

	def __init__(self, validity='', checked_at=0.0, ping='', pinged_at=0.0, answered_at=0.0):
		self.validity = validity
		self.checked_at = checked_at
		self.ping = ping
		self.pinged_at = pinged_at
		self.answered_at = answered_at

	def fresh_validity(self, now):
		'''The validity while it is fresh, else ''.'''
		limit = UNSURE_FRESH if self.validity == 'unsure' else VALIDITY_FRESH
		return self.validity if self.validity and now - self.checked_at <= limit else ''

	def fresh_ping(self, now):
		'''The ping result while it is fresh, else ''.'''
		return self.ping if self.ping and now - self.pinged_at <= PING_FRESH else ''

def needs_probe(state, now):
	'''Whether the prober must look at a host: its validity is not fresh, or it may be pinged and its ping is not.'''
	if state is None:
		return True
	validity = state.fresh_validity(now)
	return not validity or (validity != 'invalid' and not state.fresh_ping(now))

def prune_host_states(states, now, horizon):
	'''
	The states worth writing down (host -> HostState, the same objects): those with a fresh validity
	or ping, which queries use as they are, and of the rest the ANSWER_ROWS hosts that answered
	ping latest, within horizon seconds. The prober carries a host's last answer into its next ping,
	which is called unreachable when silent and that answer is within the ping expiry. A state left
	out is as good as none: never answered, or longer ago than any expiry the horizon allows for.
	'''
	kept = {}
	answered = []
	for host, state in states.items():
		if state.fresh_validity(now) or state.fresh_ping(now):
			kept[host] = state
		elif state.answered_at and now - state.answered_at <= horizon:
			answered.append((-state.answered_at, host))
	answered.sort()
	for _, host in answered[:ANSWER_ROWS]:
		kept[host] = states[host]
	return kept

_VALIDITIES = ('valid', 'invalid', 'unsure')
_PINGS = ('', 'answer', 'silent', 'none')

def read_host_states(directory):
	'''host -> HostState from host-state.tsv; {} for a missing, foreign or other-boot file.'''
	try:
		with open(os.path.join(directory, HOST_STATE_NAME), encoding='utf-8', errors='surrogateescape') as f:
			lines = f.read().split('\n')
	except OSError:
		return {}
	head = lines[0].split(',', 1)
	if len(head) != 2 or head[0] != '#boot_id':
		return {}
	current = boot_id()
	if current and head[1] != current:
		return {}
	states = {}
	for line in lines[1:]:
		fields = line.split('\t')
		if len(fields) != 6 or not fields[0] or fields[1] not in _VALIDITIES or fields[3] not in _PINGS:
			continue
		try:
			states[fields[0]] = HostState(fields[1], float(fields[2]), fields[3], float(fields[4]), float(fields[5]))
		except ValueError:
			continue
	return states

def write_host_states(directory, states):
	'''Replace host-state.tsv with states (host -> HostState), atomically.'''
	import tempfile
	lines = ['#boot_id,{}'.format(boot_id() or '')]
	for host in sorted(states):
		state = states[host]
		lines.append('\t'.join([host, state.validity, repr(float(state.checked_at)), state.ping,
			repr(float(state.pinged_at)), repr(float(state.answered_at))]))
	fd, temporary = tempfile.mkstemp(prefix='.host-state.', dir=directory)
	try:
		# (a host is a word of the line, whose bytes need not be UTF-8)
		with os.fdopen(fd, 'w', encoding='utf-8', errors='surrogateescape') as f:
			f.write('\n'.join(lines) + '\n')
		os.replace(temporary, os.path.join(directory, HOST_STATE_NAME))
	except BaseException:
		try:
			os.unlink(temporary)
		except OSError:
			pass
		raise

def read_unavailable(directory):
	'''
	The hosts mssh's unreachable list (UNAVAILABLE_NAME) holds now: failed in a recent run, the time each stops being skipped
	(time.time() seconds) not passed. The rule of multiSSH3._read_unavailable_hosts_file, which queries do not import: with the
	clock now before the time the file says it was written (set back since), each host keeps the time it had left then.
	'''
	try:
		with open(os.path.join(directory, UNAVAILABLE_NAME), encoding='utf-8', errors='replace') as f:
			lines = f.read().split('\n')
	except OSError:
		return frozenset()
	# (every query reads it, so little is done line by line, and each time, one for the hosts of a run, is read once: 1.6 ms of CPU for
	# 10,000 hosts, where a loop that checked and read every line took 9. isdecimal is true only of what int takes)
	entries = {name: expiry for name, _, expiry in map(str.partition, lines, itertools.repeat(','))}
	entries.pop('', None)
	written = entries.pop('#written', '')
	# (with the clock now before the time written, each host keeps the time it had left then)
	after = max(time.time(), int(written) if written.isdecimal() else 0)
	live = {expiry for expiry in set(entries.values()) if expiry.isdecimal() and int(expiry) > after}
	return frozenset(itertools.compress(entries, map(live.__contains__, entries.values())))

def read_just_used(directory, now):
	'''
	The hosts arguments of mssh's last runs that logged in (multiSSH3.record_just_used, which alone writes the file, whole, in the private
	directory), with the unix time each run ended: those of the last JUST_USED_WINDOW seconds, or as far ahead of now (a clock set back since).
	'''
	try:
		with open(os.path.join(directory, JUST_USED_NAME), encoding='utf-8', errors='replace') as f:
			rows = [row.partition('\t') for row in f.read().split('\n')]
	except OSError:
		return {}
	return {hosts: int(when) for when, _, hosts in rows if when.isdecimal() and abs(now - int(when)) < JUST_USED_WINDOW}

def read_last_failed(directory, now):
	'''
	The hosts that mssh's last run with failures left for the Ctrl-R menu (multiSSH3.record_failed_hosts, which alone writes the file, whole,
	in the private directory): (hosts argument, seconds since), or None: no file, an empty one, or one written more than LAST_FAILED_SHOWN
	seconds ago or ahead of now (a clock set back since). A time a little ahead counts as now.
	'''
	if directory is None:
		return None
	try:
		with open(os.path.join(directory, LAST_FAILED_NAME), encoding='utf-8', errors='replace') as f:
			seconds = now - os.fstat(f.fileno()).st_mtime
			text = f.read().rstrip('\n')
	except OSError:
		return None
	return (text, seconds) if text and abs(seconds) <= LAST_FAILED_SHOWN else None

def _queueable(host):
	return bool(host) and '\t' not in host and not _has_control(host)

def queue_probes(directory, hosts):
	'''
	Append hosts to the probe queue in one write (queries do this; the prober takes them).

	Hosts already waiting in the queue are left out: a query for a long range repeats on every
	keystroke.
	'''
	path = os.path.join(directory, PROBE_QUEUE_NAME)
	try:
		with open(path, encoding='utf-8', errors='surrogateescape') as f:
			waiting = set(f.read().split('\n'))
	except OSError:
		waiting = set()
	new = []
	for host in hosts:
		if _queueable(host) and host not in waiting:
			waiting.add(host)
			new.append(host)
	if not new:
		return
	data = ''.join(host + '\n' for host in new)
	fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
	try:
		os.write(fd, data.encode('utf-8', 'surrogateescape'))
	finally:
		os.close(fd)

def take_probe_queue(directory):
	'''
	Empty the probe queue and return its hosts, newest first, each once.

	The queue is renamed before it is read: a query appending meanwhile starts a new queue. A host
	lost to that race is queued again by the next query that finds it without a fresh answer.
	'''
	path = os.path.join(directory, PROBE_QUEUE_NAME)
	taken = path + '.taken'
	try:
		os.replace(path, taken)
	except OSError:
		return []
	try:
		with open(taken, encoding='utf-8', errors='surrogateescape') as f:
			lines = f.read().split('\n')
	except OSError:
		lines = []
	try:
		os.unlink(taken)
	except OSError:
		pass
	hosts = []
	for host in reversed(lines):
		if _queueable(host) and host not in hosts:
			hosts.append(host)
	return hosts

#%% ------------ Prober ----------------
PROBE_RUN_LIMIT = 120.0  # seconds one prober run may last; the next query starts another for what is left
PING_OPTIONS = ('-i0.2', '-W1', '-q')
PING_COMMAND = ('ping', '-c2') + PING_OPTIONS
PING_TIMEOUT = 10   # seconds: PING_COMMAND is done in about one, unless its own name lookup hangs
PING_LOOPBACK = '127.0.0.1'  # pinged once a run, to tell whether ping works here at all
DNS_TIMEOUT = 2.0

def _out_of_resources(error):
	'''Whether error says the system is out of descriptors or processes (a smaller batch may work).'''
	import errno
	return isinstance(error, OSError) and error.errno in (errno.EMFILE, errno.ENFILE, errno.EAGAIN)

def probe_parallelism(mssh):
	'''
	How many hosts the prober checks at once: mssh's own rule for parallel ssh sessions (the mssh
	config's DEFAULT_MAX_CONNECTIONS, default 4 x CPUs, clamped by the open-file limit), halved
	while the 1-minute load average is at or above the CPU count; never below 4.
	'''
	try:
		parallel = int(mssh._normalize_max_connections(mssh.DEFAULT_MAX_CONNECTIONS))
	except Exception:
		parallel = 4 * (os.cpu_count() or 1)
	try:
		if os.getloadavg()[0] >= (os.cpu_count() or 1):
			parallel //= 2
	except (AttributeError, OSError):
		pass
	return max(parallel, 4)

def ping_works():
	'''
	Whether ping can work here at all, from one ping of the loopback address with the prober's
	options. Without permission (no CAP_NET_RAW, a group outside net.ipv4.ping_group_range) ping
	fails for every host, yet no one host's failure tells: iputils ping exits 2 both for that and
	for a name it cannot resolve, busybox ping 1 both for that and for silence, and their messages
	are translated. The loopback address needs no name lookup, so a failure there with a message,
	or with an exit code other than 1 (silence), means ping cannot work. A loopback that is silent
	without saying why (a firewall dropping ICMP) leaves ping on, as does a check that cannot
	finish for now (out of descriptors or processes, out of time).
	'''
	import subprocess
	argv = [PING_COMMAND[0], '-c1'] + list(PING_OPTIONS) + [PING_LOOPBACK]
	try:
		result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=PING_TIMEOUT)
	except subprocess.TimeoutExpired:
		return True
	except OSError as e:
		# out of resources says nothing yet; otherwise there is no ping command, or one we may not run
		return _out_of_resources(e)
	return result.returncode == 0 or (result.returncode == 1 and not result.stderr.strip())

def ping_host(host):
	'''
	'answer' or 'silent' after two pings; 'none' when ping fails otherwise (a name it cannot
	resolve; run_probe finds out first whether ping works at all, see ping_works) or runs out of
	time (stuck on its name lookup: a slow DNS server says nothing about the host). Raises
	FileNotFoundError without a ping command, OSError when out of descriptors or processes.
	'''
	import subprocess
	argv = list(PING_COMMAND) + (['-6'] if ':' in host else []) + [host]
	try:
		code = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=PING_TIMEOUT).returncode
	except subprocess.TimeoutExpired:
		return 'none'
	except FileNotFoundError:
		raise
	except OSError as e:
		if _out_of_resources(e):
			raise
		return 'none'
	return {0: 'answer', 1: 'silent'}.get(code, 'none')

def answer_horizon(mssh):
	'''
	Seconds the prober keeps when a host last answered ping: the longest ping expiry it can see
	($MSSH_COMPLETE_PING_TTL, mssh's unreachable host expiry from the mssh config), and ANSWER_KEEP
	at least, for -uhe on a line, which it cannot.
	'''
	horizon = ANSWER_KEEP
	ttl = os.environ.get('MSSH_COMPLETE_PING_TTL', '')
	if _is_digits(ttl):
		horizon = max(horizon, float(ttl))
	try:
		horizon = max(horizon, float(mssh.DEFAULT_UNAVAILABLE_HOST_EXPIRY))
	except (AttributeError, TypeError, ValueError):
		pass
	return horizon

def _probe_batch(mssh, hosts, states, now, ping_available):
	'''
	Check and ping hosts at once, one thread each, updating states (host -> HostState).

	Returns:
		list: the hosts that could not be checked for lack of descriptors or processes, in order
	'''
	import threading
	retry = []
	guard = threading.Lock()

	def check(host):
		state = states.get(host) or HostState()
		try:
			if not state.fresh_validity(now()):
				state.validity, state.checked_at = mssh.host_validity(host, timeout=DNS_TIMEOUT), now()
			if state.validity != 'invalid' and not state.fresh_ping(now()):
				answer = 'none'
				if ping_available[0]:
					try:
						answer = ping_host(host)
					except FileNotFoundError:
						ping_available[0] = False
				state.ping, state.pinged_at = answer, now()
				if answer == 'answer':
					state.answered_at = state.pinged_at
		except Exception as e:
			if _out_of_resources(e):
				with guard:
					retry.append(host)
			else:
				_debug(lambda: 'probing {} failed: {!r}'.format(host, e))
			return
		with guard:
			states[host] = state

	threads = []
	for number, host in enumerate(hosts):
		thread = threading.Thread(target=check, args=(host,), daemon=True)
		try:
			thread.start()
		except RuntimeError:
			# no more threads: the rest waits for a smaller batch
			retry.extend(hosts[number:])
			break
		threads.append(thread)
	for thread in threads:
		thread.join()
	return sorted(retry, key=hosts.index)

def run_probe(directory, now=time.time, limit=PROBE_RUN_LIMIT):
	'''
	One prober run, at low CPU priority: check the queued hosts, newest first, recording what is
	learned in host-state.tsv after each batch (without what no query can use any more:
	prune_host_states), until the queue is empty or limit seconds have passed. Hosts left over go
	back into the queue. Never connects to a host itself: only DNS, ssh -G (which reads the ssh
	config, running the commands of its Match exec lines) and ping.

	Returns:
		dict: {'checked': hosts looked at, 'parallel': hosts checked at once at the end}
	'''
	try:
		os.nice(10)
	except (AttributeError, OSError):
		pass
	mssh = _import_mssh()
	parallel = probe_parallelism(mssh)
	horizon = answer_horizon(mssh)
	started = now()
	checked = 0
	ping_available = None
	while now() - started < limit:
		hosts = take_probe_queue(directory)
		if not hosts:
			break
		states = read_host_states(directory)
		moment = now()
		todo = [host for host in hosts if needs_probe(states.get(host), moment)]
		while todo:
			if now() - started >= limit:
				queue_probes(directory, todo[::-1])
				return {'checked': checked, 'parallel': parallel}
			if ping_available is None:
				# once a run, and only once there is a host to check
				ping_available = [ping_works()]
			batch, todo = todo[:parallel], todo[parallel:]
			retry = _probe_batch(mssh, batch, states, now, ping_available)
			checked += len(batch) - len(retry)
			write_host_states(directory, prune_host_states(states, now(), horizon))
			if retry:
				if parallel == 1:
					queue_probes(directory, (retry + todo)[::-1])
					return {'checked': checked, 'parallel': parallel}
				parallel = max(parallel // 2, 1)
				todo = retry + todo
	return {'checked': checked, 'parallel': parallel}

def spawn_probe(directory):
	'''Start a detached `probe` unless one is running. Returns whether one was started.'''
	return _spawn_detached(directory, PROBE_LOCK_NAME, 'probe')

#%% ------------ Diagnostics ----------------
DIAGNOSTIC_KINDS = ('command', 'unknown', 'range', 'unreachable', 'options')  # the order warnings are shown in
MAX_MESSAGE = 160
WARNING_ASKS = (0.3, 1.0, 3.0)  # seconds after an answer with the prober still working when a frontend asks again

class Diagnostic(object):
	'''A warning about part of an mssh line: line[start:end] is marked, message says why.'''
	__slots__ = ('start', 'end', 'kind', 'message')

	def __init__(self, start, end, kind, message):
		self.start = start
		self.end = end
		self.kind = kind
		self.message = message

	def __repr__(self):
		return 'Diagnostic({}, {}, {!r}, {!r})'.format(self.start, self.end, self.kind, self.message)

def _punctuation(unicode):
	'''The dash and the ellipsis messages use: typographic on a UTF-8 terminal (unicode), ASCII elsewhere.'''
	return (' — ', '…') if unicode else (' - ', '...')

def _shell_operator(raw, index=0):
	'''
	Where a word as typed holds an unquoted "<" or ">", from raw[index], which is outside a quote, or starts a comment (-1: none).
	'''
	if raw.startswith('#') and not index:
		return 0
	while index < len(raw):
		char = raw[index]
		if char == '\\':
			index += 2
		elif char == "'" or (char == '$' and raw[index + 1:index + 2] == "'"):
			# '...' ends at the next quote, $'...' at the next one not escaped
			index = raw.find("'", index + 1) if char == "'" else index + 2
			while char == '$' and 0 <= index < len(raw) and raw[index] != "'":
				index += 2 if raw[index] == '\\' else 1
			if index < 0 or index >= len(raw):
				return -1
			index += 1
		elif char == '"':
			index += 1
			while index < len(raw) and raw[index] != '"':
				index += 2 if raw[index] == '\\' else 1
			index += 1
		elif char in '<>':
			return index
		else:
			index += 1
	return -1

def _in_redirection(text, index):
	'''
	Whether the "&" or "|" at text[index] is part of a redirection as bash reads one, not a separator: &> &>> >& <& >| (2>&1,
	&>file, >|file), and zsh's >>&, >>|, &>|, >&| and >>&| (bash refuses them: read so in every shell, as the other zsh forms are). An
	"&" anywhere else ends a command, one before a "<" too: `ls &</dev/null mssh ...` is two commands. A test of the characters next
	to the "&" or "|", not a list of forms: an escaped `\\>` in front of one reads as the operator's `>` (`\\>&`).
	'''
	before = text[index - 1:index]
	if text[index] == '|':
		return before == '>' or text.endswith('>&', 0, index)
	return before in ('<', '>') or text[index + 1:index + 2] == '>'

def _fd_length(raw):
	'''How long the file descriptor is that a redirection starts raw with: digits (2>) or {name} (bash 4.1, zsh: {fd}>x); 0: none.'''
	cut = len(raw) - len(raw.lstrip('0123456789'))
	if not cut and raw[:1] == '{':
		close = raw.find('}')
		cut = close + 1 if close > 1 and raw[1:close].isidentifier() else 0
	return cut

def _operator_end(raw, at):
	'''
	Where the redirection operator ends that starts at raw[at] ("<", ">" or the "&" of "&>"); its target, if glued, comes after it.
	The operators of bash and zsh: < << <<< <<- <& <> > >> >| >& &> &>>, and zsh's >>& and its clobber forms >! >>! >>| >&! >&| >>&! >>&|
	&>! &>| &>>! &>>|. They are read so in every shell: in bash `>!x` is `>` and the file `!x` (and bash refuses `>&|`), so the word after
	one may be a word mssh gets, which this reading takes for the redirection's target. That costs TAB a slot or a warning.
	'''
	end = at + 1 + (raw[at] == '&')
	if raw[end - 1] == '<':
		return end + (2 if raw[end:end + 2] in ('<<', '<-') else raw[end:end + 1] in ('<', '&', '>'))
	end += raw[end:end + 1] == '>'
	end += raw[end:end + 1] in ('|', '&', '!')
	return end + (raw[end - 1:end] == '&' and raw[end:end + 1] in ('!', '|'))

def _redirection(raw):
	'''
	How many of an mssh's words a redirection that starts the word as typed (raw) takes: the shell takes them out before mssh
	gets its words. 0: the word starts none; 1: it holds its target (2>/dev/null, >out.txt, 2>&1, >&-, &>>log, <<<text, <<EOF); 2:
	it ends in its operator (2>, >>, &>, <<, >!), and its target is the next word. A redirection starts the word, after the digits
	or the {name} of a file descriptor (_fd_length): [n]< [n]> [n]>> [n]>| [n]<> [n]<< [n]<<- [n]<<< [n]>& [n]<& &> &>> and zsh's
	clobber forms (_operator_end; an "&" starts one only as the first character of &> and &>>, with no file descriptor in front,
	bash's `&>`: elsewhere it separates commands, _in_redirection). A quoted or escaped one ('2>x', 2\\>x) is a word, and so is a
	process substitution (<(cat x), >(tee y)). A word with other text in front holds no redirection at its start: _split_redirections
	cuts it there first (-p>/dev/null is -p and >/dev/null).
	'''
	cut = _fd_length(raw)
	first, after = raw[cut:cut + 1], raw[cut + 1:cut + 2]
	if first not in ('<', '>', '&') or (first == '&' and (cut or after != '>')) or after == '(':
		return 0
	return 1 if raw[_operator_end(raw, cut):] else 2

def _cut_redirections(raw):
	'''
	Where bash and zsh cut a word as typed (raw) into the words and redirections it holds: at an unquoted "<", ">" or "&>", so that
	`-p>/dev/null` is the word -p and the redirection >/dev/null, and `2>&1>` the redirection 2>&1 and the redirection >. The text
	before an operator is a word, unless it is the file descriptor of the first operator of the piece (2>, {fd}>: _fd_length). A
	redirection's target is what follows its operator (_operator_end) up to the next operator. Returns where each piece after the
	first starts ([]: none; a word starting with "#" is no command's, a quote or a backslash hides an operator).
	'''
	cuts = []
	start = after = 0    # where the piece being read starts, and where its operator ended: the search goes on from there
	while True:
		at = _shell_operator(raw, after)
		if at < 0 or raw[at] == '#':
			return cuts
		if raw[at] == '>' and raw[at - 1:at] == '&' and at > after:
			at -= 1      # the "&" of &>
		before = raw[start:at]
		if before and (start < after or raw[at] == '&' or _fd_length(before) != len(before)):
			cuts.append(at)
			start = at
		after = _operator_end(raw, at)

def _split_redirections(tokens):
	'''
	The words of a command from the tokens of its line (lex): a token that bash and zsh cut at an unquoted "<", ">" or "&>" is its
	pieces, each as lex gives it, its start in the line where the piece starts (_cut_redirections: `mssh -p>/dev/null hunter2 web1`
	is the words -p, >/dev/null, hunter2, web1; `web1>out` web1 and >out). The words the engine reads are made here: a line's commands
	(_typed_commands) and the word being completed (parse_context).
	'''
	words = []
	for token in tokens:
		raw = token.raw
		cuts = _cut_redirections(raw) if '<' in raw or '>' in raw else []
		if not cuts:
			words.append(token)
			continue
		bounds = [0] + cuts + [len(raw)]
		for begin, end in zip(bounds, bounds[1:]):
			words.extend(Token(piece.text, piece.raw, piece.quoted, piece.open_quote, token.start + begin if token.start >= 0 else -1)
				for piece in lex(raw[begin:end]))
	return words

def _whole_substitutions(line, tokens, start, end):
	'''
	The words tokens, which stand in line from start to end, with a closed substitution that lex cut at its blanks as one word: `$(cat nodes)` is the
	words "$(cat" and "nodes)" to lex, and one for mssh. Its text reads "$" for the substitution, as in _typed_commands. One that is open at the end stays as
	it is: the cursor stands in it.
	'''
	part = line[start:end]
	if '(' not in part and '`' not in part:
		return tokens
	view, _, texts = _outer_view(part)
	# where each closed one stands in line
	spans, at, shift = [], -1, start
	for text in texts:
		at = view.index(_SUBSTITUTED, at + 1)
		spans.append((at + shift, at + shift + len(text)))
		shift += len(text) - 1
	words, number = [], 0
	for token in tokens:
		while number < len(spans) and spans[number][1] <= token.start:
			number += 1
		# (it starts inside one, a piece of the word in front; or it holds one whole that its text would call a command in quotes: $(pwd)/x, "$(which x)/y". The
		# text is read once, below)
		if number < len(spans) and spans[number][0] < token.start + len(token.raw) and (spans[number][0] < token.start or _in_quotes(token.text)):
			first = words.pop().start if spans[number][0] < token.start else token.start
			token = Token(None, line[first:token.start + len(token.raw)], open_quote=token.open_quote, start=first)
		words.append(token)
	for word in words:
		if word.text is None:
			# (the "$" is put in after the reading: in front of a ' it would open a $'...')
			read = lex(_outer_view(word.raw)[0])
			word.text, word.quoted = ''.join(piece.text for piece in read).replace(_SUBSTITUTED, '$'), any(piece.quoted for piece in read)
	return words

# what ends a command of the shell, or starts a command inside one (a "$(" holds a "("): a line holding none of these is one command
_SEPARATOR_CHARS = frozenset('|&;()`\n')
# the characters _outer_view reads: a run of any others is taken as it is, in one step
_WALK_CHARS = frozenset('\\\'"`$();|&')
# what stands in _outer_view's view for each substitution, subshell or backtick expression: a private use character (as CURSOR),
# which no quote or escape reads, so a quote after it opens no $'...' ("$(x)'a\'"); _typed_commands gives the word "$" for it
_SUBSTITUTED = '\ue001'

def _outer_view(line):
	'''
	The line as the command it is in sees it, with what is inside each substitution apart: (view, inner, texts), for any line (the walk never
	gives up). In view every separator the shell reads (; | & &&
	||) is a line break, and every command substitution, subshell and backtick expression is one _SUBSTITUTED (the words it gives the
	command are not known here; inside double quotes only "$(" and a backtick open one, a "(" there is literal); inner holds the text
	inside each of the outermost ones, commands of their own, and texts each one's own text in the line. An "&" or a "|" of a
	redirection as bash reads one (_in_redirection: 2>&1, &>file, >|file) is no separator; any other "&" is one, also before a "<"
	(`ls &</dev/null`). A substitution left open at the line's end ends view where it opens; its text is in inner alone, the last there.
	A "#" starts a comment only at a word's start (after whitespace, a separator or the line's start:
	`web#1`, `a#b` and `a\\ #b` are words), and the comment goes to the line's end, where the next line is a command of its own: it is blanked in
	view (spaces, so view keeps its places), with no separator or substitution read in it. The walk reads no more of the shell's
	grammar than that: no keyword, so a "case" pattern's ")" ends a substitution early.
	'''
	view = []
	inner = []
	texts = []
	levels = []          # the closing character and the quote of each level around the one being read
	close = quote = ''   # of the level being read: ")" or "`", and the quote open in it: ', " or $'
	# where the outermost substitution being read starts in the line and in view, and where the text inside it starts
	opener = mark = opened = index = 0
	escaped = 0      # where the character behind the last escape stands: a "#" there goes on with the word
	length = len(line)
	while index < length:
		char = line[index]
		outer = not levels
		if char not in _WALK_CHARS:
			# a run of characters the walk reads nothing in, taken in one step
			end = index + 1
			while end < length and line[end] not in _WALK_CHARS:
				end += 1
			if outer and not quote:
				at = line.find('#', index, end)
				while at > 0 and (at == escaped or not (line[at - 1].isspace() or line[at - 1] in ';|&(')):
					at = line.find('#', at + 1, end)
				if at >= 0:
					stop = line.find('\n', at)
					stop = length if stop < 0 else stop
					view.append(line[index:at] + ' ' * (stop - at))
					index = stop
					continue
			if outer:
				view.append(line[index:end])
			index = end
			continue
		step = 1
		keep = None      # what the outer command keeps of the characters: they as they are (None), or this
		if quote in ("'", "$'"):
			if char == "'":
				quote = ''
			elif char == '\\' and quote == "$'":
				step = 2
		elif char == '\\':
			step = 2
			# (but for a line break, which the shell takes out: a "#" behind one is read as a comment's start, also where the word goes on there)
			if line[index + 1:index + 2] != '\n':
				escaped = index + 2
		elif char == close == '`' or (char == close == ')' and not quote):
			close, quote = levels.pop()
			keep = ''
			if not levels:
				inner.append(line[opened:index])
				texts.append(line[opener:index + 1])
		elif char == '`' or (char == '(' and not quote) or (char == '$' and line[index + 1:index + 2] == '('):
			step = 2 if char == '$' else 1
			keep = _SUBSTITUTED if outer else ''
			if outer:
				opener, mark, opened = index, len(view), index + step
			levels.append((close, quote))
			close, quote = ('`' if char == '`' else ')'), ''
		elif char == "'" and not quote:
			quote = "'"
		elif char == '$' and line[index + 1:index + 2] == "'" and not quote:
			quote, step = "$'", 2
		elif char == '"':
			quote = '' if quote else '"'
		elif outer and not quote and (char == ';' or (char in '|&' and not _in_redirection(line, index))):
			keep = '\n'
		if outer and keep != '':
			view.append(line[index:index + step] if keep is None else keep)
		index += step
	if levels:
		# left open at the line's end
		del view[mark:]
		inner.append(line[opened:])
	return ''.join(view), inner, texts

def _typed_commands(line, base=0):
	'''
	The commands of a line (typed, or a plain one of the shell's history), cut at the shell's separators, with the words as the shell
	makes them (_split_redirections) and no comment's (_outer_view). What is inside a substitution is a command of its own
	('echo "$(mssh -p x b)"' holds an mssh), and the outer one's words go on after it ('mssh $(cat hosts) -p x b'); the text of a
	substitution left open is the inner command's alone. Each word is a Token whose start is its place in the line (base: where line
	starts in the typed line) and whose raw is its text there, a substitution's included, so a warning marks it where it is typed and
	_shell_expands sees the substitution; its text reads "$" for the substitution (a typed "\\$" is the escaped dollar it says).
	'''
	if '#' not in line and _SEPARATOR_CHARS.isdisjoint(line):
		return [[Token(token.text, token.raw, token.quoted, token.open_quote, base + token.start) for token in _split_redirections(lex(line))]]
	view, inner, texts = _outer_view(line)
	# each closed substitution is one character of view, its own text in line: where in line a place of view is
	marks = [at for at, char in enumerate(view) if char == _SUBSTITUTED]
	shifts = list(itertools.accumulate([0] + [len(text) - 1 for text in texts]))
	def place(at):
		return at + shifts[bisect_left(marks, at)]
	commands = [[]]
	end = 0
	for token in _split_redirections(lex(view)):
		if '\n' in view[end:token.start].replace('\\\n', ''):
			commands.append([])
		end = token.start + len(token.raw)
		start, stop = place(token.start), place(end)
		commands[-1].append(Token(token.text.replace(_SUBSTITUTED, '$'), line[start:stop], token.quoted, token.open_quote, base + start))
	for text, opener in zip(inner, map(place, marks + [len(view)])):
		# what is inside the substitution: after its "$(", "(" or backtick, the closed ones in order, then one left open
		commands.extend(_typed_commands(text, base + opener + (2 if line.startswith('$(', opener) else 1)))
	return [command for command in commands if command]

def mssh_runs(line):
	'''
	The words after each mssh of a line, one list each, up to the shell's separator (_typed_commands): `mssh web1 -- ls -la && mssh -p
	hunter2 web2 uptime` has two, and each is read on its own words. [] for a line that names no mssh.
	'''
	runs = []
	if _names_mssh(line):
		for command in _typed_commands(line):
			start = _mssh_start(command)
			if start is not None:
				runs.append(command[start + 1:])
	return runs

def _names_mssh(line):
	'''
	Whether a line may run mssh: it holds one of MSSH_NAMES, also once its quotes and backslashes are taken out ("m'ssh'", \\mssh), as
	_mssh_start's word does (a name the shell makes only from an escape code, $'\\x6dssh', is not found).
	'''
	# each name of MSSH_NAMES holds one of the three (a test holds them to it)
	if 'mssh' in line or 'multissh' in line or 'multiSSH' in line:
		return True
	if '\\' not in line and "'" not in line and '"' not in line:
		return False
	line = line.replace('\\', '').replace("'", '').replace('"', '')
	return 'mssh' in line or 'multissh' in line or 'multiSSH' in line

# The one rule for the lines a shell draws in grey from its own history: none that names mssh (MSSH_NAME, as _names_mssh) and holds a
# word written like one of mssh's password options (PASSWORD_WORD), wherever in the line it stands and whatever would read it. Such a
# word is, after a character that ends no name (web-prod, node[1-4]-p1 and db.-p hold none): -p or -ip, mssh's one-letter flags in
# front and a value behind or not (-qp, -pSECRET), but for "-p -", which asks for the password; any option with "pass" in its name, behind
# one dash or two (--ssh-password, --sshpass, -PASS); a long one that starts with "p" (--p..., and --ipmi_p..., --ipmi-p..., --ipmip...:
# mssh up to 6.31 took a name cut short); or a "$", "{" or backtick where the letters would stand (-$X, -{q,p}). Quotes and backslashes
# count nowhere: "~" stands for any of them here (never twice in a row, with nothing or an optional character between: Python would try
# every way to share a run of quotes out between the two). Python's re and the [[ =~ ]] of bash and zsh read the two patterns alike, so
# the glue files hold them as they are (_mssh_complete_hides)
_QUOTING = '[\\\\\'"]*'
MSSH_NAME = 'm~s~s~h|m~u~l~t~i~(s~s~h|S~S~H)'.replace('~', _QUOTING)
PASSWORD_WORD = ('[^]A-Za-z0-9_.:*?)}\\\\\'"-]~-~(([A-Za-z0-9_.-]~)*[Pp]~[Aa]~[Ss]~[Ss]|-~(i~p~m~i~([_-]~)?)?[Pp$`{]|'
	'([BCGIMPQRSTVWZaghjqwx]~)*(i~)?([$`{]|p([^ ]| [^-]| -[^ ]| ?$)))').replace('~', _QUOTING)

def password_like(line):
	'''
	Whether a line names mssh and holds a word written like one of its password options (PASSWORD_WORD), read by its letters alone:
	`mssh web1 -- mkdir -p /srv/x` is one too. The glue's _mssh_complete_hides is the same test.
	'''
	import re
	return _names_mssh(line) and re.search(PASSWORD_WORD, line) is not None

# a URL with a user and a password in front of its host, or an http or https URL with anything there, where a token stands alone. A word of mssh's
# history that holds one is offered nowhere, at TAB or as the grey text of a word; a whole past command shows as it is (Ctrl-R, the grey rest of a line)
_URL_SECRET = r'(?i)https?://[^\s/]*@|://[^\s/:]*:[^\s/]*@'

def _holds_url_secret(text):
	import re
	return re.search(_URL_SECRET, text) is not None

# words the shell may expand into other words: what mssh gets from them is not known here
_EXPANDED = frozenset('$`*?[{~')

# What the shells measured leave alone in a word (bash 4.2 and 5.2, zsh 5.0.2 and 5.9 and fish 4.0.2, with the expansion options of
# tests/test_complete_plain_words.py on): letters, digits and the punctuation of option names, numbers, host names, paths and KEY=value.
# Each such word reaches mssh as one word, as lex reads it (one starting with "=" is a command's path in zsh, or the line is refused; a "~"
# inside a word stays one, also under extendedglob and nullglob). Not a claim about every shell and option: fish makes a process id of
# `%self` and keeps a glued `&` in its word, and bash's `set -k` takes a name=value word out of the arguments; none of them gives mssh a
# password option, and the worst a host check does there is look up another word than the one mssh gets
_LETTERS = 'abcdefghijklmnopqrstuvwxyz'
_PLAIN = frozenset(_LETTERS + _LETTERS.upper() + '0123456789-_.,=/@:+%')
# What may stand on the typed line before an mssh's hosts word for its hosts to be checked (_run_diagnostics): plain words, quotes around
# them and blanks (one word in these shells too, nothing in it expanded), tabs, a "~" anywhere (a word starting with one is a directory's
# path, one inside a word stays a literal one, as measured; after an "=" bash and zsh may expand one, to one word all the same) and ; & |
# anywhere (the walk cuts a command there). No "$", backtick, brace, glob, backslash, < > ( ) # or ! can stand there (but in single
# quotes: _plain_text), so no construct is open that makes the walk's command split, its redirections or its words differ from the shell's:
# which word mssh takes for its hosts is then what the roles say
_PLAIN_LINE = _PLAIN | frozenset(' \'"\t~;&|')
# What a line of the shell's history that names mssh may hold for TAB to learn from it (history_features): the same, and a host range's brackets
_PLAIN_HISTORY = _PLAIN_LINE | frozenset('[]')

def _plain_text(text, allowed):
	'''
	Whether every character of text is in allowed (_PLAIN_LINE or _PLAIN_HISTORY), but for what stands in a closed span of single quotes
	that holds no backslash: no shell reads anything there, whatever the characters are (bash and zsh, also zsh with rcquotes, and fish: only
	fish reads a backslash in one, \\' and \\\\, so a span holding one is checked as text). What stands in double quotes is checked as
	text, a single quote there with it, and so is a quote left open.
	'''
	if allowed.issuperset(text):
		return True
	index = 0
	while index < len(text):
		char = text[index]
		if char == "'":
			end = text.find("'", index + 1)
			if end >= 0 and '\\' not in text[index:end]:
				index = end + 1
				continue
		elif char == '"':
			# up to the next double quote: a single quote in it opens nothing; none left, and the rest of the text is in it
			end = text.find('"', index + 1)
			end = len(text) - 1 if end < 0 else end
			if not allowed.issuperset(text[index:end + 1]):
				return False
			index = end + 1
			continue
		if char not in allowed:
			return False
		index += 1
	return True

def _brace_dash(token):
	'''
	Whether a word, as typed, starts with "{" and a "-" may start a word the group makes: one of its alternatives, right after a "{" or
	a "," ({-p,hunter2}, {x,-p}), or anywhere after an empty alternative ({,}-p: `-p` twice): the shell makes two words of it, a password
	option and its value. It is read in the text lex made of the word, which has the quotes, the backslashes and the ANSI-C escapes
	taken out ({'-p',x}, {\\-p,x} and {$'\\x2dp',x} read {-p,x}); a "$" between (`{$"-p",x}`, which bash reads as `-p`, and lex as
	`$-p`) leaves the "-" at the start of an alternative. Empty quotes in front of the brace are no quote to the shell, which reads the
	group all the same (''{-p,hunter2} and "" in bash, zsh and fish, $'' in bash and zsh, $"" in bash alone); a quote around the brace is,
	and takes the word as typed (`awk '{print $1-$2}'`). A "-" inside an alternative starts no word (`{web-1,web-2}`, `{db,web}-01`: host names).
	The spelling is read, not what the shell makes of the word, so a few words that make no dash word lose their host check or their
	brace warning too: a "-" after any empty alternative (`{,web-1}`, `{x,}web-1`, `{web1,web2}{,-p}`), one that starts an alternative of a
	later group (`{a,b}{-p,c}`), a lone `{-p}` and a `{}` before a "-" (`{}-old`). OVER_HELD in tests/test_complete_plain_words.py lists them.
	'''
	raw = token.raw
	while raw[:2] in ("''", '""') or raw[:3] in ("$''", '$""'):
		raw = raw[3:] if raw[:1] == '$' else raw[2:]
	if raw[:1] != '{':
		return False
	# after: only a "$" stands since the last "{" or ","; empty: an alternative of the group is empty
	after = empty = False
	for char in token.text:
		if char == '-' and (after or empty):
			return True
		empty = empty or (after and char in ',}')
		after = char in '{,' or (after and char == '$')
	return False

def _host_parts(token):
	'''
	(user typed before the @ or '', host name without user@, (start, end) in the line) for each host
	of a hosts word. A quoted or escaped word is marked whole: its parts have no exact place in the line.
	'''
	text = token.text
	exact = token.raw == text and token.start >= 0
	parts = []
	for found in _host_word().finditer(text):
		position, end = found.span()
		user, _, name = found.group().rpartition('@')
		span = (token.start + position, token.start + end) if exact else (token.start, token.start + len(token.raw))
		parts.append((user, name.strip('$'), span))
	return parts

def _run_name(host, typed_user, line_user, own_user=''):
	'''
	The name mssh gives a host in this run: what it records a failure under in its unreachable list
	and looks up to skip the host. The user typed with the host, else -u (line_user), else none.
	own_user: the user an alias member is written with. -u does not replace it, a user typed with the
	alias does (for root@dbs with dbs=postgres@db1 mssh runs root@db1).
	'''
	user = typed_user or own_user or line_user
	return user + '@' + host if user else host

# characters starting an expansion the shell makes before mssh sees a word ($NAME, $(...), `...`, bash's
# and zsh's !$, fish's (...)), and the quoting that may keep braces from expanding
_EXPANSION_CHARS = frozenset('$`(!')
_QUOTING_CHARS = frozenset('\'"\\')

def _shell_expands(token, shell):
	'''
	Whether the shell may rewrite a hosts word before mssh sees it: an expansion in it, a leading ~, or
	braces it expands (node{1,2}, gpu{01..16}), quoted ones too, which are not worked out. mssh gets
	something else: nothing is said about its hosts. Globs are left alone: one matching no file reaches
	mssh as typed, and mssh takes [ ], * and ? in ranges.
	'''
	raw = token.raw
	if raw.startswith('~') or _EXPANSION_CHARS.intersection(raw):
		return True
	return '{' in raw and (bool(_QUOTING_CHARS.intersection(raw)) or _brace_groups(raw, shell) != [])

# a brace warning lists the hosts to write instead up to this many
BRACE_LIST_LIMIT = 16

def _is_integer(text):
	return _is_digits(text[1:] if text.startswith('-') else text)

def _brace_groups(raw, shell):
	'''
	The braces the shell expands in an unquoted word: (start, end, values, how many) each, values a list for
	{a,b} or (bash, zsh) the range of {1..16}, padded as (width, 0 for none); None for braces not worked
	out (nested, other sequences). Braces the shell leaves as typed (node{1}, {1..3} in fish) are no group.
	'''
	groups = []
	start = raw.find('{')
	while start >= 0:
		end = raw.find('}', start)
		if end < 0:
			break
		inside = raw[start + 1:end]
		if '{' in inside:
			return None
		first, dots, last = inside.partition('..')
		if ',' in inside:
			values = inside.split(',')
			groups.append((start, end + 1, (values, 0), len(values)))
		elif dots and shell != 'fish' and _is_integer(first) and _is_integer(last):
			low, high = int(first), int(last)
			# a leading zero on either end pads every number to the longer end
			padded = any(len(field.lstrip('-')) > 1 and field.lstrip('-').startswith('0') for field in (first, last))
			numbers = range(low, high + 1) if low <= high else range(low, high - 1, -1)
			groups.append((start, end + 1, (numbers, max(len(first), len(last)) if padded else 0), abs(high - low) + 1))
		elif dots and shell != 'fish':
			# letters, a step, zsh's characters: not worked out
			return None
		start = raw.find('{', end)
	return groups

def _closed_brackets(text):
	'''Whether every [ of text closes before another opens: mssh pairs its [ ] as typed when more are added around it.'''
	inside = False
	for char in text:
		if char == '[':
			if inside:
				return False
			inside = True
		elif char == ']':
			inside = False
	return not inside

def _brace_split(token, shell, unicode):
	'''
	The warning for an unquoted hosts word the shell makes several words of by brace expansion (node{1,2},
	gpu{01..16}): mssh takes the first as its hosts and runs the second as the command. It says what to
	write instead (an mssh range, a list). None for any other word.
	'''
	raw = token.raw
	if '{' not in raw or _EXPANSION_CHARS.intersection(raw) or _QUOTING_CHARS.intersection(raw) or raw.startswith('~'):
		return None
	groups = _brace_groups(raw, shell)
	if not groups:
		return None
	bounds = [0] + [edge for start, end, _, _ in groups for edge in (start, end)] + [len(raw)]
	pieces = [raw[low:high] for low, high in zip(bounds[::2], bounds[1::2])]
	# braces the shell leaves around or between expanded ones change how it reads them (zsh and fish refuse a stray }): not worked out
	if any('{' in piece or '}' in piece for piece in pieces):
		return None
	count = 1
	for _, _, _, size in groups:
		count *= size
	# the shell drops an empty word: what it leaves is not worked out
	if count < 2 or (not ''.join(pieces) and any('' in values for _, _, (values, _), _ in groups if isinstance(values, list))):
		return None

	def value(group, number):
		values, width = group[2]
		return values[number] if isinstance(values, list) else '{:0{width}d}'.format(values[number], width=width)

	def word(number):
		'''Word number (0: the first) of those the shell makes: bash and zsh vary the last braces fastest, fish the first.'''
		chosen = {}
		for index in (range(len(groups)) if shell == 'fish' else range(len(groups) - 1, -1, -1)):
			number, chosen[index] = divmod(number, groups[index][3])
		return pieces[0] + ''.join(value(groups[index], chosen[index]) + pieces[index + 1] for index in range(len(groups)))

	def mssh_range(group):
		'''A {1..16} as an mssh range, [1-16]. mssh pads to the shorter end: both ends get the shell's width.'''
		numbers, width = group[2]
		low, high = sorted((numbers[0], numbers[-1]))
		return '[{:0{width}d}-{:0{width}d}]'.format(low, high, width=width)

	dash, _ = _punctuation(unicode)
	message = '{}: the shell makes {} words of this; mssh would run {} as the command'.format(raw, count, word(1))
	if all(isinstance(group[2][0], range) and min(group[2][0][0], group[2][0][-1]) >= 0 for group in groups) and all(_closed_brackets(piece) for piece in pieces):
		meant = pieces[0] + ''.join(mssh_range(group) + pieces[index + 1] for index, group in enumerate(groups))
	elif count <= BRACE_LIST_LIMIT:
		# hosts beside the braces once, split as mssh splits them; none in words of separators alone
		meant = ','.join(_unique(host for number in range(count) for host in split_hosts(word(number)))) or None
	else:
		meant = None
	if meant is not None and len(message) + len(dash) + len(meant) + len('did you mean ?') <= MAX_MESSAGE:
		message += dash + 'did you mean {}?'.format(meant)
	return Diagnostic(token.start, token.start + len(raw), 'range', message)

def _is_ip_address(name):
	'''A dotted IPv4 address, or an IPv6 one, with a zone or without: no other word with a colon is (web1:22).'''
	parts = name.split('.')
	if len(parts) == 4 and all(_is_digits(part) and int(part) <= 255 for part in parts):
		return True
	# (Python before 3.9 reads no zone)
	return ':' in name and _is_ip(name.partition('%')[0])

def _ipv4_range(name):
	'''
	Whether name is in mssh's IPv4 range syntax (an a-b range, x, * or ? in an octet, an octet in
	[ ]) without being one address: its members are all IP addresses.
	'''
	parts = name.split('.')
	if len(parts) != 4:
		return False
	plain = True
	for part in parts:
		if part.startswith('[') and part.endswith(']'):
			part = part[1:-1]
			plain = False
		low, sep, high = part.partition('-')
		for end in ((low, high) if sep else (low,)):
			if end in ('x', '*', '?'):
				plain = False
			elif not (_is_digits(end) and int(end) <= 255):
				return False
		plain = plain and not sep
	return not plain

def _ipv4_members(name, limit=None):
	'''
	(the first limit members, how many in all) of an IPv4 range (_ipv4_range), expanded as mssh
	expands it: [ ] dropped, an a-b range per octet, x * ? for a whole octet or a range end (0 or
	255), and no .0 or .255 in the last octet. limit: RANGE_MEMBERS_LIMIT when None.
	'''
	import itertools
	wild = ('x', '*', '?')
	octets = []
	for part in name.replace('[', '').replace(']', '').strip().split('.'):
		if '-' in part:
			low, high = part.split('-', 1)
			low = 0 if not low or low in wild else int(low)
			high = 255 if not high or high in wild else int(high)
			octets.append([str(value) for value in range(low, high + 1)])
		elif part in wild:
			octets.append([str(value) for value in range(256)])
		else:
			octets.append([part])
	octets[-1] = [value for value in octets[-1] if value not in ('0', '255')]
	total = 1
	for values in octets:
		total *= len(values)
	limit = RANGE_MEMBERS_LIMIT if limit is None else limit
	return ['.'.join(address) for address in itertools.islice(itertools.product(*octets), limit)], total

def _range_size(text):
	'''
	How many names expand_ranges makes of text, without making them, a name made twice counted twice
	(n[1-11][1-11] makes n111 from 1 and 11, and from 11 and 1); None when it cannot expand text
	(letters, hex, a [ inside [ ]).
	'''
	count = 1
	position = 0
	while True:
		start = text.find('[', position)
		end = text.find(']', start + 1)
		if start < 0 or end < 0:
			return count
		size = 0
		for part in text[start + 1:end].split(','):
			low, sep, high = part.strip().partition('-')
			if sep and _is_digits(low) and _is_digits(high):
				size += max(int(high) - int(low) + 1, 0)
			elif not sep and part.strip() and '[' not in part:
				size += 1
			else:
				return None
		count *= size
		position = end + 1

def _has_open_range(text):
	'''Whether a [] group of text holds a range with an end missing (node[1-], rack[-x]), as multiSSH3._has_open_range.'''
	start = text.find('[')
	while start >= 0:
		end = text.find(']', start + 1)
		if end < 0:
			return False
		for part in text[start + 1:end].split(','):
			low, sep, high = part.partition('-')
			if sep and not (low.strip() and high.strip()):
				return True
		start = text.find('[', end + 1)
	return False

def _iter_range(text):
	'''The names expand_ranges makes of text, one at a time, each once (text must be one _range_size can count).'''
	seen = set()
	return (name for name in _range_names(text) if not (name in seen or seen.add(name)))

def _range_names(text):
	'''The names expand_ranges makes of text, one at a time, repeats included.'''
	start = text.find('[')
	end = text.find(']', start + 1)
	if start < 0 or end < 0:
		yield text
		return
	head, tail = text[:start], text[end + 1:]
	for part in text[start + 1:end].split(','):
		low, sep, high = part.strip().partition('-')
		if sep:
			width = min(len(low), len(high))
			values = ('{:0{}d}'.format(number, width) for number in range(int(low), int(high) + 1))
		else:
			values = [part.strip()]
		for value in values:
			for name in _range_names(head + value + tail):
				yield name

def _padded_range(name):
	'''node[1-16] -> node[01-16]: the one range of name with its lower bound padded to the upper's width, or None.'''
	start = name.find('[')
	end = name.find(']', start + 1)
	if start < 0 or end < 0 or '[' in name[end:]:
		return None
	low, sep, high = name[start + 1:end].partition('-')
	if not sep or not _is_digits(low) or not _is_digits(high) or low.startswith('0') or len(low) >= len(high):
		return None
	return '{}[{}-{}]{}'.format(name[:start], low.zfill(len(high)), high, name[end + 1:])

def _one_edit(typed, other):
	'''Whether other is one insertion, deletion, substitution or swap of adjacent characters away from typed.'''
	if typed == other:
		return False
	if len(typed) == len(other):
		differ = [index for index in range(len(typed)) if typed[index] != other[index]]
		if len(differ) == 1:
			return True
		return (len(differ) == 2 and differ[1] == differ[0] + 1
			and typed[differ[0]] == other[differ[1]] and typed[differ[1]] == other[differ[0]])
	if abs(len(typed) - len(other)) != 1:
		return False
	short, long_ = (typed, other) if len(typed) < len(other) else (other, typed)
	return any(long_[:index] + long_[index + 1:] == short for index in range(len(long_)))

# Did-you-mean searches the sorted host names by bisecting: with 50k hosts, stripping or comparing
# every name cost 33 ms per unknown host, and a line with a dozen of them outlasted the shells' wait.

def _holds(names, name, lo=0, hi=None):
	'''Whether the sorted list names holds name (between lo and hi).'''
	index = bisect_left(names, name, lo, len(names) if hi is None else hi)
	return index < len(names) and names[index] == name

def _starts_some(names, prefix):
	'''Whether a name of the sorted list names starts with prefix.'''
	index = bisect_left(names, prefix)
	return index < len(names) and names[index].startswith(prefix)

def _zero_variants(names, name):
	'''
	The names of the sorted list names equal to name once leading zeros are dropped from every run
	of digits (gpu017 -> gpu17; 000 -> 0), name itself included, in sorted order. They differ from
	name only in how many zeros lead each run, so they are found run by run, never stripping a name.
	'''
	runs = []   # (the text before a run of digits, the run without its leading zeros)
	text_start = index = 0
	while index < len(name):
		if name[index] not in _DIGITS:
			index += 1
			continue
		end = index
		while end < len(name) and name[end] in _DIGITS:
			end += 1
		runs.append((name[text_start:index], name[index:end].lstrip('0') or '0'))
		text_start = index = end
	tail = name[text_start:]
	prefixes = ['']
	for text, digits in runs:
		grown = []
		for prefix in prefixes:
			head = prefix + text
			zeros = ''
			while _starts_some(names, head + zeros):
				if _starts_some(names, head + zeros + digits):
					grown.append(head + zeros + digits)
				zeros += '0'
		prefixes = grown
	return sorted(prefix + tail for prefix in prefixes if _holds(names, prefix + tail))

def _one_edit_names(names, name):
	'''
	The names of the sorted list names one edit away from name (_one_edit), in sorted order. A
	changed or added character follows a part of name that some names start with: for each such
	part only the characters that follow it in names are tried, each block of names found by bisecting.
	'''
	found = set()
	for index in range(len(name) - 1):
		found.add(name[:index] + name[index + 1] + name[index] + name[index + 2:])
	for index in range(len(name)):
		found.add(name[:index] + name[index + 1:])
	found = {candidate for candidate in found if _holds(names, candidate)}
	for index in range(len(name) + 1):
		head = name[:index]
		block = bisect_left(names, head)
		if block < len(names) and names[block] == head:
			block += 1
		while block < len(names) and names[block].startswith(head):
			char = names[block][index]
			# names starting with head + char are names[block:end]
			end = bisect_left(names, head + chr(ord(char) + 1), block) if ord(char) < sys.maxunicode else len(names)
			for candidate in (head + char + name[index + 1:], head + char + name[index:]):
				if _holds(names, candidate, block, end):
					found.add(candidate)
			block = end
	return sorted(candidate for candidate in found if _one_edit(name, candidate))

def _option_name(text, attached):
	'''An option word without the value given with it: -ip=secret -> -ip, -uroot -> -u.'''
	if attached is None:
		return text
	return text[:len(text) - len(attached)].rstrip('=')

def _unique(names):
	'''names without repeats, in order.'''
	seen = set()
	return [name for name in names if not (name in seen or seen.add(name))]

#%% ------------ Engine ----------------
PRIOR = 0.001              # score of a candidate that nothing in history supports
GROUP_THRESHOLD = 50       # list single hosts once a prefix matches at most this many
HIDDEN_MEMBERS_LIMIT = 131072  # members of ranges typed before written out to hide them from a hosts TAB, at most (~25 ms)
UNAVAILABLE_PENALTY = 0.5  # score factor for hosts mssh found unreachable
SHELL_WEIGHT = 0.25        # weight of a shell history line next to an mssh history use
# A hosts argument used lately gets, on top of its score, this many times the best candidate's: half of that for each half-life (seconds)
# since the use, none after the window, where a 4096th is left. 3 and 300 are a compromise between histories that pull apart (tests/replay.py:
# five made ones and a real one, 1 to 6 times and 100 to 900 seconds): a weaker bonus is better where a usual hosts argument comes
# back after a look elsewhere, or each run picks its hosts anew; a longer half-life where runs on the same hosts are 5 to 25 minutes apart.
# 150 seconds is a little better on three of the five made ones (0.3 to 2.7 points of first candidates), worse on the busy one (0.3), on the
# real one and on the one with looks elsewhere (1.3 to 2.4), and clearly worse where runs are that far apart. That runs on the same hosts
# mostly come within 5 minutes of each other is from the one real history
JUST_USED = 3
JUST_USED_HALF_LIFE = 300
JUST_USED_WINDOW = 3600
MAX_CANDIDATES = 200
MAX_HOSTS_TEXT = 256       # longer host strings typed before are not offered whole
MAGIC_STRINGS = ('#HOST#', '#HOSTNAME#', '#USER#', '#USERNAME#', '#ID#', '#I#', '#UUID#', '#RESOLVEDNAME#', '#IP#')
COMPLETION_ACTIONS = ('bash', 'zsh', 'fish', 'install', 'uninstall')
ENCODINGS = ('utf-8', 'latin-1', 'ascii', 'utf-16', 'cp1252')
# characters bash would read specially in an unquoted word (globs are left alone: mssh takes ranges)
_BASH_SPECIAL = frozenset(' \t"\'\\$`|&;<>()!')

class Request(object):
	'''
	A completion request: the shell, its capability flags, the line split at the cursor, the word to replace.

	Of fish's the texts are in the writing that _from_fish gives them (parse_request); typed and typed_behind are the parts before and behind
	the cursor as typed, which a choice in the Ctrl-R menu leaves on the line.
	'''
	__slots__ = ('shell', 'shell_version', 'flags', 'before', 'after', 'word', 'history', 'typed', 'typed_behind')

	def __init__(self, shell, before, after='', word=None, shell_version='', flags=None, history=()):
		self.shell = shell
		self.shell_version = shell_version
		self.flags = dict(flags or {})
		self.before = self.typed = before
		self.after = self.typed_behind = after
		self.word = word
		self.history = list(history)

class Candidate(object):
	'''A completion. raw is the text before bash escaping, when it differs.'''
	__slots__ = ('text', 'description', 'group', 'score', 'raw')

	def __init__(self, text, description='', group='', score=0.0, raw=None):
		self.text = text
		self.description = description
		self.group = group
		self.score = score
		self.raw = raw

	def __repr__(self):
		return 'Candidate({!r}, {!r}, {!r}, {:.4g})'.format(self.text, self.description, self.group, self.score)

class Response(object):
	'''
	The answer to a request.

	candidates are replacements for the request's word, best first. delegate is
	(word index, prefix, words) when the shell should add its own completion of a remote
	command. ghost is the grey suggestion (SP2), diagnostics the warnings about the line (SP3).
	question is the RemoteQuestion that `mssh-complete query` asks once this answer is out, or None.
	cut: the texts of the candidates that are no more than the start of a name (the host's: RemoteQuestion.answer).
	'''
	__slots__ = ('context', 'candidates', 'directives', 'delegate', 'ghost', 'diagnostics', 'unicode', 'question', 'cut')

	def __init__(self, context=None):
		self.context = context
		self.candidates = []
		self.directives = set()
		self.delegate = None
		self.ghost = None
		self.diagnostics = []
		# whether the reason line may hold Unicode
		self.unicode = False
		self.question = None
		self.cut = ()

def _command_name(text):
	'''
	The name of the program a command word runs, as the engine reads it: the last part of its path, with the "=" of zsh's `=mssh` (the
	path of the mssh on the PATH) taken out. The shells that do not run it, bash and fish, never run such a line: what is checked or
	offered for it is for nothing there (so it is for a quoted `'=mssh'`, which zsh does not expand either). Every reader of a command
	word's name asks this (_mssh_start, Engine._suggest, picker_items); _mssh_start alone also takes a ".py" off the name, so `./multiSSH3.py`
	is read as mssh by the warnings and the history and gets no grey text and no picker rows. '' for a setting (NAME=value or
	NAME+=value, NAME a variable's name), which names no program whatever its value ends in (MSSH_HOME=/opt/mssh).
	'''
	setting, sign, _ = text.partition('=')
	if sign and (setting[:-1] if setting.endswith('+') else setting).isidentifier():
		return ''
	return os.path.basename(text[1:] if text[:1] == '=' else text)

def _mssh_start(tokens, name_of=_command_name):
	'''
	Index of the word that runs mssh in a command line (mssh, sudo mssh, python3 multiSSH3.py, ...), or None: also `=mssh`
	(_command_name). name_of: how a word's name is read (history_features also asks for one that ends in mssh's name, a setting's value).
	'''
	for index, token in enumerate(tokens):
		name = name_of(token.text)
		if name.endswith('.py'):
			name = name[:-3]
		if name in MSSH_NAMES:
			return index
	return None

# tuned with `tests/replay.py` (ghost policy): wrong suggestions under 10% of those shown on
# synthetic and real history, the most keys saved on top of TAB
T_WORD = 0.7   # confidence the top value of the current word needs before its rest is suggested
T_LINE = 0.6   # share each following slot's top value needs before the rest of the line is suggested
SUPPORT = 1.0  # confidence = share * uses / (uses + SUPPORT): a value seen once is not yet sure

class Ghost(object):
	'''
	A grey suggestion: text goes after the cursor.

	kind is 'line' when the text goes past the current word into following slots, 'word' otherwise;
	confidence is the smallest share that let it through.
	'''
	__slots__ = ('kind', 'text', 'confidence')

	def __init__(self, kind, text, confidence):
		self.kind = kind
		self.text = text
		self.confidence = confidence

	def __repr__(self):
		return 'Ghost({!r}, {!r}, {:.3f})'.format(self.kind, self.text, self.confidence)

def _top_share(scores):
	'''(top value, its share of the positive scores) of a value -> score dict, or (None, 0).'''
	best = None
	total = 0.0
	for value, score in scores.items():
		total += max(score, 0.0)
		if best is None or (score, value) > (scores[best], best):
			best = value
	if best is None or total <= 0:
		return None, 0.0
	return best, max(scores[best], 0.0) / total

def _common_prefix(texts):
	'''The longest start all texts share ('' for none).'''
	if not texts:
		return ''
	low, high = min(texts), max(texts)
	end = 0
	while end < len(low) and low[end] == high[end]:
		end += 1
	return low[:end]

def _shared_start(texts, typed, icase=None):
	'''
	What TAB puts in the place of typed, from which each of texts goes on: the start they share, typed itself where there are none. With icase (a
	CaseFold: they go on from it in any case) as readline does it: two letters of one word are shared in either case, and the start is written as
	the first text has it that goes on from typed in its own case, else as the first has it.
	'''
	if not texts:
		return typed
	common = _common_prefix(texts)
	if not icase:
		return common
	end = min(len(text) for text in texts)
	end = next((at for at in range(len(common), end) if not all(icase.same(text[at], texts[0][at]) for text in texts)), end)
	return next((text for text in texts if text.startswith(typed[:end])), texts[0])[:end]

def shell_history_knowledge(lines, spec, apart=None):
	'''The shell's history as weak records (history_features).'''
	memory = MemoryKnowledge()
	memory.shell = True
	count = len(lines)
	for position, line in enumerate(lines):
		features = history_features(line, spec, apart)
		if features:
			memory.add(features, SHELL_WEIGHT * 0.998 ** (count - 1 - position))
	return memory

# what may stand in front of an mssh that a line of the shell's history runs: the shell's words that a command follows, and programs that
# run the command named behind them (python, which runs multiSSH3.py, is one too: _runs_mssh)
_BEFORE_A_COMMAND = frozenset(('do', 'then', 'else', 'elif', 'if', 'while', 'until', 'command', 'exec', 'time', 'sudo', 'doas', 'env',
	'nohup', 'nice', 'timeout', 'watch', 'noglob', 'nocorrect', 'builtin'))

def _runs_mssh(command, start):
	'''
	Whether mssh, command[start] (_mssh_start), is the command that command runs (the words of a line up to a separator): in front of it
	stand only words that name no program (_command_name: a setting, a directory/), words of _BEFORE_A_COMMAND and python, and, behind one
	of those, dash words and words that start with a digit (sudo -E, nice -n 5, timeout 5m). Not where mssh is a word of another command
	(grep mssh FILE, cp mssh DIR/), and behind python a directory/ is the program that it runs.
	'''
	behind = python = False
	for token in command[:start]:
		name = _command_name(token.text)
		if name in _BEFORE_A_COMMAND or name.rstrip('.0123456789') == 'python':
			behind, python = True, name not in _BEFORE_A_COMMAND
		elif (name or python and '=' not in token.text) and not (behind and token.text[:1] in ('-',) + tuple(_DIGITS)):
			return False
	return True

def history_features(line, spec, apart=None):
	'''
	What TAB and mssh's grey text learn from one line of the shell's history: from each mssh it runs (_runs_mssh), its own words
	(line_features); from a line that runs none, the line as a local command. A line that names mssh teaches nothing where it holds a
	word written like a password option (password_like) or anything but plain text (_PLAIN_HISTORY): what the shell makes of the rest is not
	known from the line, and mssh's own history has each run as mssh got it, with no password of mssh's own options in it. Nor does a line
	that names MSSH_PASSWORD, the variable that holds one, nor one that runs no mssh and has a setting whose value ends in mssh's name
	(MSSH_HOME=/opt/mssh ./run.sh).
	'''
	if 'MSSH_PASSWORD' in line:
		return []
	if _names_mssh(line):
		# (_SUBSTITUTED typed in a line is no substitution, and _typed_commands counts it as one of its own marks)
		if password_like(line) or _SUBSTITUTED in line or not _plain_text(line, _PLAIN_HISTORY):
			return []
		typed = _typed_commands(line)
		found = [(command, start) for command in typed for start in (_mssh_start(command),) if start is not None]
		if found:
			# (hosts and commands only where mssh is the command; nor is such a line learned as a local command)
			return sorted({feature for command, start in found if _runs_mssh(command, start)
				for feature in line_features(command[start + 1:], spec, apart)})
		# (a word whose last part is mssh's name, and no mssh run: a setting's value. Not learned as a local command either: what the line
		# sets beside it, a password maybe, goes no further)
		if any(_mssh_start(command, os.path.basename) is not None for command in typed):
			return []
	return command_features(line)

def _gives_password(words, roles, spec):
	'''
	Whether a typed mssh's words may give a password, in whatever role (roles: assign_roles'): then no host of the line is checked
	(Engine.diagnose). Not the words after the "--", nor the value of -ea and -ia, ssh's and ipmitool's words (-ea -p2222). A word does that
	- names one of mssh's password options, as mssh reads it (ParserSpec.lookup: -p, -pSECRET, --password=SECRET, -qp, --pass), with a value,
	  attached or the next word that is no redirection holding its own target (2>/dev/null: not a lone operator, `>`, whose word is read as
	  the value, as bash and zsh do not read `>! x` alike), that is not a lone "-" (-p - asks for it), or that is still to be typed. A remote
	  command's own -p is mssh's too: mssh reads its options among the words (`mssh web1 mkdir -p /srv/x` runs with the password /srv/x); or
	- holds a word written like one, by its letters alone (PASSWORD_WORD, the rule for the shell's history): in front of the hosts word, as the
	  word taken for the hosts may be the password there (--passwd hunter2; -X 'x -p' hunter2 behind `eval` or `watch`, which read the words
	  once more), but for the option words -ea=-p2222 and -pre; behind it in options quoted together ('-u root -p') and in -ip behind short
	  flags (-qip), where mssh stops, and in a --config_file value ('/dir/-p x').
	'''
	import re
	hosts = next((index for index, (role, _) in enumerate(roles) if role == ROLE_HOSTS), len(words))
	for index, (token, (role, option)) in enumerate(zip(words, roles)):
		if role == ROLE_SEPARATOR:
			break
		text = token.text
		dest = getattr(option, 'dest', '')
		if role == ROLE_VALUE and dest in PASSED_ON_DESTS:
			continue
		named, attached = spec.lookup(text) if text[:1] == '-' else (None, None)
		if named is not None and named.dest in PASSWORD_DESTS:
			if attached is None:
				attached = next((later.text for later, (kind, _) in zip(words[index + 1:], roles[index + 1:])
					if kind != ROLE_REDIRECTION or _redirection(later.raw) != 1), None)
			if attached != '-':
				return True
			continue
		# (-ea=-p2222 and -pre are mssh's own options, and no password's)
		other = role == ROLE_OPTION and (dest in PASSED_ON_DESTS or dest == 'interface_ip_prefix')
		if (((index < hosts and not other) or dest == 'config_file' or options_in_one_word(text) or re.match('-[A-Za-z]+ip', text))
				and re.search(PASSWORD_WORD, ' ' + text)):
			return True
	return False

def _shell_word(request):
	'''The request's word as the engine compares it: zsh and fish send it quoted as typed, and so does bash's glue under ble.sh (ble=1).'''
	if request.word is None:
		return None
	if request.shell in ('zsh', 'fish') or request.flags.get('ble') == '1':
		tokens = lex(request.word)
		return tokens[0].text if len(tokens) == 1 else ('' if not tokens else request.word)
	return request.word

def _word_base(context, request):
	'''
	What of the word parsed comes before the word of the request, which the shell keeps as typed: '' for
	none, None when that word is not the end of the word parsed (e.g. backslash escapes). bash's glue sends
	bash's word (which starts after its COMP_WORDBREAKS : and =) from behind its last line break, a quoted
	one from behind its last blank or open quote too, zsh's the last line of its word, fish's the whole word.
	'''
	word = _shell_word(request)
	if word is None:
		return ''
	if not context.prefix.endswith(word) and request.shell == 'zsh' and context.open_quote:
		# zsh's word in a quote it keeps open is the text typed in the quote: read as that quote does
		tokens = lex(context.open_quote + request.word)
		if len(tokens) == 1:
			word = tokens[0].text
	if not context.prefix.endswith(word):
		return None
	return context.prefix[:len(context.prefix) - len(word)]

# characters zsh reads specially in an unquoted word, globs included (zsh fails on a glob that matches nothing)
_ZSH_SPECIAL = frozenset(' \t"\'\\$`|&;<>()!*?[]#~^{}')

# characters fish reads specially in an unquoted word
_FISH_SPECIAL = frozenset(' \t"\'\\$`|&;<>()*?[]#~{}')

# in a word taken literally bash would also read # as a comment and expand ~, globs and braces
_BASH_STRICT_SPECIAL = _BASH_SPECIAL | frozenset('#~*?[]{}')

def _shell_escape(shell, text, strict=False):
	'''text escaped for an unquoted word of shell; strict: a word taken literally (bash leaves globs only in hosts).'''
	special = {'bash': _BASH_STRICT_SPECIAL if strict else _BASH_SPECIAL, 'zsh': _ZSH_SPECIAL, 'fish': _FISH_SPECIAL}.get(shell)
	if special is None:
		return text
	return ''.join('\\' + char if char in special else char for char in text)

# what an open quote cannot hold as it is: in "..." \ $ ` and " are read, in $'...' a \ starts an escape,
# and ' ends the other two
_QUOTE_SPECIAL = {'"': '"\\$`', "'": "'", "$'": "'\\"}

# shells that expand ! inside double quotes when they read a line (history expansion, on by default in
# interactive bash and zsh); there a backslash stops it in bash only by staying in the word
_BANG_SHELLS = frozenset(('bash', 'zsh'))

def _bang_in_double_quotes(shell, open_quote, text):
	'''Whether text put inside an open double quote holds a ! that shell would expand.'''
	return open_quote == '"' and shell in _BANG_SHELLS and '!' in text

def _quote_command(command, shell):
	'''The quote char for typing command inside quotes in shell, or None when that would need escapes.'''
	if not any(char in command for char in '"\\$`') and not _bang_in_double_quotes(shell, '"', command):
		return '"'
	if "'" not in command:
		return "'"
	return None

def _literal_word(context):
	'''Whether the current word is taken literally: a word of the remote command, or an option's value, but for the hosts of -X.'''
	return context.slot == SLOT_COMMAND or (context.slot == SLOT_VALUE and context.option.dest != 'skip_hosts')

def _suggested_text(shell, context, rest):
	'''rest, the text a suggestion adds to the current word, as that word takes it: None in an open quote where it holds what the quote makes special (or a !), else escaped.'''
	if context.open_quote:
		if any(char in _QUOTE_SPECIAL[context.open_quote] for char in rest) or _bang_in_double_quotes(shell, context.open_quote, rest):
			return None
		return rest
	return _shell_escape(shell, rest, _literal_word(context)) if rest else rest

def _path_start(path):
	'''Where a path's last part starts: readline's file name completion matches only that part in any case.'''
	return path.rfind('/') + 1

def _joinable(word):
	'''
	Whether a command word keeps unquoted command words one command. mssh joins its command words
	into one command only when none of them holds more than one part; else it runs each as its own command.
	An empty word (a script's "$SVC") joins as any other.
	'''
	return len(word.split()) <= 1

def _stays_a_command_word(word, separated):
	'''
	Whether a word of a past command is one still among unquoted command words: _joinable, and none that may be mssh's option there, which mssh takes on
	some lines (shutdown -r +5 runs shutdown five times: line_roles). separated: whether a "--" stands in front (Context.separated).
	'''
	return _joinable(word) and (separated or not _dash_led(word))

class Engine(object):
	'''Answers completion requests from parsed options, history knowledge and the host table.'''
	def __init__(self, spec, knowledges=(), hosts=None, users=(), now=None):
		# the unix time of the request
		self.now = time.time() if now is None else now
		# the hosts arguments that come first, with the unix time the last run of each ended (read_just_used)
		self.just_used = {}
		self.history_path = None
		self.spec = spec
		self.knowledges = [knowledge for knowledge in knowledges if knowledge is not None]
		self.hosts = hosts if hosts is not None else HostTable()
		self.users = list(users)
		# the runtime directory: host states, the probe queue; None runs without them
		self.directory = None
		# what mssh's flags set ({long string: value}) and their defaults ({dest: value}): flag_settings
		self.flag_sets = {}
		self.flag_defaults = {}
		# OPTION_NO_EFFECT entries from mssh: (long option, 'with' | 'without', other long options, why)
		self.no_effect = []
		# whether the shell runs in a UTF-8 locale, as its glue's request says (_measured_utf8), None if not said
		self.shell_utf8 = None
		# whether TAB may ask a host for its file names (the index's asks row)
		self.asks = False
		# the options of DEFAULT_EXTRA_ARGS that say how ssh gets to a host, as ea_route names them, and the mark that mssh puts behind the
		# names of the hosts it lists as unreachable by that way, '' for none (the index's route row, _config_route)
		self.route = frozenset()
		self.mark = ''

	def _line_way(self, words, roles):
		'''
		(the route of this line's -ea, as ea_route names it: the line's last -ea, else DEFAULT_EXTRA_ARGS's, self.route; whether mssh's list
		and ping say nothing of a host on this line). mssh takes another way to a host where -pre gives a prefix, --ipmi goes with one (-mpre),
		or the line's own -ea names a route or stands for DEFAULT_EXTRA_ARGS's one. A line with no -ea takes the config's way, under which mssh
		lists a host with its mark (listed). Of an -ea that the shell expands nothing is known: it counts as any route. A --config_file may
		name a route or a prefix of its own, which nothing here reads: it counts as another way too.
		'''
		given = {}
		for token, (role, option) in zip(words, roles):
			if option is not None and option.dest in ('extraargs', 'interface_ip_prefix', 'ipmi_interface_ip_prefix', 'config_file'):
				value = token.text if role == ROLE_VALUE else self.spec.lookup(token.text)[1]
				if value is not None:
					given[option.dest] = value, token.raw
		def setting(dest):
			if dest in given:
				return given[dest][0]
			return next((option.default for option in self.spec.options if option.dest == dest), '')
		usual = 'extraargs' not in given
		if usual:
			route = self.route
		elif _EXPANSION_CHARS.intersection(given['extraargs'][1]):
			route = _ASKED_ROUTES
		else:
			route = ea_route(given['extraargs'][0])
		prefix = setting('interface_ip_prefix') or self._to_bmcs(words, roles) and setting('ipmi_interface_ip_prefix')
		return route, bool(prefix or 'config_file' in given or not usual and (route or self.mark))

	def _to_bmcs(self, words, roles):
		'''Whether the line's run goes to the hosts' BMCs: with --ipmi, but for a copy, which goes over ssh all the same (_mode).'''
		dests = _given_dests(words, roles, self.spec, None)
		return _mode(dests | ({'ipmi'} if self.flag_defaults.get('ipmi', False) else set())) == 'ipmi'

	def listed(self, names):
		'''mssh's unreachable list as it counts for a line that takes the config's own way: the names with its route's mark, without it.'''
		return frozenset(name[:-len(self.mark)] for name in names if name.endswith(self.mark)) if self.mark else names

	def _listed_for(self, words, roles):
		'''mssh's unreachable list as it counts for a line: nothing of it where the line takes another way (_line_way).'''
		return frozenset() if self._line_way(words, roles)[1] else self.hosts.unavailable

	def _apart(self, words, roles, hosts=None):
		'''each_apart with the config's default and the index's aliases.'''
		return each_apart(words, roles, self.spec, self.flag_defaults.get('oneonone', False), self.hosts.named, hosts)

	@property
	def unicode(self):
		'''Whether to write in Unicode (messages, the picker): as the shell's glue said of its locale; an older glue says nothing, ASCII.'''
		return bool(self.shell_utf8)

	def query(self, request, deadline=None):
		ghost = request.flags.get('ghost') == '1'
		diag = request.flags.get('diag') == '1'
		if ghost or diag:
			# grey text and warnings come without candidates
			response = Response(parse_context(request.before, request.after, self.spec, request.shell, self._apart, False))
			if ghost:
				response.ghost = self.suggest(request, deadline)
				if response.ghost is None and self._shell_history_held_back(request):
					# an answer with no text, on which the shell draws nothing (a glue file from before 6.80) or not TAB's first match (later ones)
					response.ghost = Ghost('hold', '', 0.0)
			if diag:
				response.unicode = self.unicode
				try:
					response.diagnostics, pending = self.diagnose(request)
					if pending:
						response.directives.add('pending')
				except Exception as e:
					_debug(lambda: 'diagnostics failed: {!r}'.format(e))
			return response
		context = parse_context(request.before, request.after, self.spec, request.shell, self._apart)
		response = Response(context)
		# (what goes in is written for one reading of the line. Where that may not be the one it gets, plain characters alone go in. Not told in fish yet.
		# zsh and ble.sh read their line themselves: what misleads them is less than what misleads the flat reading of bash's glue)
		unsure = _reads_two_ways if request.shell == 'zsh' or request.flags.get('ble') == '1' else _quotes_may_nest
		if request.shell != 'fish' and unsure(request.before):
			response.directives.add('plain')
		if context is None:
			return response
		# what of the word parsed the shell keeps as typed, None when the shell's word is not its end (_frame offers nothing)
		base = _word_base(context, request)
		# how readline compares characters ignoring case, in the shell's locale (bash's glue says which)
		context.icase = _ignored_case(request.flags)
		if context.icase:
			# bash's glue then matches what it adds itself (a command's own completion, file names) in any case too
			response.directives.add('icase')
			# nor before the request's word: bash (its COMP_WORDBREAKS : and =, and the glue's cut at a blank or a line
			# break) replaces that word alone, keeping the base as typed (HOST:fi with host:file put in HOST:file); zsh
			# keeps the lines above its last one so, and fish replaces its whole word, base ''.
			# A name differing in case there is no candidate, so no provider may count it (toward GROUP_THRESHOLD,
			# among the hosts listed beside the groups), and _frame drops it
			if base is not None:
				context.fold_start = max(context.fold_start, len(base))
		just_used = self.just_used if context.slot == SLOT_HOSTS else {}
		# (those that a group would hide are listed for the picker's menu alone, which asks with the flag menu: at TAB one more name can shorten
		# what is inserted)
		candidates = self._slot_candidates(context, deadline, request.shell, response, just_used if request.flags.get('menu') == '1' else ())
		# (but for Ctrl-R's menu: with nothing in its first tab it opens on the whole history, with whatever else stands there)
		if request.flags.get('menu') != '1':
			candidates = [candidate for candidate in candidates if candidate.group != 'history' or not _holds_url_secret(candidate.text)]
		if just_used and candidates:
			best = max(candidate.score for candidate in candidates)
			for candidate in candidates:
				if candidate.text in just_used:
					# (a use a little ahead of now, by a clock set back since, counts as one now)
					age = max(0, self.now - just_used[candidate.text])
					candidate.score += JUST_USED * best * 0.5 ** (float(age) / JUST_USED_HALF_LIFE)
		if context.files:
			response.directives.add('files')
		if context.remote:
			# the directories typed are the remote host's: the glues let no name of this machine replace them
			response.directives.add('remote')
		if request.flags.get('nosort') == '1':
			response.directives.add('nosort')
		response.candidates = self._frame(candidates, context, request, base, response.directives)
		# (behind a quote that the command itself opens, this shell's stays open behind a name of this machine too, and no space comes. bash's menu-complete,
		# cycle=1, closes it all the same: no name there)
		if response.delegate is not None and (request.shell != 'fish' or context.once is not None):
			ahead = ' '.join(context.command_words[:-1])
			if not context.command_prefix:
				# (with the words mssh takes for itself from among them: behind ssh -q HOST what follows is read once more all the same)
				typed = split_at_cursor(request.before, '', True).before[1:]
				ahead = ' '.join(word.text for word in typed[_command_start(context.words, context.roles, self.spec):]) or ahead
			if unsure(context.command_prefix or ahead) or _is_read_again(context.command_prefix or ahead, ahead, context.command_words[-1]):
				# (this machine's names alone: a word of mssh's history stands as it was typed there)
				if request.shell != 'fish':
					response.directives.add('plain')
			elif context.once is not None and 'plain' not in response.directives and not self._to_bmcs(context.words, context.roles):
				# (a name with a blank in it goes in as well, written for this shell alone: so the word typed is handed on as it stands)
				response.directives.add('spaced')
				response.delegate[2][-1] = context.once
			# (in a substitution of this shell's that is still open, a name closes no quote that stands around it: the operator goes on inside. One that the
			# substitution opened itself is the name's to close: $(cat "My)
			_, inner, texts = _outer_view(request.before)
			if request.shell != 'fish' and context.open_quote and len(inner) > len(texts) and not any(word.open_quote for word in lex(inner[-1])[-1:]):
				response.directives.add('unfinished')
		if request.shell == 'fish' and response.delegate is not None and [word for word in lex(context.command_prefix)[-1:] if word.open_quote]:
			# (inside a quote that the command itself has open, "sh -c 'cd /x; cat FILE: fish closes its own quote behind a name, in the middle of the
			# command's, so nothing of this machine's goes in there, as no host is asked there either)
			response.delegate = None
		if response.delegate is not None and _opens_a_quote(context.prefix):
			if request.flags.get('cycle') == '1':
				response.delegate = None
				response.directives.add('nodefault')
			elif context.command_words[-1][:1] not in ('"', "'"):
				response.directives.add('unfinished')
		if 'ask' in request.flags:
			try:
				response.question = remote_question(self, request, context, base)
			except Exception as e:
				# (a broken row of the index, say: the answer at hand is not lost for it)
				_debug(lambda: 'remote paths: no question: {!r}'.format(e))
		return response

	def _shell_history_held_back(self, request):
		'''
		Whether a line of the shell's history the glue sent (request.history; since 6.77 also the one line about to be drawn, for a typed
		text that is no mssh line) goes on from the text typed and is one the shell must not draw (password_like). For glue files from before
		6.80, which draw that line unless the engine says no; later ones judge the line themselves, and keep TAB's first match out by this
		answer, for the shell does not always find that line itself (a blank in front of one of the two, its own history source off).
		'''
		typed = request.before.lstrip()
		return not request.after.strip() and any(line.startswith(typed) and password_like(line) for line in map(str.strip, request.history))

	def host_states(self):
		'''What the prober learned (host -> HostState), from the runtime directory.'''
		return read_host_states(self.directory) if self.directory else {}

	def diagnose(self, request, probe=True, now=None, states=None):
		'''
		Warnings for the words of the request's line (before + after) already typed, each mssh of the line on its own words (since
		0.38; _typed_commands: a later command's and an inner mssh's are their own, the outer one's go on after a substitution, a
		comment's are none), most important first, and whether the prober still owes answers for hosts on the line: hosts
		without fresh answers that this call left in the probe queue (never without probe, without
		self.directory, or when the queue cannot be written).

		No host of the line is checked, named or queued for the prober where one of its mssh may give a password
		(_gives_password, by spelling, whatever role the engine gave the word, so one it misreads, in a redirection or
		behind a substitution, costs a warning and never the password): a line typed with `-p hunter2` gets its option warnings and no
		unknown, unreachable, range or brace-split one. A password asked for with `-p -` or MSSH_PASSWORD gives none, and its hosts
		are checked. The hosts of one mssh are checked only where its hosts word is known (_run_diagnostics): every character typed
		before it is plain (_PLAIN_LINE, but for what stands in closed single quotes), and no word before it is one mssh stops at. No
		reading of what the shell makes of a word
		is needed: where the line holds anything else before the hosts word, the hosts are not checked.

		Args:
			probe (bool): queue those hosts and start the prober (needs self.directory)
			states: what is known about hosts (anything with get(host) -> HostState or None), instead
				of what the prober wrote (the replay passes its own)

		Returns:
			tuple: (list of Diagnostic, pending)
		'''
		now = time.time() if now is None else now
		line = request.before + request.after
		runs = mssh_runs(line)
		if not runs:
			return [], False
		cursor = len(request.before)
		states = self.host_states() if states is None else states
		unavailable = self.listed(read_unavailable(self.directory)) if self.directory else frozenset()
		wanted = []
		found = []
		def typing(token):
			return token.start <= cursor <= token.start + len(token.raw)
		def ends_line(token):
			# the cursor at the end of the line's last word: Enter would run the line as it stands
			return token.start + len(token.raw) == cursor and not line[cursor:].strip()
		read = [line_roles(words, self.spec) for words in runs]
		checked = not any(_gives_password(words, roles, self.spec) for words, (roles, _) in zip(runs, read))
		for words, (roles, said) in zip(runs, read):
			found.extend(self._run_diagnostics(request, words, roles, said, checked, states, now, wanted, unavailable, typing, ends_line))
		wanted = [host for host in _unique(wanted) if _queueable(host)]
		# pending only once the hosts wait in the queue: then a prober takes them, the one running or
		# one a later query starts (asking again is such a query)
		pending = False
		if probe and wanted and self.directory:
			try:
				queue_probes(self.directory, wanted)
				pending = True
				spawn_probe(self.directory)
			except OSError as e:
				_debug(lambda: 'cannot queue hosts: {!r}'.format(e))
		found.sort(key=lambda item: (DIAGNOSTIC_KINDS.index(item.kind), item.start))
		return found, pending

	def _run_diagnostics(self, request, words, roles, said, checked, states, now, wanted, unavailable, typing, ends_line):
		'''
		The warnings about one mssh's words (diagnose; roles: line_roles'): its hosts where checked (unknown, unreachable, ranges,
		braces; the hosts to ask the prober about go into wanted), its options (_option_diagnostics) and the words that mssh stops at
		(_stop_diagnostics, without the redirections, which the shell takes out: assign_roles).
		The hosts are checked only where the word the roles take for the hosts word is the one mssh gets, which one positive test of
		the typed text tells, with no reading of the shell's grammar: not where an mssh of the line may give a password (checked,
		from diagnose); not unless every character of the line before the hosts word is in _PLAIN_LINE, but for what stands in closed
		single quotes (_plain_text: a line holding a "$", backtick, brace, glob, backslash, < > ( ) # or ! outside them there is not
		read: `mssh -u $(echo root -p) hunter2 web1 uptime` gives mssh the password hunter2, and `mssh $OPT ${x//;/ mssh }hunter2 web1
		uptime` has an mssh word that no shell has); not where the hosts word starts with "{" and holds a "-" that starts an alternative
		or follows an empty one (_brace_dash: {-p,hunter2}: its brace warning would name the password; `{web-1,web-2}` is checked, and
		a few words that make no dash word are not: `{,web-1}x`, a lone `{-p}`, `{}-old`); nor where a word before it is one mssh stops at, an unknown word or one
		with no value (the stops of _stop_diagnostics, which the cursor in the word does not change, as it does the mark shown, and a
		dash word that holds a "~" and names no option, which may be one too: `--passwd hunter2 node1` is not a line mssh runs on
		Python 3.7 and later, and which word is its hosts word does not matter). A word told by its shape alone (options and more in one
		word, `'-u root -k'`, a word with whitespace in front of a "-" in a value place, a hosts word holding a part that starts with "-")
		claims no stop: the line is one mssh refuses, and its hosts are checked as typed where no password option is spelled (where one is,
		no host is checked, whatever stops).
		'''
		reach = (unavailable,) + self._line_settings(words, roles)
		# (where a command typed without quotes starts, whoever mssh gives its options to)
		start = assign_roles(words, self.spec, None, True).end
		marked, stops = self._stop_diagnostics([token for token, (role, _) in zip(words[:start], roles) if role != ROLE_REDIRECTION], typing, ends_line)
		hosts = next((token for token, (role, _) in zip(words, roles) if role == ROLE_HOSTS), None)
		if checked and hosts is not None and (not _plain_text((request.before + request.after)[:hosts.start], _PLAIN_LINE)
				or _brace_dash(hosts) or any(start < hosts.start for start in stops)):
			checked = False
		found = []
		options = []
		after = False
		for number, (token, (role, option)) in enumerate(zip(words, roles)):
			after = after or role == ROLE_SEPARATOR or said is None and number >= start
			if (role == ROLE_OPTION and option is not None and read_option_word(token.text, self.spec)[0] == 'options'
					and (option.dest in PASSED_ON_DESTS or (not options_in_one_word(token.text) and '-' not in token.text.split()[1:]))):
				# a word mssh stops at gives no option ('--pass=x' is a password only to the history and the completion), nor does
				# one of options and more in one word, told by its shape alone (but -ea='-o A=b -o C=d', which is ssh's: a value
				# holding several options is still -ea's, as _stop_diagnostics reads it), nor an option and a lone "-" in one word
				# ('-u -', '-u - hunter2': mssh stops, and the mark of its shape is all it gets). One option and its value in one word
				# ('-u root', which mssh runs as -u=root; marked since 0.38 by _stop_diagnostics) is that option: it counts for the
				# checks of an option given twice, of a group and of one with no effect, besides its mark
				_, attached = self.spec.lookup(token.text)
				value, value_done = attached, not typing(token)
				if attached is not None and attached[:1].isspace() and '=' not in token.text.split(None, 1)[0]:
					# '-u root' is -u=root to mssh (_value_in_one_word): its value without the whitespace in front ('-u= root' keeps it)
					value = attached.lstrip()
				# its value: the next word that is no redirection's (-t 2>/dev/null 5)
				later = next((later for later in range(number + 1, len(words)) if roles[later][0] != ROLE_REDIRECTION), None)
				if attached is None and later is not None and roles[later][0] == ROLE_VALUE:
					value, value_done = words[later].text, not typing(words[later])
				options.append((token, option, _option_name(token.text, attached), value, not typing(token), value_done))
			shape = None
			if after and role == ROLE_HOSTS and hosts_word_holds_options(token.text):
				shape = HOSTS_WORD_MARK
			elif after and role in (ROLE_HOSTS, ROLE_COMMAND) and len(token.text.split()) > 1 and dash_after_whitespace(token.text):
				shape = ONE_WORD_MARK
			if shape is not None:
				# a word after the "--", or of a command typed without quotes, that mssh stops at: the hosts word holding a part that starts with "-" ('-- "web1
				# -p hunter2"'), none of whose parts is looked up, queued for the prober or named; or a word with whitespace in front of a
				# "-" and more parts, hosts or command word (' -u root -p hunter2'). Marked here; in front of both _stop_diagnostics marks
				# each, mssh's first positional by its reading, which tells it better ('--timeout 5' is the hosts to mssh, a command word to
				# assign_roles). Marked while it is typed too where the cursor ends the line, as there (not in an open quote, which will
				# hold more)
				if not typing(token) or (ends_line(token) and not token.open_quote):
					found.append(Diagnostic(token.start, token.start + len(token.raw), 'options', shape))
				continue
			if typing(token):
				# still being typed
				continue
			if role == ROLE_HOSTS:
				if not checked or hosts_word_holds_options(token.text) or dash_after_whitespace(token.text):
					# no host is looked up, queued or named where an mssh of the line gives a password (diagnose) or the run's hosts word
					# is not known (above), and none where the word holds options (before the "--", _stop_diagnostics marks it): no
					# part of it is a host (mssh stops, also at whitespace in front of a lone "-" and more)
					continue
				if not _shell_expands(token, request.shell):
					found.extend(self._host_diagnostics(token, states, now, wanted, reach))
				split = _brace_split(token, request.shell, self.unicode)
				if split is not None:
					found.append(split)
		found.extend(self._option_diagnostics(options, {option.long for option in _flags_given(words, roles, self.spec)}))
		found.extend(marked)
		if not stops:
			# (behind a word that it stops at, mssh says nothing of the command)
			found.extend(self._command_diagnostics(words, roles, start, said, typing, ends_line, request.before + request.after))
		return found

	def _host_diagnostics(self, token, states, now, wanted, reach):
		'''
		Unknown hosts, range surprises and unreachable hosts in a hosts word. reach is (the hosts
		in mssh's unavailable list, and _line_settings of the line).
		'''
		def verdict(host):
			if reach[3] and (reach[5] or self.mark):
				# (no name is unknown where ssh is asked about it, and ping says nothing where mssh goes another way or by a route of the
				# config: nobody is asked)
				return 'unsure'
			answer = self._verdict(host, states, now, wanted)
			return 'unsure' if answer == 'invalid' and self._mssh_may_know(host, reach) else answer
		def unreachable(host, user, own_user=''):
			return self._unreachable(host, _run_name(host, user, reach[4], own_user), states.get(host), now, reach)
		found = []
		for user, name, (start, end) in _host_parts(token):
			if not name:
				continue
			size = _ipv4_members(name, 0)[1] if _ipv4_range(name) else _range_size(name)
			if size is not None and size > HOSTS_PER_NAME_LIMIT:
				found.append(Diagnostic(start, end, 'range', '{}: more than {:,} hosts, mssh rejects it'.format(name, HOSTS_PER_NAME_LIMIT)))
				continue
			members = self._host_members(name)
			if members is None:
				if verdict(name) == 'invalid':
					found.append(Diagnostic(start, end, 'unknown', self._unknown_message(name, states, now)))
				else:
					why = unreachable(name, user)
					if why:
						found.append(Diagnostic(start, end, 'unreachable', why))
			elif members:
				members, total, own_users = members
				# an alias can list a host for two users: the host counts once, each run name can be unreachable
				hosts = _unique(members)
				answers = {host: verdict(host) for host in hosts}
				item = self._range_diagnostic(name, hosts, [answers[host] for host in hosts], total, (start, end), states, now, wanted)
				if item is not None:
					found.append(item)
				down = _unique(member for member, own_user in zip(members, own_users)
					if answers[member] != 'invalid' and unreachable(member, user, own_user))
				if down:
					_, more = _punctuation(self.unicode)
					shown = ', '.join(down[:3] + ([more] if len(down) > 3 else []))
					found.append(Diagnostic(start, end, 'unreachable', '{}: {} unreachable ({})'.format(name, len(down), shown)))
		return found

	def _host_members(self, name):
		'''
		(members, how many, the user each member is written with or '') for an alias or a range, the
		members up to RANGE_MEMBERS_LIMIT; None for one host; () for a range that cannot be expanded or
		counted here (letters, hex, _range_size) and for a network: nothing is said about it. The members of an IPv4 range
		are addresses: they are only pinged, never unknown. Only alias members have users (an env file's
		dbs=postgres@db1). A range makes each name once, as mssh checks it once (n[1-11][1-11] makes n111
		twice); an alias lists a host once per user it is written with (a@node1,b@node1 are two runs of
		node1), and how many counts each host once. A range with an end missing (node[1-]) is one host
		name, as mssh takes it (an invalid one).
		'''
		if _ipv4_range(name):
			members, total = _ipv4_members(name)
			return members, total, [''] * len(members)
		number = self.hosts.alias_index(name)
		if number is not None:
			members = self.hosts.alias_members(number)
			# a@node1,b@node1: two run names (each can be unreachable), one host to count; checked up to
			# the member limit, as a range is
			pairs = _unique(list(zip(members, self.hosts.alias_member_users(number))))[:RANGE_MEMBERS_LIMIT]
			return [member for member, _ in pairs], len(set(members)), [user for _, user in pairs]
		if '/' in name:
			# a network (10.0.0.0/24): addresses, never unknown
			return ()
		if '[' not in name or _has_open_range(name):
			return None
		total = _range_size(name)
		if not total:
			# none is as none counted: a range counting down (n[1-999999999][5-1]) is walked for no member
			return ()
		members = list(itertools.islice(_iter_range(name), RANGE_MEMBERS_LIMIT + 1))
		if len(members) > RANGE_MEMBERS_LIMIT:
			# past the limit: counted, a name made twice twice
			members = members[:RANGE_MEMBERS_LIMIT]
		else:
			total = len(members)
		return (members, total, [''] * len(members)) if members != [name] else None

	def _mssh_may_know(self, name, reach):
		'''
		Whether mssh may know a name the prober found nowhere: the line names its own hosts, env or
		config files (mssh reads them at Enter, from the shell's directory), has mssh ask ssh about it
		(a jump host, a proxy, -F or HostName in -ea), or the name is a variable of the shell (the
		prober may have started from another shell).
		'''
		return reach[3] or _in_environ(name.rsplit('@', 1)[-1].strip().strip('$'))

	def _valid_at_once(self, name):
		'''An IP address or a hosts-file name: valid without DNS.'''
		return bool(self.hosts.sources(name) & SRC_HOSTS_FILE) or _is_ip_address(name)

	def _verdict(self, name, states, now, wanted):
		'''
		What is known about one host: 'valid', 'invalid', 'unsure', or '' (the prober is asked).
		A host whose answer or ping is not fresh goes into wanted.
		'''
		state = states.get(name)
		if self._valid_at_once(name):
			# no DNS needed, only a ping
			if state is None or not state.fresh_ping(now):
				wanted.append(name)
			return 'valid'
		if needs_probe(state, now):
			wanted.append(name)
		return state.fresh_validity(now) if state is not None else ''

	def _option_diagnostics(self, options, flags):
		'''
		Conflicting options: two of one exclusive group (the later one is marked), a value option
		given twice with different values (the earlier one), an option with no effect on this line
		(OPTION_NO_EFFECT). options: (token, OptionSpec, name, value, word typed, value typed) per
		word mssh reads as its options (read_option_word: not one it stops at, '--pass=x'), in order.
		flags: the long strings of the line's flags (_flags_given), those written together too.
		'''
		found = []
		on_line = {option.long for _, option, _, _, word_done, _ in options if word_done} | flags
		groups = {}
		values = {}
		for token, option, name, value, word_done, value_done in options:
			if not word_done:
				continue
			span = (token.start, token.start + len(token.raw))
			if option.group:
				first = groups.setdefault(option.group, (option, name))
				if first[0].long != option.long:
					found.append(Diagnostic(span[0], span[1], 'options', '{} cannot be used with {} (mssh stops with an error)'.format(name, first[1])))
			if option.nargs != '0' and not option.repeat and value is not None and value_done:
				earlier = values.get(option.dest)
				if earlier is not None and earlier[1] != value:
					# no value is named, whatever the option: any can hold a password (-u='--pass hunter2', -phunter2), and the
					# last one is on the line being typed
					found.append(Diagnostic(earlier[0].start, earlier[0].start + len(earlier[0].raw), 'options',
						'{} given twice: mssh uses the last one'.format(earlier[2])))
				values[option.dest] = (token, value, name)
			for entry, kind, others, why in self.no_effect:
				if entry != option.long:
					continue
				if kind == 'with':
					applies = any(other in on_line for other in others)
				else:
					applies = not any(other in on_line or self._on_by_default(other) for other in others)
				if applies:
					found.append(Diagnostic(span[0], span[1], 'options', '{} does nothing: {}'.format(name, why)))
		return found

	def _stop_diagnostics(self, argv, typing, ends_line):
		'''
		The words of argv that mssh stops at, and those told by their shape alone. argv: mssh's words as the shell gives them (a substitution one word, the
		redirections out), up to the remote command where that is typed without quotes: its words are the command's, or mssh takes them (_command_diagnostics).
		Returns (the marks, where each word starts that mssh stops at): an unknown word, or a word in the value
		place of an option that needs one, the marks that say "mssh stops with an error"; and a dash word that names no option and
		holds a character the shell may expand (`--passwd~`, `--pass[`: _EXPANDED), which has no mark, as what it becomes is not
		known: one of these may be a word mssh stops at, and the word after it a password (of those, only a "~" is plain text, to the typed
		guard in _run_diagnostics: the others are not read there at all). Not two options that conflict (-su -nsu), and on Python 3.6 not an
		unknown word that is a command word there, the one with a "~" too (`--passwd~` as `--passwd`: the line runs). The cursor in a word
		leaves it unmarked (below), not out of this list. A word told by its shape alone (marked as said below) is
		not in it either: mssh stops at it, but the mark claims no stop.

		A word being typed is left alone, except the line's last word where mssh stops at it and it holds a "=" or its name starts none of
		mssh's option names (ends_line; '--js' may still become --json), as Enter would run the line as it stands. Also left alone: a word in an open quote, and
		the value of -ea or -ia typed (-ea '-U admin', -ea -oX=y), which becomes ssh's or ipmitool's word.

		The scan ends at a word that prints mssh's help or version, as mssh does: no word after it is marked. A word in the
		value place of an option that needs one is that option's value when mssh's parser takes it (a word that reads as no
		option: a password, the value of -ea or -ia as takes_passed_on_value says), and then it is skipped; any other is marked
		"-t needs a value" without showing it (-p -Ab12, -ea -p 2222, -u --config_file=x), except a word read as unsure (-t -$X).
		On Python 3.6 an unknown word is a command word, not marked, except where mssh refuses it in an option's value place (-t -5,
		-ea --pass=x) and a password option's name (cut short, or followed by a space: '--pass hunter2'). A word mssh stops at
		is named up to its first "=" or whitespace, as what follows may be a password ('--pass hunter2' is named --pass, '-q x'
		-q); a password option's whole name followed by a space ('--password hunter2') is told that the value goes after "=" or as
		the next word, and a flag of mssh's and a word ('-q x') that mssh's options and their values go one per word (any other
		option's whole name and a space, '--username root', is a command word), and one that goes on after a password option's whole
		name with no "=" ('--password$PW') is named by that option. A word told by its shape alone is marked with a text that names
		nothing and claims no stop: options and more in one word (options_in_one_word: '-u root -p hunter2', ' -p x', also '-m -2',
		which mssh runs as -m=-2; outside an option's value place also one option still wanting a value and more, '-ww 80', which
		mssh runs as -ww=80), a word with whitespace in front of a "-" in an option's value place (-k ' -phunter2'), and the
		hosts word, mssh's first positional, holding a part that starts with "-" ('web1 -p hunter2'), where mssh stops.
		'''
		def reading(token):
			if token.text.startswith('-') and any(char in _EXPANDED for char in token.raw):
				return 'unsure', []
			return read_option_word(token.text, self.spec)
		have_hosts = False
		pending = None    # nargs of an option still taking the words that follow as values
		owner = None      # (the option, as typed) whose value the next word may be
		read = []
		for token in argv:
			value_of, owner = owner, None
			passed_on = value_of is not None and value_of[0].dest in PASSED_ON_DESTS
			if passed_on and takes_passed_on_value(value_of[0].dest, token.text, self.spec):
				pending = None
				continue
			if token.text == '--':
				break
			verdict, readings = reading(token)
			if (verdict != 'unsure' and options_in_one_word(token.text, self.spec if value_of is None else None)
					and getattr(self.spec.lookup(token.text)[0], 'dest', '') not in PASSED_ON_DESTS):
				# options and more in one word, by its shape alone, wherever it stands (the hosts too: diagnose leaves it to this
				# mark), and one option still wanting a value and more outside an option's value place ('-ww 80', '-t 5': since 0.38;
				# as a value, -p '-dt 5', it is that value); not -ea='-o A=b -o C=d', which is ssh's
				read.append((token, 'one word', None, False))
				pending = None
				continue
			if value_of is not None and dash_after_whitespace(token.text):
				# whitespace in front of a "-" in an option's value place, a password's too (-k ' -phunter2', -p ' -x'): mssh stops
				read.append((token, 'value place', None, False))
				pending = None
				continue
			if value_of is not None and value_of[0].dest in PASSWORD_DESTS and verdict in ('positional', 'unsure'):
				# its password (assign_roles). A word mssh's parser reads as an option is no password: mssh's error is that the
				# option expects an argument, marked below without the word
				pending = None
				continue
			if verdict == 'positional':
				if pending is not None:
					pending = pending if pending == '+' else None
				elif not have_hosts:
					have_hosts = True
					if hosts_word_holds_options(token.text):
						# the hosts word holding a part that starts with "-" ('web1 -p hunter2', '--timeout 5', ' -pv'): mssh stops
						read.append((token, 'hosts word', None, False))
				continue
			pending = None
			# the option whose value this word is, when it needs one: mssh's error is that the option expects an argument
			needs = value_of is not None and value_of[0].nargs in ('1', '+')
			if verdict == 'options':
				option, attached, _ = readings[-1]
				if attached is None and option.nargs != '0':
					pending = option.nargs
					owner = (option, token.text if token.text in self.spec.by_string else option.long)
			if needs or verdict != 'options':
				# a word in the value place is one mssh refused whatever it reads as: argparse takes a word for the value only when it
				# reads as no option (a word that is positional here, the passwords and the values of -ea and -ia taken above). (passed_on: while
				# the value of -ea or -ia is typed, it may still become ssh's or ipmitool's word)
				read.append((token, verdict, value_of[1] if needs else None, passed_on))
			elif any(option.dest in ('help', 'version') for option, _, _ in readings):
				# mssh prints it and exits: the words after it are never read
				break
		found = []
		stops = []
		for token, verdict, why, quiet in read:
			if verdict in ('unknown', 'unsure') and sys.version_info < (3, 7) and why is None and self.spec._password_spelling(token.text) is None:
				# on Python 3.6 a word that starts none of mssh's options is a command word, except in an option's value place
				# and a password option's name ('--pass', '--pass hunter2'), where mssh stops: one that is unsure too (`--passwd~`
				# as `--passwd`: the line runs)
				continue
			if verdict == 'unsure':
				# no mark: what the shell makes of the word is not known. One that names no option may be one mssh stops at
				# (`--passwd~ hunter2 web1`: the word after it is not a hosts word, as it is not where `--passwd hunter2` is)
				if self.spec.lookup(token.text)[0] is None:
					stops.append(token.start)
				continue
			if why is not None or verdict in ('unknown', 'error'):
				# a word mssh stops at, however the cursor sits in it (below: a word being typed is left unmarked)
				stops.append(token.start)
			# without the whitespace in front of it (a word with some is marked by its shape alone)
			text = token.text.lstrip()
			name, sign, _ = text.partition('=')
			if text.startswith('--'):
				# what follows the space may be a password ('--pass hunter2')
				name = text[:_name_end(text)]
			# the word as a message names it: up to its first whitespace too, as mssh's own error names it ('-q x' is named -q):
			# what follows may be a password (a name of nothing, '= -p x' as the hosts word, is named by nothing)
			shown = (name.split(None, 1) or [''])[0]
			# a word being typed is left alone, except the line's last word once mssh stops at it as an option's value, or
			# at a "=" in it or a name that starts none of mssh's option names ('--js' may become --json, '-pr' -pre);
			# and always the value of -ea or -ia, and a word in an open quote, which will hold more
			if typing(token) and (quiet or token.open_quote or not (ends_line(token) and (verdict == 'options' or sign
					or not any(string.startswith(name) for string in self.spec.by_string)))):
				continue
			if verdict == 'one word':
				message = ONE_WORD_MARK
			elif verdict == 'value place':
				message = VALUE_MARK
			elif verdict == 'hosts word':
				message = HOSTS_WORD_MARK
			elif why is not None:
				message = '{} needs a value (mssh stops with an error)'.format(why)
			elif text[len(name):len(name) + 1] == ' ' and name in self.spec.by_string and self.spec.by_string[name].nargs != '0':
				# an option's whole name with its value after a space in the same word ('--password hunter2', '--password a=b')
				message = '{} takes its value after = or as the next word (mssh stops with an error)'.format(name)
			elif text[len(shown):len(shown) + 1].isspace() and read_option_word(shown, self.spec)[0] == 'options':
				# a flag of mssh's and a word in one word ('-q x')
				message = "{} and more in one word: mssh's options and their values go one per word (mssh stops with an error)".format(shown)
			elif sign and read_option_word(name, self.spec)[0] == 'options':
				# a flag of mssh's given a value ("-q=uroot", "--json=x", "-qj=x"): the name is mssh's
				message = '{} takes no value (mssh stops with an error)'.format(name)
			else:
				# a word that goes on after a password option's whole name with no "=" ('--password$PW', a typo of --password=) is
				# named by that option alone, as mssh's error names it, whatever follows the name: that may be the password
				# ('--password-Secr3t'), and no text of the word tells it from another program's option (rsync's --password-file=x)
				glued = _glued_password_name(shown, self.spec)
				if glued:
					message = '{} takes its value after = or as the next word (mssh stops with an error)'.format(glued[0])
				else:
					message = '{} is not an mssh option (mssh stops with an error)'.format(shown)
			found.append(Diagnostic(token.start, token.start + len(token.raw), 'options', message))
		return found, stops

	def _command_diagnostics(self, words, roles, start, said, typing, ends_line, line):
		'''
		The marks in a remote command typed without quotes, which starts at words[start], each with what mssh itself says of the line at Enter, in short: on
		the words that it takes or drops from the command where it runs the line as up to 6.91 (said: line_roles'), else on the option of the command that is
		mssh's too, for a password or for hosts to skip (multiSSH3._refused_line_note). (Until every line is read by the rule of assign_roles.) A mark names
		an option, never a value or another word of the command. A word being typed is marked at the line's end alone, as Enter would run the line so, and a
		"--" that is being typed is not marked: it may go on to be a long option.
		'''
		copies = start == len(words)
		if copies:
			# (the rule starts no command here: behind -M, one in quotes. A -f, -s or -G behind such words still makes a copy, as up to 6.91)
			start = next((index for index, (role, _) in enumerate(roles) if role == ROLE_COMMAND), start)
		if (ROLE_SEPARATOR, None) in roles[:start]:
			return []
		taken = []
		for token, (role, _) in zip(words[start:], roles[start:]):
			# (the copy option may be written together with flags, -qf FILE)
			if copies and _COPY_OPTIONS.isdisjoint(option.dest for option, _, _ in read_option_word(token.text, self.spec)[1]):
				continue
			if role == ROLE_SEPARATOR:
				# (what stands behind it is the command's. It is marked itself where mssh drops it and takes no option)
				taken = taken or [token]
				break
			if role in (ROLE_OPTION, ROLE_COMMAND) and _may_be_msshs(token.text, self.spec):
				taken.append(token)
		lead = ''
		if said is None and taken:
			# (the command's first word as line_roles tells mssh of it: the two say one thing. A command in quotes stays one: "ls $DIR")
			texts = [_program_text(token, _as_mssh_gets(token)) if index == start and not copies else _as_mssh_gets(token)
				for index, (token, (role, _)) in enumerate(zip(words, roles)) if role != ROLE_REDIRECTION]
			if copies:
				said = _mssh_says('_as_up_to_6_91', texts, self.spec)
			readings = read_option_word(taken[-1].text, self.spec)[1]
			option = readings[-1][0] if readings and readings[-1][1] is None and readings[-1][0].nargs != '0' else None
			# (no mark ahead of an encoding: what is typed there is seldom one, grep -e)
			if said is None and option is not None and option.dest != 'encoding':
				# its value is typed next: nothing but blanks stands behind it on the line (no |, ; or & of the shell's, where none can come). The shells ask
				# behind a blank, so not again before an Enter behind that value (shutdown -r +5)
				if not typing(taken[-1]) and not line[taken[-1].start + len(taken[-1].raw):].strip():
					texts.append(_whole_value(option))
					said = _mssh_says('_as_up_to_6_91', texts, self.spec)
					lead = 'with a {} behind it, '.format('number' if _wants_a_number(option) else 'value')
			if said is None:
				lead = ''
				said = _mssh_says('_refused_line_note', texts, self.spec)
				taken = [token for token in taken if said and token.text.startswith(_in_short(said).split()[0])][:1]
		if not said:
			return []
		# (what the shell makes of a word that it may expand is not known)
		marked = [token for token in taken if _EXPANDED.isdisjoint(token.raw)
			and not (typing(token) and (token.open_quote or token.text == '--' or not ends_line(token)))]
		advice = ''
		if 'in quotes' in said:
			advice = 'quote the command'
			# (and where the note says the other way too: the option meant for mssh. Not ahead of a value, where the mark is long already)
			if 'behind the hosts' in said and not lead:
				advice += ', or put {} in front'.format('them' if 'write them ' in said else 'it')
		# (of a -- that mssh drops, the note's first words: the line editor cuts the line under the prompt at the terminal's width. Of an option that goes to the
		# command, the whole first sentence: where its value will be seen, before Enter)
		message = lead + (_in_short(said).partition(', or ')[0] + _punctuation(self.unicode)[0] + advice if advice else said.partition(': ')[2].partition('. ')[0])
		return [Diagnostic(token.start, token.start + len(token.raw), 'command', message) for token in marked]

	def _on_by_default(self, string):
		'''Whether a flag (by its long string) is on without being given: the mssh config turned it on.'''
		option = self.spec.lookup(string)[0]
		return option is not None and option.nargs == '0' and self.flag_sets.get(option.long) is True and self.flag_defaults.get(option.dest, False)

	def _line_settings(self, words, roles):
		'''
		(whether unreachable hosts are skipped, the ping expiry in seconds, whether the line names
		its own lookup files or has mssh ask ssh about them, the user -u gives or '', whether the plain name of a host says nothing here)
		for the options of a line (_line_way tells the last, and the route that has ssh asked).

		Skipping: the last of -su / -nsu on the line, else the mssh config's default (--script leaves it as it is, since 6.51);
		--ipmi skips no host but for a copy (mssh reaches the host's BMC). Ping expiry:
		$MSSH_COMPLETE_PING_TTL, else mssh's unreachable host expiry (-uhe on the line, else its
		default). Lookup files: --env_file(s), --host_file, --config_file. User: the last -u on the
		line, else the mssh config's default (_line_user).
		'''
		flags = {option.dest: self.flag_sets[option.long] for option in _flags_given(words, roles, self.spec) if option.long in self.flag_sets}
		expiry = None
		lookup = False
		user = None
		for token, (role, option) in zip(words, roles):
			if option is None:
				continue
			if role == ROLE_OPTION and option.dest in LOOKUP_DESTS:
				lookup = True
			if option.dest == 'unavailable_host_expiry':
				value = token.text if role == ROLE_VALUE else self.spec.lookup(token.text)[1]
				if value is not None and _is_digits(value):
					expiry = int(value)
			elif option.dest == 'username':
				value = token.text if role == ROLE_VALUE else self.spec.lookup(token.text)[1]
				if value is not None:
					user = value
		def flag(dest):
			return flags.get(dest, self.flag_defaults.get(dest, False))
		skipping = flag('skip_unreachable') and not self._to_bmcs(words, roles)
		ttl = os.environ.get('MSSH_COMPLETE_PING_TTL', '')
		if _is_digits(ttl) and int(ttl) > 0:
			expiry = int(ttl)
		if expiry is None:
			default = next((option.default for option in self.spec.options if option.dest == 'unavailable_host_expiry'), '')
			expiry = int(default) if _is_digits(default) else 600
		route, other = self._line_way(words, roles)
		return skipping, expiry, lookup or bool(route & _ASKED_ROUTES), self._line_user(user), other

	def _line_user(self, given):
		'''
		The user -u gives the hosts of a line: given (the last -u value on the line, None without
		one), else the mssh config's default; stripped as run_command_on_hosts strips it.
		'''
		if given is None:
			given = next((option.default for option in self.spec.options if option.dest == 'username'), '')
		return given.strip()

	def _unreachable(self, name, run_name, state, now, reach):
		'''
		Why a host looks unreachable, or None: it failed in a recent mssh run, or stopped answering
		ping. run_name: the name the host has in this run (_run_name), which mssh's list is keyed by;
		ping does not depend on the user.
		'''
		unavailable, skipping, expiry = reach[:3]
		# (where the line takes another way to its hosts, neither the list nor ping says anything of it: _line_way)
		if reach[5]:
			return None
		if run_name in unavailable:
			dash, _ = _punctuation(self.unicode)
			return '{}: {}unreachable in a recent mssh run'.format(name, 'will be skipped' + dash if skipping else '')
		# (ping goes by the plain name, not by a config's route: it says nothing there)
		if (not self.mark and state is not None and state.fresh_ping(now) == 'silent' and state.answered_at
				and now - state.answered_at <= expiry):
			return '{}: no answer to ping (answered {} min ago)'.format(name, max(1, int((now - state.answered_at) // 60)))
		return None

	def _unknown_message(self, name, states, now):
		dash, _ = _punctuation(self.unicode)
		meant = self._did_you_mean(name, states, now)
		return '{}: unknown host'.format(name) + (dash + 'did you mean {}?'.format(meant) if meant else '')

	def _did_you_mean(self, name, states, now):
		'''
		The one known host name meant instead of name: the same once leading zeros are dropped
		(gpu017 -> gpu17), else one edit away (names of at least 4 characters); None when there is
		no such name or more than one.
		'''
		def possible(candidate):
			state = states.get(candidate)
			return candidate != name and not (state is not None and state.fresh_validity(now) == 'invalid')
		same = [candidate for candidate in _zero_variants(self.hosts.names, name) if possible(candidate)]
		if same:
			return same[0] if len(same) == 1 else None
		if len(name) < 4:
			return None
		close = [candidate for candidate in _one_edit_names(self.hosts.names, name) if possible(candidate)]
		return close[0] if len(close) == 1 else None

	def _range_diagnostic(self, name, members, verdicts, total, span, states, now, wanted):
		'''The warning for a range or an alias with members mssh would reject (verdicts: theirs, in order), or None.'''
		unknown = []
		checked = 0
		for member, verdict in zip(members, verdicts):
			if verdict:
				checked += 1
				if verdict == 'invalid':
					unknown.append(member)
		if not unknown:
			return None
		dash, more = _punctuation(self.unicode)
		if checked < total:
			message = '{}: {} of {} checked, {} unknown so far'.format(name, checked, total, len(unknown))
		else:
			shown = ', '.join(unknown[:3] + ([more] if len(unknown) > 3 else []))
			message = '{}: {} of {} hosts unknown ({})'.format(name, len(unknown), total, shown)
			padded = _padded_range(name)
			if padded is not None:
				# every member is asked about, so the suggestion can appear once the prober answers
				verdicts = [self._verdict(member, states, now, wanted) for member in _iter_range(padded)]
				if all(verdict == 'valid' for verdict in verdicts):
					message += dash + 'did you mean {}?'.format(padded)
		return Diagnostic(span[0], span[1], 'range', message)

	def suggest(self, request, deadline=None):
		'''
		The grey suggestion for a line with the cursor at its end, or None (never one with a control character).

		The current word's most likely value (when its share of the scores reaches T_WORD), then,
		when each following positional slot's top value reaches T_LINE, those slots: the hosts and
		the first command. Options are never added. The suggestion always extends the typed text: none behind half an escape (_half_escaped), as it
		brings its own.
		'''
		if _half_escaped(request.before):
			return None
		ghost = self._suggest(request, deadline)
		return None if ghost is None or _has_control(ghost.text) else ghost

	def _suggest(self, request, deadline):
		if request.after.strip():
			return None
		tokens = lex(request.before)
		if not tokens or _command_name(tokens[0].text) not in MSSH_NAMES:
			return None
		# (asked at each key: mssh is not)
		context = parse_context(request.before, request.after, self.spec, request.shell, self._apart, False)
		if context is None or (context.slot == SLOT_VALUE and context.option.dest in PASSWORD_DESTS):
			return None
		rule = assign_roles(context.words, self.spec, len(context.words) - 1, True)
		if _for_mssh_to_say([word.text for word in context.words[rule.end:]], rule, self.spec):
			# (behind such a line stands what the other reading has there: a file once copied is none to remove)
			return None
		if context.slot == SLOT_COMMAND and not context.quoted and context.mode == 'plain' and context.command_words and not context.apart:
			return self._suggest_command_words(context, request.shell, deadline)
		typed = context.value
		values = {}
		# (a quoted argument is one of the command words, where mssh reads its own options: _stays_a_command_word)
		argument = context.mode == 'plain' and context.command_words and not context.whole
		for candidate in self._slot_candidates(context, deadline):
			if candidate.text.startswith(typed) and (not argument or _stays_a_command_word(candidate.text, context.separated)):
				values[candidate.text] = max(values.get(candidate.text, 0.0), candidate.score)
		top, share = _top_share(values)
		if top is None:
			return None
		share *= self._support(context, top)
		if share < T_WORD:
			return self._suggest_shared_start(context, typed, values, request.shell)
		rest = _suggested_text(request.shell, context, top[len(typed):])
		if rest is None:
			return None
		if context.open_quote and context.slot == SLOT_COMMAND:
			rest += '"' if context.open_quote == '"' else "'"
		continuation, rest_share = self._continuation(context, top, request.shell, deadline)
		if continuation and rest_share >= T_LINE:
			return Ghost('line', rest + continuation, min(share, rest_share))
		# (a web address with a password only in a whole past command, which a quoted command is: not as one word, in a quoted argument either)
		if not rest or not context.whole and _holds_url_secret(top):
			return None
		return Ghost('word', rest, share)

	def _suggest_shared_start(self, context, typed, values, shell):
		'''
		When no value of the current slot is sure enough: the start all of them share, as TAB would
		insert it, once they were used often enough between them. Never closes a quote.
		'''
		common = _common_prefix(list(values))
		# (the start that several past commands share is none of them: none where one of them holds a URL's password)
		if len(common) <= len(typed) or any(map(_holds_url_secret, values)):
			return None
		uses = 0
		for value in values:
			uses += self.usage(context, value)[0]
			support = float(uses) / (uses + SUPPORT)
			if support >= T_WORD:
				break
		if support < T_WORD:
			return None
		rest = _suggested_text(shell, context, common[len(typed):])
		return None if rest is None else Ghost('word', rest, support)

	def _suggest_command_words(self, context, shell, deadline):
		'''
		Suggestion for a command typed as unquoted words: the rest of the most likely past command
		whose words start with the typed ones, each word escaped so the remote command is the same.
		Never a word holding whitespace: mssh would run each command word as its own command; nor one that
		starts with a dash, which mssh may read as its own option (_stays_a_command_word).
		'''
		typed = context.command_words
		commands = {}
		features = {}
		for feature, score in score_features(self.knowledges, 'c:' + ' '.join(typed), context.features, deadline).items():
			words = words_as_typed(feature[2:])
			if len(words) >= len(typed) and words[:len(typed) - 1] == typed[:-1] and words[len(typed) - 1].startswith(typed[-1]):
				key = tuple(words)
				commands[key] = commands.get(key, 0.0) + score
				features.setdefault(key, []).append(feature)
		top, share = _top_share(commands)
		if top is None:
			return None
		uses = sum(self._uses(feature)[0] for feature in features[top])
		share *= float(uses) / (uses + SUPPORT)
		next_words = {}
		for words, score in commands.items():
			next_words[words[len(typed) - 1]] = next_words.get(words[len(typed) - 1], 0.0) + score
		word, word_share = _top_share(next_words)
		word_share *= float(uses) / (uses + SUPPORT)
		rest = _shell_escape(shell, top[len(typed) - 1][len(typed[-1]):], True)
		more = ''.join(' ' + _shell_escape(shell, extra, True) for extra in top[len(typed):])
		if more and share >= T_LINE and all(_stays_a_command_word(extra, context.separated) for extra in top[len(typed) - 1:]):
			return Ghost('line', rest + more, share)
		word_rest = _shell_escape(shell, word[len(typed[-1]):], True)
		if word_rest and word_share >= T_WORD and _stays_a_command_word(word, context.separated) and not _holds_url_secret(word):
			return Ghost('word', word_rest, word_share)
		return None

	def _uses(self, feature, knowledges=None):
		'''(times used, last used unix time) of a feature, over all knowledge (or the given knowledges).'''
		count = last = 0
		for knowledge in self.knowledges if knowledges is None else knowledges:
			key = knowledge.feature_key(feature)
			if key is not None:
				uses, when = knowledge.feature_uses(key)
				count += uses
				last = max(last, when)
		return count, last

	def usage(self, context, value, knowledges=None):
		'''(times used, last used unix time) of a value of the current slot, over all knowledge (or the given knowledges).'''
		if context.slot == SLOT_HOSTS:
			features = ['h:' + value, 't:' + value[_last_host_start(value)[1]:]]
		elif context.slot == SLOT_VALUE:
			features = ['v:{}={}'.format(context.option.dest, value)]
		elif context.slot == SLOT_OPTION:
			option = self.spec.lookup(value)[0]
			features = ['o:' + option.long] if option else []
		else:
			features = [('f:' if context.mode in PATH_MODES else 'c:') + value]
		return max([(0, 0)] + [self._uses(feature, knowledges) for feature in features])

	def _support(self, context, value):
		'''uses / (uses + SUPPORT) for a value of the current slot: evidence behind a suggestion.'''
		uses = self.usage(context, value)[0]
		return float(uses) / (uses + SUPPORT)

	def _slot_candidates(self, context, deadline, shell='zsh', response=None, just_used=()):
		'''
		The slot values the providers rank for the current slot, unframed (they note directives on response). just_used: hosts arguments that
		are listed however many hosts there are (the picker's).
		'''
		response = Response(context) if response is None else response
		if context.slot == SLOT_OPTION:
			# (a password attached to its option, -pSECRET, is a password as after -p, -p= and --password=)
			option, attached = self.spec.lookup(context.prefix)
			if option is not None and attached and option.dest in PASSWORD_DESTS:
				response.directives.add('nodefault')
			return self._options(context, shell)
		if context.slot == SLOT_VALUE:
			return self._values(context, response, deadline)
		if context.slot == SLOT_HOSTS:
			return self._hosts(context.value, context, deadline, listed=just_used)
		return self._commands(context, response, deadline)

	def _continuation(self, context, value, shell, deadline):
		'''
		The following positional slots nobody typed yet, as text, and the smallest share among them.

		After a hosts value: the first command. After an option value: the hosts (when not typed)
		and the first command (when not typed). Only in plain mode, never after commands.
		'''
		if context.mode != 'plain' or context.open_quote or context.slot in (SLOT_OPTION, SLOT_COMMAND):
			return '', 0.0
		features = set(context.features)
		if any(feature.startswith('c:') for feature in features):
			return '', 0.0
		text = ''
		shares = []
		if context.slot == SLOT_HOSTS:
			hosts = value
			features.update(make_features([], value, []))
		else:
			hosts = context.hosts
			features.add('v:{}={}'.format(context.option.dest, value))
			if not context.hosts:
				hosts, share = _top_share(self._feature_values('h:', features, deadline))
				if hosts is None:
					return '', 0.0
				text += ' ' + _shell_escape(shell, hosts)
				shares.append(share)
				features.update(make_features([], hosts, []))
		# one on one on several hosts each needs a command of its own: with one command mssh stops
		if self._apart(context.words, context.roles, hosts):
			return text, min(shares, default=0.0)
		command, share = _top_share(self._feature_values('c:', features, deadline))
		quote = _quote_command(command, shell) if command is not None else None
		if quote is None:
			return '', 0.0
		text += ' ' + quote + command + quote
		shares.append(share)
		return text, min(shares)

	def _feature_values(self, kind, features, deadline):
		'''value -> score of every feature of a kind ('h:', 'c:'), scored against features.'''
		return {feature[len(kind):]: score for feature, score in score_features(self.knowledges, kind, sorted(features), deadline).items()}

	def _frame(self, candidates, context, request, base, directives=()):
		'''
		Turn slot values into replacements for the shell's word, best first, without duplicates.

		For bash, and for any shell that inserts the text as it is (request flag insert=1: the picker),
		text left unquoted is escaped for that shell, except when bash's TAB quotes file names itself.
		ble.sh (flag ble=1) quotes what it inserts itself, as zsh and fish do. base is _word_base of the
		request (query has it: it raises context.fold_start by its length): None offers nothing.
		'''
		literal = (request.shell == 'bash' and request.flags.get('ble') != '1') or request.flags.get('insert') == '1'
		# bash's own TAB quotes file names itself; what the picker inserts nobody quotes
		bash_quotes = request.shell == 'bash' and request.flags.get('insert') != '1' and 'files' in directives
		prefix = context.prefix
		if base is None:
			# the shell's word is not the end of what was parsed (e.g. backslash escapes): offer nothing
			return []
		lead = prefix[:context.value_start]
		# whatever found it: only from fold_start on may it differ from the word in case
		fold_start = context.fold_start
		out = []
		seen = set()
		for candidate in sorted(candidates, key=lambda candidate: (-candidate.score, candidate.text)):
			full = lead + candidate.text
			if not _starts(full, prefix, context.icase, fold_start) or full in seen:
				continue
			rest = full[len(prefix):]
			if literal:
				if context.open_quote and any(char in _QUOTE_SPECIAL[context.open_quote] for char in rest):
					continue
				if _bang_in_double_quotes(request.shell, context.open_quote, rest):
					continue
				if context.slot == SLOT_COMMAND and 'plain' in directives and not _PLAIN.issuperset(rest):
					continue
				if not context.open_quote and not bash_quotes:
					rest = _shell_escape(request.shell, rest, _literal_word(context))
			if _has_control(rest):
				continue
			seen.add(full)
			text = full[len(base):len(prefix)] + rest
			raw = full[len(base):]
			out.append(Candidate(text, candidate.description, candidate.group, candidate.score, raw if raw != text else None))
			if len(out) >= MAX_CANDIDATES:
				break
		return out

	def _options(self, context, shell):
		word = context.prefix
		used = {option.dest for option, _ in context.options if not option.repeat}
		groups = {option.group for option, _ in context.options if option.group}
		scores = score_features(self.knowledges, 'o:', context.features)
		# option names are matched in any case only when the word starts none as typed, used ones included:
		# readline, finding no candidate in the case typed, puts in the first one's spelling (-q -S became -s)
		icase = context.icase if not _starts_some(self.spec.strings, word) else None
		out = []
		for option in self.spec.options:
			if option.dest in used or (option.group and option.group in groups):
				continue
			score = scores.get('o:' + option.long, 0.0) + PRIOR
			if shell == 'bash' and (word in ('', '-') or word.startswith('--')):
				strings = [option.long]
			elif shell == 'bash':
				strings = [string for string in option.strings if not string.startswith('--')]
			else:
				strings = option.strings
			for string in strings:
				if _starts(string, word, icase, context.fold_start):
					out.append(Candidate(string, option.help, 'options', score))
		return out

	def _values(self, context, response, deadline):
		option = context.option
		dest = option.dest
		word = context.value
		if dest in PASSWORD_DESTS:
			response.directives.add('nodefault')
			return []
		lead = 'v:{}='.format(dest)
		icase = context.icase
		# in any case from fold_start on: the last host of -X, a path's last part (values that are no paths
		# have no "/")
		start = context.fold_start - context.value_start
		out = [Candidate(feature[len(lead):], 'used before', 'history', score)
			for feature, score in score_features(self.knowledges, lead + word, context.features, deadline, icase, len(lead) + start).items()]
		if dest == 'config_file':
			# what mssh 6.68 and earlier wrote to its history, an index built from it, and the shell's history still hold
			out = [candidate for candidate in out if not self.spec.holds_password_word(candidate.text)]
		if dest in PATH_DESTS:
			response.directives.add('files')
		elif dest == 'identity_file':
			response.directives.add('files')
			out.extend(self._key_files(word, icase, start))
		elif dest in USER_DESTS:
			users = set(self.users)
			if os.environ.get('USER'):
				users.add(os.environ['USER'])
			out.extend(Candidate(user, 'user', 'users', PRIOR) for user in users if _starts(user, word, icase, start))
		elif dest == 'skip_hosts':
			# the members that can complete the host being typed (after the last separator and "user@")
			host = _last_host_start(word)[1]
			out.extend(self._hosts(word, context, deadline, boost=self._members(context.hosts, word[host:], icase, start - host)))
		elif dest == 'completion':
			out.extend(Candidate(action, '', 'values', PRIOR) for action in COMPLETION_ACTIONS if _starts(action, word, icase, start))
		elif dest == 'encoding':
			out.extend(Candidate(name, '', 'values', PRIOR) for name in ENCODINGS if _starts(name, word, icase, start))
		if option.default and _starts(option.default, word, icase, start):
			out.append(Candidate(option.default, 'default', 'defaults', PRIOR / 2))
		return out

	def _key_files(self, word, icase=None, start=0):
		directory = os.path.expanduser('~/.ssh')
		try:
			entries = os.listdir(directory)
		except OSError:
			return []
		out = []
		for name in sorted(entries):
			if name.endswith('.pub') or not (name.startswith('id_') or name + '.pub' in entries):
				continue
			text = '~/.ssh/' + name
			if _starts(text, word, icase, start):
				out.append(Candidate(text, 'key', 'keys', PRIOR))
		return out

	def _members(self, hosts_text, prefix='', icase=None, start=0):
		'''
		The host names a hosts argument names, as far as the index knows them (aliases, number
		ranges), that start with prefix (with icase prefix[start:] in any case): the first
		RANGE_MEMBERS_LIMIT of them, as for its warnings.
		'''
		import itertools
		members = set()
		for word in split_hosts(hosts_text or ''):
			room = RANGE_MEMBERS_LIMIT - len(members)
			if room <= 0:
				break
			word = word.rpartition('@')[2]
			alias = self.hosts.alias_index(word)
			if alias is not None:
				named = self.hosts.alias_members(alias)
			else:
				# expand_ranges checks each name it makes again (_iter_range raised on a value holding a [);
				# a range past its limit names no member, and costs nothing to find out
				named = expand_ranges(word)
			members.update(itertools.islice((name for name in named if _starts(name, prefix, icase, start)), room))
		return members

	def _hosts(self, text, context, deadline, boost=frozenset(), listed=()):
		'''Candidates for a hosts argument whose text so far is text: complete its last host. listed: hosts arguments no group hides.'''
		cut, start = _last_host_start(text)
		lead, host_prefix = text[:start], text[start:]
		user = text[cut:start - 1] if start > cut else ''
		icase = context.icase
		# where in host_prefix matching in any case starts: fold_start, at the host itself unless the
		# shell's word starts later (bash's COMP_WORDBREAKS : in WEB:a)
		fold = max(0, context.fold_start - context.value_start - start)
		scores = {}
		for feature, score in score_features(self.knowledges, 't:' + host_prefix, context.features, deadline, icase, 2 + fold).items():
			scores[feature[2:]] = score
		out = []
		if not start:
			# one host typed: whole hosts arguments used before
			for feature, score in score_features(self.knowledges, 'h:' + text, context.features, deadline, icase, 2 + fold).items():
				if feature[2:] not in scores and len(feature) - 2 <= MAX_HOSTS_TEXT:
					out.append(Candidate(feature[2:], 'used before', 'history', score))
		# with icase only the lookups match the host typed in any case: the names found stay apart (mssh's aliases,
		# its list of unreachable hosts and -X compare them exactly)
		aliases = set()
		for number, name in self.hosts.aliases_with_prefix(host_prefix, icase, fold):
			aliases.add(name)
			out.append(Candidate(lead + name, 'alias, {} hosts'.format(self.hosts.alias_size(number)), 'aliases', scores.get(name, 0.0) + 2 * PRIOR))
		names = set(self.hosts.names_with_prefix(host_prefix, icase, fold))
		# the history's names, which its lookup found starting with the host typed
		names.update(name for name in scores if '[' not in name and '/' not in name)
		names -= aliases
		# mssh's list is keyed by the name a host runs as: the user typed with it, else -u's (for -X's too: the label says how the run would find them)
		unavailable = self._listed_for(context.words, context.roles)
		line_user = self._line_user(next((value for option, value in reversed(context.options or ())
			if option.dest == 'username' and value is not None), None))
		def unreachable(name):
			# most often none is: then no name needs making
			return bool(unavailable) and _run_name(name, user, line_user) in unavailable
		def host_score(name):
			score = scores.get(name, 0.0) + PRIOR
			if name in boost:
				score += 1.0
			if unreachable(name):
				score *= UNAVAILABLE_PENALTY
			return score
		def single(name):
			return Candidate(lead + name, 'unreachable recently' if unreachable(name) else '', 'hosts', host_score(name))
		# ranges and networks typed before, e.g. node[1-3]: a range's members are not listed beside them, unless typed
		# on their own before or named by the hosts argument (-X). range_union writes each member
		# once (expanding hundreds of wide ranges one by one outlasted the shells' wait), up to
		# HIDDEN_MEMBERS_LIMIT members.
		ranges = []
		for name, score in scores.items():
			if ('[' in name or '/' in name) and name not in aliases:
				out.append(Candidate(lead + name, 'used before', 'groups', score))
				ranges.append((-score, name))
		in_ranges = range_union([name for _, name in sorted(ranges)], RANGE_MEMBERS_LIMIT, HIDDEN_MEMBERS_LIMIT)
		names -= in_ranges - set(boost) - set(scores)
		if len(names) <= GROUP_THRESHOLD:
			out.extend(single(name) for name in names)
			return out
		covered = set()
		for group_text, members in self.hosts.groups():
			if _starts(group_text, host_prefix, icase, fold) and len(members) > 1 and names.issuperset(members):
				covered.update(members)
				out.append(Candidate(lead + group_text, '{} hosts'.format(len(members)), 'groups', sum(host_score(member) for member in members)))
		rest = names - covered
		if len(rest) <= GROUP_THRESHOLD:
			out.extend(single(name) for name in rest)
		else:
			for group_text in compact_names(rest):
				members = expand_ranges(group_text)
				description = '{} hosts'.format(len(members)) if len(members) > 1 else ''
				out.append(Candidate(lead + group_text, description, 'groups' if len(members) > 1 else 'hosts', sum(host_score(member) for member in members)))
			used = sorted((name for name in names if scores.get(name)), key=lambda name: -scores[name])[:20]
			out.extend(single(name) for name in used)
		# the hosts the hosts argument names stay listed one by one (for -X), and so do those of listed
		out.extend(single(name) for name in sorted(names & set(boost).union(word[start:] for word in listed if _starts(word, lead))))
		return out

	def _commands(self, context, response, deadline):
		word = context.prefix
		icase = context.icase
		out = []
		if context.mode in ('sync', 'gather'):
			response.directives.add('files')
		if word.count('#') % 2 == 1:
			at = word.rfind('#')
			for magic in MAGIC_STRINGS:
				if _starts(magic, word[at:], icase, max(0, context.fold_start - at)):
					out.append(Candidate(word[:at] + magic, 'replaced per host', 'magic', 1e6))
		# only the word being completed is matched in any case, and of a path in it only the last part
		# (fold_start): the words typed before it and the directories stay as typed
		if context.mode in PATH_MODES:
			for feature, score in score_features(self.knowledges, 'f:' + word, context.features, deadline, icase, 2 + context.fold_start).items():
				out.append(Candidate(feature[2:], 'used before', 'history', score))
		elif context.whole:
			# whole commands, the current word last (not in a quoted argument, which mssh joins with the other words: its
			# words follow them, as for words typed as words)
			for feature, score in score_features(self.knowledges, 'c:' + word, context.features, deadline, icase, 2 + context.fold_start).items():
				out.append(Candidate(feature[2:], '', 'history', score))
		elif context.command_words:
			typed = context.command_words[:-1]
			partial = context.command_words[-1]
			# a word holding whitespace would make mssh run each command word as its own command, and one that starts
			# with a dash may be mssh's own option: only where a dash is typed; the current word, unquoted, is the whole prefix
			start = context.fold_start
			dashes = context.separated or partial[:1] == '-'
			if not typed:
				for feature, score in score_features(self.knowledges, 'p:' + partial, context.features, deadline, icase, 2 + start).items():
					if _stays_a_command_word(feature[2:], dashes):
						out.append(Candidate(feature[2:], '', 'history', score))
			else:
				following = {}
				lead = 'c:' + ' '.join(typed) + ' '
				for feature, score in score_features(self.knowledges, lead + partial, context.features, deadline, icase, len(lead) + start).items():
					words = words_as_typed(feature[2:])
					if len(words) > len(typed) and words[:len(typed)] == typed and _starts(words[len(typed)], partial, icase, start) and _stays_a_command_word(words[len(typed)], dashes):
						following[words[len(typed)]] = following.get(words[len(typed)], 0.0) + score
				out.extend(Candidate(text, '', 'history', score) for text, score in following.items())
		# (not behind the = of a file option of mssh's own, Context.files: that names a file of this machine, which this shell reads)
		if context.mode == 'plain' and context.command_words is not None and not context.files:
			response.delegate = (context.command_word_index, context.command_prefix, list(context.command_words))
			if context.quoted:
				# the current word is in a quote of this shell: the glues write the names for the open quote
				response.directives.add('quoted')
			if context.whole:
				# and it is a quoted command, its first word too (whose prefix is empty): its words are the remote shell's text,
				# which mssh hands on whole (a space is quoted for the remote shell, only a newline leaves a name out); not a
				# quoted argument, which mssh joins with the command's other words
				response.directives.add('whole')
		return out

#%% ------------ The host's own file names ----------------
# TAB in a path on the remote host asks that host for its names, over the connection ssh shares already and over nothing else: no
# connection is opened, no key or password tried. Today's answer goes out first; only a TAB that was pressed asks (request flag ask=SECONDS):
# bash's own, one in ble.sh, zsh's, fish's, and the line editor's, which has the answer from editor_host_names.
# seconds one TAB may wait for the host, both ssh processes together (MSSH_COMPLETE_REMOTE_TIMEOUT sets it, 0 asks nobody). Measured with
# OpenSSH 7.4 to 10.6 on one machine: ssh -G 6 to 14 ms, a command over the connection 24 to 63 ms, a listing of 20,000 names 30 to 130 ms
# (the look at a lone link adds about 50 ms there with bash 4.2 as sh, which expands the names; 0.35 s at 100,000 names). The rest is for the
# way to the host and a login shell that loads a site's modules. Not in it: the 20 ms (Python 3.14) to 40 ms (3.6) that mssh takes to load and to
# say whom to ask (_remote_destination), and 8 to 30 ms more for each 1,000 hosts of a group, the most on a busy machine
REMOTE_LIMIT = 1.0
REMOTE_PAUSE = 60.0       # seconds in which no host is asked after one did not answer in time: its command may hang there, in one of the ten sessions a connection has
REMOTE_LATE_NAME = 'remote-paths.late'   # touched when a host did not answer in time
# what became of the listings over each connection, lines of the connection (its socket) and one of: "ran", the first time (it is asked from then
# on, however late it may be: what the server runs for a command does not change while a connection lasts), "other" (the host ran something else
# in the listing's place, a forced command) or "late=SECONDS" (it had not started within the seconds given). Behind an "other" TAB does not ask
# again: it would run that command each time. Nor behind two late ones with the seconds it would give now: that may be a second factor, which it
# would ask for each time; one may be a host that is slow for once
REMOTE_LISTINGS_NAME = 'remote-paths.listings'
# bytes of a listing: some 100,000 names of 40 characters. A host that sends more is let go as a late one: the start that its names share is
# not known, and it would fill the temporary directory for as long as it is waited for
REMOTE_OUTPUT_LIMIT = 4 * 1024 * 1024
# characters taken of a name: 255 bytes is the longest a Linux or macOS file system holds, and ls -p may put a "/" behind it. One name
# of 100,000 from a host would keep bash busy for a quarter of a minute: readline puts a word on the line in quadratic time
REMOTE_NAME_LIMIT = 256
# names in a second answer. Measured in a real bash, 4.2 and 5.2, on a busy machine (the fastest of 9): one TAB with 5,000 names from a host
# that answers at once took 0.4 s, today's answer with as many names of this machine 0.5 to 0.7 s; with 10,000 it took 0.8 s before the host's
# own time, too near the limit
REMOTE_CANDIDATES = 5000
# columns of the title, host and folder, over the line editor's menu of the names; a longer one is shortened from the left. On 80 columns the title
# and the counter have 77: the longest counter (REMOTE_CANDIDATES) takes 11 and the marks around the filter 5, so 40 leave the filter 21
REMOTE_TITLE = 40
# the line in front of the names (what a startup file prints comes before it, with or without an end of its own; a forced command prints none)
# and the one behind them, with the exit status of ls: without it the names may be cut short
REMOTE_MARK = 'MSSH-LIST'
REMOTE_END = 'MSSH-END '
# The listing's ssh, which can use the shared connection at the socket alone. ssh connects by itself whenever that connection fails it (a
# socket nobody listens at, one that just ended, no session left at the server): it then runs `false` in place of a connection and ends.
# -F none: no option of the config. x.invalid: over a shared connection the name stands in messages only, and no DNS has it (RFC 2606)
REMOTE_SSH = ('-F', 'none', '-o', 'ControlMaster=no', '-o', 'ProxyCommand=false', '-o', 'BatchMode=yes')
# one command, read alike by the login shells bash, zsh, fish and csh; the script in it is run by sh. Its ls is the program and no alias, its
# names are neither quoted nor translated; -p marks directories; -A leaves out . and .. No -L, which would mark a link to a directory too: ls
# then looks at what every link leads to, and one link into a dead mount (/scratch on a sick node) holds it up for good. Only where one name
# goes on from the text typed (its arguments are the directory and that text) is that name looked at: a directory, or a link to one, gets " /"
# behind the status (ls marked a directory already). Where readline ignores the case the text is a pattern there, [dD][aA] for da (remote_names)
REMOTE_COMMAND = ("env LC_ALL=C QUOTING_STYLE=literal sh -c 'echo; echo " + REMOTE_MARK + '; ls -1Ap -- "$0"; s=$?; set -- "$0"$1*; '
	'[ $# = 1 ] && [ -d "$1" ] && s="$s /"; echo ' + REMOTE_END + "$s' {} '{}'")
# what may stand in a path sent to a host and in a name taken from one: letters and digits (of any language), and the marks that neither a
# shell nor readline reads inside a word that starts with "/"
_PLAIN_PATH = r'[\w/.+,@%=:-]*'
# a user in front of a host, with its @: a name (ssh and the config's Match exec commands get it), not user:password
_PLAIN_USER = _PLAIN.difference(',=/:%')

# zsh's parameters that hold the line or a part of it, by the end of their names: PREFIX, IPREFIX, ISUFFIX, ... (POSTDISPLAY: grey text, MATCH:
# what =~ or (#m) found in it, ZLE_LINE_ABORTED: a line given up by Ctrl-C)
_ZSH_LINE = ('PREFIX', 'SUFFIX', 'POSTDISPLAY', 'MATCH', 'ZLE_LINE_ABORTED')

class RemoteLate(Exception):
	'''A host gave no whole answer in the time it had, or more than is read (REMOTE_OUTPUT_LIMIT).'''

class RemoteQuestion(object):
	'''
	What TAB asks a host: the file names in the directory of path there. hosts: what of the line says which host (_line_hosts); lead: the
	text of a quoted command in front of path; limit: the seconds it may take; base: what of the word the shell keeps (_word_base).
	fish: whether fish asks (remote_names). folds: how names go on from the text typed, one behind the other until one goes on: None in the case
	typed, or a CaseFold. inner: whether the answer is to say that no quote is closed and no space comes, as the path stands in a quote that the command
	itself has open. dots:
	whether a hidden name is one where no "." is typed. ending: what of a name stands behind the cursor, where the shell offers names that end so (zsh).
	cycle: whether bash's menu-complete asks, which shows one word at a time. destination: the host asked, once it is known (answer).
	'''
	__slots__ = ('engine', 'base', 'hosts', 'lead', 'path', 'limit', 'fish', 'folds', 'inner', 'dots', 'ending', 'cycle', 'destination')

	def __init__(self, engine, base, hosts, lead, path, limit, fish, folds, inner, dots, ending, cycle):
		self.engine = engine
		self.base = base
		self.hosts = hosts
		self.lead = lead
		self.path = path
		self.limit = limit
		self.fish = fish
		self.folds = folds
		self.inner = inner
		self.dots = dots
		self.ending = ending
		self.cycle = cycle
		self.destination = None

	def answer(self, first):
		'''
		The second answer, which takes the place of first, today's: the names in the host's folder that go on from the text typed and nothing
		else, as TAB gives them at a prompt there. No name of this machine's, by a delegate or the shell's own default, and no word of mssh's
		history: beside the names it could only hold back what they share, and alone it names what the host does not have. Where no name goes
		on, the answer offers nothing. Where the host gives no listing it holds the directive vain alone: first stands then, but goes in front of
		no key that was typed meanwhile. None where no host is asked: first stands. After a host that is late none is asked for REMOTE_PAUSE seconds.
		'''
		import re
		directory = self.path[:_path_start(self.path)]
		typed = self.path[len(directory):]
		directives = {'nodefault', 'listed'}
		if self.inner:
			# (behind a name no quote is closed and no space comes: what the operator types on stands inside the command's own quote)
			directives.add('unfinished')
		vain = Response(first.context)
		vain.directives = {'vain'}
		notes = os.path.join(self.engine.directory, REMOTE_LISTINGS_NAME)
		try:
			self.destination = _remote_destination(self.engine, *self.hosts)
			# (the host's time starts here: a group of 10,000 hosts, written out on a busy machine, left it none, and one late host stops the asking for a minute)
			until = time.monotonic() + self.limit
			shared = _connection_to_ask(self.destination, self.limit, until, notes) if self.destination is not None else None
			if shared is None:
				return None
			# (the first of the folds: where an exact name comes first, the look at a lone link is at the case typed, or an exact link beside
			# DATA would not be alone)
			names = remote_names(shared, directory, typed, self.limit, until, directives, notes, self.fish, self.dots, self.folds[0])
		except RemoteLate:
			_debug('remote paths: no answer in time')
			with open(os.path.join(self.engine.directory, REMOTE_LATE_NAME), 'a') as f:
				os.utime(f.name, None)
			return vain
		if names is None:
			return vain
		context = first.context
		start = context.prefix[:context.value_start] + self.lead + directory
		# a name goes in up to its first character that is not plain, or that is one too many, and is not finished there: left out, it would let
		# another one look alone (job-new/ beside "job old/", behind rm -rf /scratch/jo), hidden or not, as readline counts it. Of one that starts with
		# such a character nothing goes in, but it counts; "." and "..", and a start that reads so, are none (this directory and the one above).
		# (in a terminal that is not UTF-8 only ASCII is plain: the second byte of a letter such as U+00DB is a control character there)
		plain = re.compile(_PLAIN_PATH, 0 if self.engine.unicode else re.ASCII)
		for fold in self.folds:
			parts = ((name, plain.match(name, 0, REMOTE_NAME_LIMIT).group()) for name in names)
			going = [(name, part) for name, part in parts if part.rstrip('/') not in ('.', '..') and _starts(start + part, context.prefix, fold, context.fold_start)]
			if going:
				break
		if self.ending:
			# (where names end as what stands behind the cursor, those alone, as at zsh's own TAB)
			going = [(name, part) for name, part in going if name.rstrip('/')[len(typed):].endswith(self.ending)] or going
		words = {start + part for name, part in going}
		cut = {start + part for name, part in going if part != name}
		if cut:
			# (cut: bash's glue puts no name in by a key that would take one cut short for a whole one. Under menu-complete the whole names alone go, and
			# the glue drops them where fewer than two are there)
			directives.update(('unfinished', 'cut'))
			if self.cycle:
				words = {start + part for name, part in going if part == name}
		words = sorted(words, key=lambda word: (word.lower(), word) if fold else word)
		if context.icase and len(words) > 1 and words[0].lower() == words[-1].lower():
			# (directories that differ only in case, which readline ignores: TAB stops in front of the "/", as at a prompt)
			words = [word.rstrip('/') for word in words]
		if len(words) > REMOTE_CANDIDATES:
			# the last one in order stays: the start that the words shown share, which bash puts in, is then the start that all of them share
			words = words[:REMOTE_CANDIDATES - 1] + words[-1:]
		response = Response(context)
		# (plain characters, in a quote or out of it: nothing to escape)
		response.candidates = [Candidate(word[len(self.base):]) for word in words]
		response.cut = {word[len(self.base):] for word in cut}
		# (unfinished is this answer's own to say: the first one's is about this machine's names)
		response.directives = {word for word in first.directives if word not in ('files', 'icase', 'unfinished') and word[:5] != 'more='} | directives
		return response

def remote_question(engine, request, context, base):
	'''
	What to ask the host of the line for the word being typed (a RemoteQuestion), or None: every condition of the design's "When it asks",
	each told without starting a process.

	No password that a word of the line names as one leaves by it: the one word that goes to ssh is a host that the index has from elsewhere,
	with its user, and the one that goes to the host is a path of plain characters behind no word that speaks of a password. Another program's
	password that starts with a "/" and stands behind an option of another name (redis-cli -a /x) goes, to the host that gets it at Enter.
	'''
	import re
	limit = _remote_limit(request.flags.get('ask', '0'))
	# (a hosts file of the line's own says which names are hosts and stand for no group: mssh is asked by the one it reads without the option)
	# (nor where ipmitool goes to the host's BMC: -M, but for a copy)
	if not limit or not engine.asks or base is None or engine._to_bmcs(context.words, context.roles) or not context.dests <= ASK_DESTS or 'host_file' in context.dests:
		return None
	lead, path, quoted = '', context.value if context.remote else '', False
	# (what of a name goes on behind the cursor: ls /srv/|zz)
	behind = re.match(r'[\w.+,@%=:-]*', request.after).group()
	if context.slot == SLOT_COMMAND and context.mode == 'plain':
		if context.whole and dash_after_whitespace(' ' + context.prefix):
			# (a quoted word that starts with a "-" and holds more may be options of mssh's, a password among them: '-u root -p /x')
			return None
		lead, path = context.command_prefix, context.command_words[-1]
		typed = split_at_cursor(request.before, '', True)
		front = [word.text for word in typed.before]
		# (nor for the file of a -f behind a program that the shell names, $DEST -f /va, which may be a copy's after all: one of this machine's)
		start, at = _command_start(context.words, context.roles, engine.spec), len(front) - 1
		if start < at and assign_roles(context.words, engine.spec, at)[at][0] != ROLE_COMMAND:
			if _program_text(context.words[start], _as_mssh_gets(context.words[start])) == _UNNAMED:
				return None
		# (whether the command itself has a quote open at the cursor)
		quoted = any(word.open_quote for word in lex(context.prefix)[-1:])
		if quoted and request.flags.get('cycle') == '1':
			# (nor a name of the host's: see Engine.query)
			return None
		# (mssh HOST runs the line's command as ssh HOST does: this shell's quote goes by the rule of the quotes in it)
		within = _in_open_quotes(lex('ssh host') + typed.before[1 + start:] + [typed.current]) if quoted else ''
		if within is None:
			return None
		if quoted:
			# (path is what stands behind the last blank or mark that ends a command, also inside the quote)
			path = within
			lead = context.prefix[:len(context.prefix) - len(path)]
			# (not in fish, which closes its own quote behind a file's name, in front of the end of that one; nor under ble.sh in front of a name that goes
			# on behind the cursor, where it puts a name of its menu in front of that: TAB TAB wrote another path)
			if not context.prefix.endswith(path) or request.shell == 'fish' or behind and request.flags.get('ble') == '1':
				return None
		if lead[-1:] == '`':
			# a path behind a closed `...`: what stands in front of its "/" is not known
			return None
		# (the words of a quoted command's text end at blanks and at the marks that end a command. An mssh run there has password options of its own.
		# Of a quoted argument with a blank in it, 'x /a', command_words holds that text's words alone: the one in front of its quote is the line's,
		# and counts but for an option of mssh's own, --password=x; an sshpass anywhere in front counts, whose option the quote may stand behind)
		in_front = front[-1:] if context.roles[len(front) - 2][0] != ROLE_OPTION else []
		if (any(_names_a_password(word) for word in in_front + context.command_words[:-1] + re.split(r'[\s;|&()`]+', lead))
				or any(os.path.basename(word) == 'sshpass' for word in front)
				or password_like(' '.join(context.command_words[:-1] + [lead]))):
			# the word being typed may be the password itself, 'mysql --pass /a/b', or a part of it: in a quoted command every word in front of
			# the cursor counts, as a ; or a | that starts a command for the engine may stand in a password of its own quotes
			return None
	if path[:1] != '/' or not re.fullmatch(_PLAIN_PATH, path):
		return None
	_, inner, texts = _outer_view(request.before)
	if len(inner) > len(texts):
		# a substitution open at the cursor, which the operator's own shell runs: the path is read on this machine
		return None
	hosts = _line_hosts(engine, request, context)
	if hosts is None or _remote_was_late(engine.directory):
		return None
	# (zsh's glue takes the host's names, and no others, in another case where none goes on in the case typed and no more of a name stands behind the cursor:
	# the operator's matchers say there which)
	folds = (None, case_fold(request.flags)) if 'names' in request.flags and not behind else (context.icase,)
	# (as the shell takes its own: fish lists none, zsh without glob_dots and readline with match-hidden-files off, whose glue says so)
	dots = request.shell != 'fish' and request.flags.get('dots') != '0'
	return RemoteQuestion(engine, base, hosts, lead, path, limit, request.shell == 'fish', folds, quoted, dots, behind if request.shell == 'zsh' else '',
		request.flags.get('cycle') == '1')

# ssh with its options and the host: a word with a "/" in it, but for a URI, is no host's name (grep -i ssh /var/log/secure)
_SSH_AND_HOST = r'(?:^|[\s;|&(/])ssh(?: -[{}]*(?:[{}] ?\S+)?)*(?: --)? (?:ssh://\S+|[^\s-][^\s/]*)'.format(_SSH_FLAG_LETTERS, _SSH_VALUE_LETTERS)

def _runs_what_follows(ahead):
	'''Whether what stands ahead of a word says that it is a command: a shell's or su's -c (-lc), or ssh with its options and the host.'''
	import re
	command = re.split('[;|&]', ahead)[-1]
	return bool(re.search(r'\s-\w*c$', command) and re.search(r'(?:^|[\s(/])(?:\w*(?<!s)sh|su|runuser)\s', command) or re.search(_SSH_AND_HOST + '$', ahead))

# a word that is one quote, open to its end (a ' in '...' is written '\'')
_ONE_OPEN_QUOTE = r'''(?s)(?:'(?:[^']|'\\'')*|\$'(?:[^'\\]|\\.)*|"(?:[^"\\]|\\.)*)\Z'''

def _in_open_quotes(words):
	'''
	What may be a path to ask for at the end of words, a command's up to the cursor, behind the quotes that are open there, each in the one before. A quote
	that holds a command, behind a shell's -c or ssh HOST, is read on as the words of that one: /va of sudo sh -c 'tail /va. In any other a path starts right
	behind the quotes (tail '/va): what stands behind a blank there may be the end of a password. '' where there is none, and where no quote is open. None
	where the quote may hold a password: behind other text of the word (-p'x /a), behind an option (-a '/a), and in a command with a plain word with
	"pass" in it in front (SET PASSWORD = '/a).
	'''
	import re
	text = ''
	while words and words[-1].open_quote:
		word, ahead = words[-1], [one.text for one in words[:-1]]
		if not re.match(_ONE_OPEN_QUOTE, word.raw):
			return None
		if not _runs_what_follows(' '.join(ahead)):
			# (- and -- take no value, so what stands behind them is no option's. The word with "pass" in it: in the same command, up to a ; | or &)
			if re.match(r'-(?!-?$)', ''.join(ahead[-1:])) or re.search(r'(?i)(?:^|\s)\w*pass\w*[:=]?(?:\s|$)', re.split(r'[;|&]', ' '.join(ahead))[-1]):
				return None
			return word.text.lstrip('"\'')
		text, words = word.text, lex(word.text)
	# (a & alone inside a word is a part of it, as in a command with no such quote: && ends a command here)
	found = re.search(r'(?:^|(?<!\\)(?:[\s;|(]|&&))((?:(?!&&)[^\s;|(])*)$', text)
	return found.group(1) if found else ''

def _is_read_again(ahead, command, word):
	'''
	Whether word, at the cursor behind the text ahead of a remote command, is read by more than the remote shell, or not as a word of its own: in a quote that
	is open there (what it holds may be a command for another shell), right behind a shell's -c, in what ssh HOST runs, and behind eval, watch, pdsh, clush, rsh, dsh,
	pssh, parallel and mssh itself, which hand their words to a shell once more. command: of ahead, the command it ends in. What word holds in a quote that it opens itself
	counts to that: behind sh -c 'cat no shell reads the name once more than the quotes say, behind sh -c 'eval cat one does.
	'''
	import re
	words = lex(ahead)
	# (a closed $(...) is a word of the command that it stands in, as the outer view has it, and starts none: "ssh $(cat node) cat NAME)
	view, inner, texts = _outer_view(ahead)
	# (in a subshell that is still open, what it holds: x=$(id); (ssh n2 cat NAME)
	while len(inner) > len(texts):
		view, inner, texts = _outer_view(inner[-1])
	if texts:
		command = view.rpartition('\n')[2].rstrip()
	if _opens_a_quote(word):
		command = (command + ' ' + re.sub('["\']', ' ', word).rpartition(' ')[0]).rstrip()
	return bool(words and words[-1].open_quote or _runs_what_follows(command) or re.search(_SSH_AND_HOST + r'\s', command)
		or re.search(r'(?:^|[\s(/])(?:eval|watch|pdsh|clush|rsh|dsh|pssh|parallel-ssh|parallel)(?!\S)', command)
		# (mssh with a word behind it, its hosts: grep mssh FILE and which mssh FILE run none)
		or re.search(r'(?:^|[\s(/])(?:{})\s+\S'.format('|'.join(MSSH_NAMES)), command))

# The parts of _NO_NESTED_QUOTE, what brings no quotes of its own into a line: with all of it taken out, a substitution that is left is open, or its quotes
# may not read one behind the other. So a flat reader (lex, bash's glue) names the right open quote behind a substitution that is closed and whose quotes
# are balanced and plain: a "..." of text, variables and substitutions without quotes, and a '...' with no " in it. A comment, a case, whose patterns end in
# a ")" of their own, and an escaped quote or \ can mislead it. Checked against the parser of bash 4.2, 5.1 and 5.2 on made lines
# a $name (whole: read in parts, a long line left open took seconds), a ${...} with no quote in it, or an escaped letter or mark: \n, \.
_UNQUOTED_PART = r'''\$\w+(?!\w)|\$\{[^(){}"'`\\$<>\n]*\}|\\[^"'`\\$\n]'''
# text with no quote in it, in which a "#" starts no word (there it is a comment's); (...), $(...) and $((...)) of such text, one in the other
_TEXT_PART = r'''(?!case\s)(?:[^()"'`\\#$\n]|(?<![\s;|&()<>`])#|''' + _UNQUOTED_PART + ')'
_GROUP_PART = r'\((?:' + _TEXT_PART + r'|\$?\((?:' + _TEXT_PART + r')*\))*\)'
# a '...' with no ", no substitution and no \ in front of its end, and a "..."
_SINGLE_PART = r''''(?:[^'"`$<>\\\n]|\\(?![\n'])|\$(?![(\[{])|[<>](?!\())*\''''
_DOUBLE_PART = r'''"(?:[^"'`\\$<>\n]|\$(?![\w(\[{])|[<>](?!\()|\$''' + _GROUP_PART + '|' + _UNQUOTED_PART + r''')*"'''
_PARTS = '(?:' + '|'.join((_SINGLE_PART, _DOUBLE_PART, _TEXT_PART, r'\$?' + _GROUP_PART)) + ')*'
_NO_NESTED_QUOTE = '(?s)' + '|'.join((
	r'\\.',                        # an escaped character
	r'[$<>]\(' + _PARTS + r'\)',   # a closed $(...), $((...)), <(...) or >(...)
	'`' + _PARTS + '`',
	r'''\$\{(?:[^(){}"'`\\$<>]|\$(?![(\[{])|[<>](?!\())*\}''',   # ${x:-y}, ${NODES[@]/#/root@}
	r'\$\{\w*\Z',                  # the name of a variable that is being typed
))

def _quotes_may_nest(line):
	'''
	Whether a substitution on the line is open at its end or may hold quotes of its own. What reads the line's quotes one behind the other, as lex and the
	glues do, may then name one as open that is not, or none.
	'''
	import re
	# ($$' is the shell's process number and a quote, which lex reads as the start of a $'...')
	return "$$'" in line or bool(re.search(r'[$<>]\(|\$[{\[]|`', re.sub(_NO_NESTED_QUOTE, '', line)))

def _reads_two_ways(line):
	'''
	Whether a substitution on the line is open at its end, or the line's quotes, read one behind the other, leave another one open there than those outside
	its substitutions: what zsh and ble.sh, which read their line themselves, are told by.
	'''
	view, inner, texts = _outer_view(line)
	if len(inner) > len(texts):
		# (left open: a substitution, or a "(" alone, which brings no quotes of its own, as in the pattern zz(a|b)x)
		return _quotes_may_nest(line)
	return "$$'" in line or [word.open_quote for word in lex(line)[-1:]] != [word.open_quote for word in lex(view)[-1:]]

def _opens_a_quote(text):
	'''Whether the last word of a remote command's text starts with a quote that is open there: one that the command opens itself.'''
	words = lex(text)
	return bool(words) and bool(words[-1].open_quote) and words[-1].raw.startswith(words[-1].open_quote)

def _names_a_password(word):
	'''Whether a word of a remote command, as typed, is an option with "pass" in its name, or sshpass, whose -p takes the password.'''
	name = word.strip('\'"\\$').lower()
	# (the option's name alone: the value behind its "=" may be any path, --exclude=/etc/passwd)
	return name[:1] == '-' and 'pass' in name.partition('=')[0] or os.path.basename(name) == 'sshpass'

def _remote_limit(text):
	'''The seconds a request's ask flag gives: REMOTE_LIMIT where it names none, 0 (nobody is asked) for what is no number.'''
	if not text:
		return REMOTE_LIMIT
	return float(text) if _is_digits(text.replace('.', '', 1)) else 0.0

def _line_hosts(engine, request, context):
	'''
	What of the line says where its run goes, for _remote_destination: (the text of its hosts word, the user -u gives, whether an option stands in
	front of that word), or None where mssh may take another word for its hosts, or get another text or user than the line shows.
	'''
	number = next((number for number, (role, _) in enumerate(context.roles) if role == ROLE_HOSTS), None)
	if number is None or not _hosts_word_known(context.words, context.roles, engine.spec) or _shell_expands(context.words[number], request.shell):
		return None
	user = next((value for option, value in reversed(context.options) if option.dest == 'username' and value is not None), None)
	if user is None and 'username' in context.dests:
		# -u among short options written together (-quroot), whose value the options here do not hold
		return None
	return context.words[number].text, engine._line_user(user), number > 0

def _remote_destination(engine, hosts, user, behind_option):
	'''
	The first host that a run on hosts (_line_hosts) goes to, of those that mssh does not have on its list of unreachable ones, as the run gives it to
	ssh ([user@]host), or None where that one is not known.

	Which hosts the text stands for, mssh says itself, as it does for a run that starts now: by this shell's variables, the env files and the hosts file
	as they are. It looks nothing up for that, starts nothing and prints nothing. (The index has an answer too, its aliases, from another time and
	maybe from another shell's variables: by that one TAB asked another host than the command went to. And no rule on the text tells where the two
	agree: a variable may stand in front of a group, inside one, or have the name of one of its hosts.)

	Known is only a host the index holds: a password that the line gives in a place where mssh takes it for the hosts (mssh -P hunter2 web1, where -P
	is no password option of mssh's) is none. Two sources often hold a password as a host: mssh's history, once such a line has run, and an env file's
	variable, a list of hosts to the index where a comma stands in it (DBPW=Tr0ub4,dor9). Where an option stands in front of the hosts word, they
	alone do not make a name typed there known; the members of an alias typed by its own name are. (A third, mssh's own known hosts file, holds one
	where DNS answered for such a line's word and an sshd stood there: it counts, as it is what makes the hosts one works on known.)
	'''
	mssh = _import_mssh()
	# (mssh keeps a range or a network of more than this whole, as one name that nobody knows. Written out, a /12 took it 11 s and 1 GB)
	mssh._HOSTS_PER_NAME_LIMIT = ALIAS_HOSTS_LIMIT
	unavailable = read_unavailable(engine.directory)
	for word in mssh._host_tokens_in_order(hosts):
		doubted = SRC_HISTORY | SRC_ALIAS if behind_option and engine.hosts.alias_index(word.rpartition('@')[2]) is None else 0
		# (a user typed with the word has taken the place of its hosts' own)
		for name in mssh.expand_hostnames_local([word])[0]:
			own_user, _, member = name.rpartition('@')
			run = _run_name(member, '', user, own_user)
			if run in unavailable:
				continue
			known = engine.hosts.sources(member) & ~doubted
			plain = run[:1] != '-' and _PLAIN.issuperset(member) and _PLAIN_USER.issuperset(run[:-len(member)])
			return run if known and plain else None
	return None

def _remote_was_late(directory):
	'''Whether a host did not answer in time less than REMOTE_PAUSE ago.'''
	try:
		return 0 <= time.time() - os.stat(os.path.join(directory, REMOTE_LATE_NAME)).st_mtime < REMOTE_PAUSE
	except OSError:
		return False

def _run_ssh(args, until, **variables):
	'''
	Run ssh: (its exit status, its output, as it is once ssh has ended). The status is None where ssh was not done by the time until
	(time.monotonic()), or wrote more than REMOTE_OUTPUT_LIMIT: it is ended then.

	In a session of its own: no terminal to ask anything on, and one group to end, the config's Match exec commands with it. Its output goes
	to a file without a name: the process that holds the connection has a pipe open longer than our ssh lives. ssh gets no MSSH_PASSWORD, nor
	the line typed, which `set -a` in the shell puts into the environment: in COMP_*, in ble.sh's COMPS and COMPV (the word), in zsh's own
	parameters (_ZSH_LINE), and in variables of the glue's, ble.sh's and bash-completion's whose names have small letters (only a name without
	any goes on).
	'''
	import signal
	import subprocess
	import tempfile
	environment = {name: value for name, value in dict(os.environ, **variables).items() if name == name.upper()
		and name not in ('MSSH_PASSWORD', 'COMPS', 'COMPV') and not name.startswith('COMP_') and not name.endswith(_ZSH_LINE)}
	with tempfile.TemporaryFile() as output:
		process = subprocess.Popen([arg.encode('utf-8', 'surrogateescape') for arg in ('ssh',) + tuple(args)], stdin=subprocess.DEVNULL,
			stdout=output, stderr=subprocess.DEVNULL, env=environment, start_new_session=True)
		while True:
			status = process.poll()
			late = os.fstat(output.fileno()).st_size > REMOTE_OUTPUT_LIMIT
			if status is not None or late or time.monotonic() >= until:
				break
			time.sleep(0.002)   # (a tenth of what the fastest command over a connection takes)
		if status is None:
			try:
				os.killpg(process.pid, signal.SIGKILL)
			except PermissionError:
				# (macOS, of a group whose last process has just ended)
				pass
			try:
				# (a moment to be reaped; one that sleeps in a dead mount of this machine's cannot end now)
				process.wait(0.05)
			except subprocess.TimeoutExpired:
				pass
		# (pread: the process that writes the output shares the file's position with us, a seek here would move where it writes)
		return None if late else status, os.pread(output.fileno(), REMOTE_OUTPUT_LIMIT, 0)

def _shared_connection(destination, until):
	'''
	The socket at which ssh shares its connection to destination, as the ssh config has it, and which one it is (a later connection has
	another at the same path), or None: no sharing, one that asks the operator about each use (ControlMaster ask, autoask), no socket there,
	or one of somebody else's. ssh -G connects nowhere.

	Raises:
		RemoteLate: ssh -G was not done by the time until
	'''
	import stat
	status, output = _run_ssh(('-G', '--', destination), until)
	if status is None:
		raise RemoteLate()
	settings = dict(line.partition(' ')[::2] for line in output.decode('utf-8', 'surrogateescape').split('\n'))
	path = settings.get('controlpath', '')
	if status or not path.startswith('/') or settings.get('controlmaster', '') in ('ask', 'autoask'):
		return None
	try:
		found = os.lstat(path.encode('utf-8', 'surrogateescape'))
	except OSError:
		return None
	return (path, '{}:{}'.format(found.st_ino, found.st_mtime_ns)) if stat.S_ISSOCK(found.st_mode) and found.st_uid == os.getuid() else None

def _past_listings(notes, connection):
	'''What the file notes (REMOTE_LISTINGS_NAME) says of the listings over connection.'''
	try:
		with open(notes) as f:
			return [line[len(connection) + 1:-1] for line in f if line.startswith(connection + ' ')]
	except OSError:
		return []

def _connection_to_ask(destination, limit, until, notes):
	'''
	The open connection to destination over which its names may be asked (_shared_connection), or None: there is none, or the listing does not
	run over it (notes: the file that remembers those; limit: the seconds the host would be given).
	'''
	shared = _shared_connection(destination, until)
	past = _past_listings(notes, shared[1]) if shared is not None else []
	if 'ran' not in past and ('other' in past or past.count('late={:g}'.format(limit)) > 1):
		return None
	return shared

def remote_names(shared, directory, typed, limit, until, directives, notes, fish, dots, fold=None):
	'''
	The names in directory (its text ends in "/") on the host, a directory's with a "/", asked over the connection shared (_connection_to_ask),
	or None: no listing. What became of it is written into the file notes. Whatever characters the names hold: what of them goes on the line,
	the caller says. typed is the text behind the directory: where one name alone goes on from it and is a link to a directory, it gets its
	"/" only if it was typed whole, as bash does it (rm -rf link/ empties what the link leads to); else "unfinished" goes into directives: no
	space behind the name. With fish as fish does it: that link gets its "/" at once. Without dots a hidden name is none unless a "." was typed. With
	fold (a CaseFold) the one name is one that goes on from typed in any case.

	Raises:
		RemoteLate: no answer by the time until, limit seconds after mssh said whom to ask, or one too long to read
	'''
	socket, connection = shared
	past = _past_listings(notes, connection)
	# (ASCII letters alone: a name in another case of other letters is not looked at, and gets its space)
	pattern = ''.join('[' + char.lower() + char.upper() + ']' if fold and ('a' <= char <= 'z' or 'A' <= char <= 'Z') else char for char in typed)
	# (ssh reads a % in the path of -S. SHELL starts `false`: one that reads no startup file)
	status, output = _run_ssh(REMOTE_SSH + ('-S', socket.replace('%', '%%'), '--', 'x.invalid', REMOTE_COMMAND.format(directory, pattern)),
		until, SHELL='/bin/sh')
	lines = output.decode('utf-8', 'surrogateescape').split('\n')
	ran = REMOTE_MARK in lines
	# (255 with nothing printed is ssh's own and tells nothing of the host: no session left on the connection, or it ended)
	if 'ran' not in past and (output or status != 255):
		try:
			with open(notes, 'a') as f:
				f.write('{} {}\n'.format(connection, 'ran' if ran else 'late={:g}'.format(limit) if status is None else 'other'))
		except OSError as e:
			# (a full runtime directory costs no names, nor the pause behind a late host)
			_debug('remote paths: {!r}'.format(e))
	if status is None:
		raise RemoteLate()
	ended = _listing_end(output)
	if status or ended is None or not ran:
		return None
	names = lines[lines.index(REMOTE_MARK) + 1:-2]
	listed, _, link = ended.partition(' ')
	if not names and listed != '0':
		# not there, or not to be read; an empty one ends with 0. (With names the status says little: a file that goes while ls runs makes it fail)
		return None
	names = [name for name in names if name.rstrip('/') and '/' not in name[:-1] and (dots or name[0] != '.' or typed[:1] == '.')]
	if link == '/':
		# the host's glob took one name, a directory or a link to one: the one here that goes on from typed as the glob took it, hidden or not:
		# beside a hidden one it is not alone, as at a prompt. One without a "/" is a link (ls marks a directory)
		found = [number for number, name in enumerate(names) if _starts(name, typed, fold)]
		if len(found) == 1 and names[found[0]][-1] != '/':
			if names[found[0]] == typed or fish:
				names[found[0]] += '/'
			else:
				directives.add('unfinished')
	return names

def _listing_end(output):
	'''The exit status of ls in the last line of a listing's output (REMOTE_END), or None where that is another line, or not whole.'''
	line = output[output.rfind(b'\n', 0, -1) + 1:].decode('utf-8', 'surrogateescape')
	return line[len(REMOTE_END):-1] if line.startswith(REMOTE_END) and line[-1:] == '\n' else None

#%% ------------ Protocol ----------------
def parse_flags(text):
	'''A request's flags, space-separated key=value words, as a dict (a word without "=" has the value '').'''
	flags = {}
	for flag in text.split():
		key, _, value = flag.partition('=')
		flags[key] = value
	return flags

def parse_request(data):
	'''
	Parse a request: MSSHC1\\0shell\\0version\\0flags\\0before\\0after\\0word\\0 then history lines.

	fish's texts are put into the writing that bash and fish read alike here, once for all that reads them (_from_fish). Where a warning stands
	(W) counts on that writing: fish's glue shows the reason line alone. Its flag lines=1 says that the texts hold their line breaks.

	Raises:
		ValueError: not a request of this protocol
	'''
	text = data.decode('utf-8', 'surrogateescape')
	parts = text.split('\0', 7)
	if len(parts) < 8 or parts[0] != PROTOCOL:
		raise ValueError('not an {} request'.format(PROTOCOL))
	flags = parse_flags(parts[3])
	before, after, word = parts[4:7]
	history = [line for line in parts[7].split('\n') if line.strip()]
	if parts[1] == 'fish':
		import re
		if 'lines' not in flags and any(piece.group()[0] != "'" and '\\ ' in piece.group().replace('\\\\', '') for piece in re.finditer(_FISH_PIECE, word)):
			# (a glue file from before 6.92 sends a line break as a blank: what fish makes of a "\" in front of one is not known here. TAB would
			# write the word anew, another command on every host: none is asked)
			flags.pop('ask', None)
		# (one text: a quote open at the cursor goes on behind it)
		before, _, after = _from_fish(before + CURSOR + after).partition(CURSOR)
		word, history = _from_fish(word), [_from_fish(line) for line in history]
	request = Request(parts[1], before, after, word, parts[2], flags, history)
	request.typed, request.typed_behind = parts[4:6]
	return request

def _clean(text):
	return _printable(' '.join(str(text).split()))

def format_response(response, nul=True):
	'''
	The response text: MSSHC1, a D line of directives, C lines (text\\tdescription\\tgroup, then
	\\traw when bash escaping changed the text), a G line (grey text: kind\\ttext; kind hold with no
	text: a line of the shell's history is not to be drawn, Engine._shell_history_held_back), W lines
	(warnings: start\\tend\\tkind\\tmessage) and an R line (the reason line shown under the prompt), an
	X line for delegation, then E, and a NUL unless nul is False.
	'''
	import re
	lines = [PROTOCOL]
	fields = []
	if response.delegate is not None:
		index, prefix, words = response.delegate
		# (the X line's fields are split at tabs and the answer at line breaks: a blank stands for either in another word of the command, so that a name is
		# written for the hosts beside one too, sort -t$'\t' FILE)
		fields = [str(index), prefix] + [word if number == index else re.sub('[\t\n\0]', ' ', word) for number, word in enumerate(words)]
		if not all(safe_field(field) and '\t' not in field for field in fields):
			# (in the word completed, or in front of it in a quoted command: the command's completion is not asked, and nothing of this machine's stands in)
			fields = []
			response.directives.add('nodefault')
	if response.directives:
		lines.append('D ' + ' '.join(sorted(response.directives)))
	for candidate in response.candidates:
		if safe_field(candidate.text) and '\t' not in candidate.text:
			raw = '\t' + candidate.raw if candidate.raw and safe_field(candidate.raw) and '\t' not in candidate.raw else ''
			lines.append('C {}\t{}\t{}{}'.format(candidate.text, _clean(candidate.description), candidate.group, raw))
	if response.ghost is not None and safe_field(response.ghost.text) and '\t' not in response.ghost.text:
		lines.append('G {}\t{}'.format(response.ghost.kind, response.ghost.text))
	for item in response.diagnostics:
		lines.append('W {}\t{}\t{}\t{}'.format(item.start, item.end, item.kind, _clean(item.message)[:MAX_MESSAGE]))
	if response.diagnostics:
		# the line shells show under the prompt, the same everywhere
		lines.append('R ' + _clean(reason_line(response.diagnostics, response.unicode)))
	if fields:
		lines.append('X ' + '\t'.join(fields))
	lines.append('E')
	return ('\n'.join(lines) + '\n' + ('\0' if nul else '')).encode('utf-8', 'surrogateescape')

def answer(request, deadline=None, directory=Ellipsis, now=None):
	'''
	Answer a request from the index in directory: mssh's cache dir by default, None for no index
	(degraded: options from mssh's parser, shell history, no ranking from mssh history). Before the
	first index is built, the answer is degraded unless the build ends in time (see load_for_query).

	A request for grey text (ghost=1) that fails anywhere is answered with no text, on which a glue file from before 6.80 has the shell
	draw nothing: without an answer it would draw the line of its own history, a password line included (fail closed).
	'''
	try:
		return engine_for(request, directory, now, deadline).query(request, deadline)
	except Exception as e:
		if request.flags.get('ghost') != '1':
			raise
		_debug(lambda: 'grey text failed, held: {!r}'.format(e))
		response = Response()
		response.ghost = Ghost('hold', '', 0.0)
		return response

def engine_for(request, directory=Ellipsis, now=None, deadline=None):
	'''
	The engine for a request: the index in directory (as for answer), its history tail, the shell's
	history. deadline limits the wait for a first index (load_for_query).
	'''
	now = time.time() if now is None else now
	if directory is Ellipsis:
		directory = cache_dir()
	index, tail = (None, []) if directory is None else load_for_query(directory, now, deadline)
	knowledges = []
	users = ()
	config = {}
	if index is not None:
		spec = ParserSpec.from_rows([index.row('spec', number) for number in range(index.count('spec'))])
		knowledges.append(SnapshotKnowledge(index, now))
		config = {row[0]: row[1:] for row in (index.row('config', number) for number in range(index.count('config'))) if row}
		users = config.get('users', ())
		flags = (_flag_values(config.get('flag_sets', ())), _flag_values(config.get('flag_defaults', ())))
		no_effect = [(row[0], row[1], tuple(row[3:]), row[2]) for row in (index.row('no_effect', number) for number in range(index.count('no_effect'))) if len(row) >= 3]
	else:
		# degraded: no index, so options come from mssh's parser and history is not ranked
		mssh = _import_mssh()
		parser = mssh.get_parser()
		spec = spec_from_parser(parser)
		flags = flag_settings(parser)
		no_effect = [(option, kind, tuple(others), why) for option, kind, others, why in mssh.OPTION_NO_EFFECT]
		config = {'route': _config_route(mssh, parser), 'given': _given_by_config(mssh)}
	spec.given = frozenset(config.get('given', ()))
	table = HostTable(index)
	if tail:
		memory = MemoryKnowledge()
		memory.add_history(tail, spec, now, _states_the_default(spec, *flags), table.named)
		knowledges.append(memory)
	engine = Engine(spec, knowledges, table, users, now)
	if directory is not None:
		engine.hosts.unavailable = read_unavailable(directory)
		engine.just_used = read_just_used(directory, now)
	# the locale the shell runs in, as its glue says
	engine.shell_utf8 = _measured_utf8(request)
	engine.history_path = index.header.get('history') if index is not None else os.path.expanduser('~/.mssh_history')
	engine.directory = directory
	engine.flag_sets, engine.flag_defaults = flags
	engine.no_effect = no_effect
	engine.asks = config.get('asks') == ['1']
	route = config.get('route') or ['']
	engine.mark, engine.route = route[0], frozenset(route[1:])
	engine.hosts.unavailable = engine.listed(engine.hosts.unavailable)
	if request.history:
		# fish lists its history newest first, the others oldest first
		history = request.history[::-1] if request.shell == 'fish' else request.history
		engine.knowledges.append(shell_history_knowledge(history, spec, engine._apart))
	return engine

#%% ------------ Terminal ----------------
# the keys terminals send as escape sequences (xterm, VT220, rxvt, linux console)
_KEY_SEQUENCES = {
	'\x1b[A': 'up', '\x1b[B': 'down', '\x1b[C': 'right', '\x1b[D': 'left',
	'\x1bOA': 'up', '\x1bOB': 'down', '\x1bOC': 'right', '\x1bOD': 'left',
	'\x1b[H': 'home', '\x1b[F': 'end', '\x1bOH': 'home', '\x1bOF': 'end',
	'\x1b[1~': 'home', '\x1b[4~': 'end', '\x1b[7~': 'home', '\x1b[8~': 'end',
	'\x1b[2~': 'insert', '\x1b[3~': 'delete', '\x1b[5~': 'pgup', '\x1b[6~': 'pgdn',
	'\x1b[1;5C': 'ctrl-right', '\x1b[1;5D': 'ctrl-left', '\x1b[5C': 'ctrl-right', '\x1b[5D': 'ctrl-left',
	'\x1bOc': 'ctrl-right', '\x1bOd': 'ctrl-left',
	'\x1b[1;3C': 'alt-right', '\x1b[1;3D': 'alt-left', '\x1b\x1b[C': 'alt-right', '\x1b\x1b[D': 'alt-left',
	# bracketed paste (the shell turned it on): what comes between these was pasted, not typed
	'\x1b[200~': 'paste', '\x1b[201~': 'paste-end',
}
_KEY_NAMES = {'\r': 'enter', '\n': 'enter', '\t': 'tab', '\x7f': 'backspace', '\x08': 'backspace', '\x00': 'ctrl-space'}
# keys the kitty keyboard protocol numbers by the byte legacy terminals send for them, and its modifier bits
_CSI_U_KEYS = {27: '\x1b', 13: '\r', 9: '\t', 127: '\x7f'}
_SHIFT, _ALT, _CTRL, _CAPS_LOCK, _NUM_LOCK = 1, 2, 4, 64, 128

def _legacy_key(params, final):
	'''
	The bytes a terminal sends without the kitty keyboard protocol for a key it sent as CSI params
	final: the protocol's CSI code[:shifted[:base]][;modifiers[:event][;text]] u, or xterm's
	modifyOtherKeys CSI 27;modifiers;code ~. Terminals send these when a program (or a multiplexer
	in between) asked for them and did not turn them off.

	Returns:
		str, or None for any other sequence, a key with no legacy bytes (Ctrl+Enter, Super+A, a
		Shift+key whose character is not given) or a key release
	'''
	fields = params.split(';')
	if final == '~' and len(fields) == 3 and fields[0] == '27':
		fields = [fields[2], fields[1]]
	elif final != 'u' or len(fields) > 3:
		return None
	try:
		codes = [int(code) if code else 0 for code in fields[0].split(':')]
		modifier = (fields[1] if len(fields) > 1 else '').split(':')
		bits = int(modifier[0] or 1) - 1
		release = len(modifier) > 1 and modifier[1] == '3'
		text = ''.join(chr(int(code)) for code in fields[2].split(':')) if len(fields) > 2 else ''
		char = chr(codes[0])
		shifted = chr(codes[1]) if len(codes) > 1 and codes[1] else ''
	except (ValueError, OverflowError):
		return None
	# Num Lock changes none of these keys; Caps Lock only the case of a letter
	bits &= ~_NUM_LOCK
	if release or bits < 0 or bits & ~(_SHIFT | _ALT | _CTRL | _CAPS_LOCK):
		return None
	if codes[0] in _CSI_U_KEYS:
		if bits & _CTRL:
			return None
		key = '\x1b[Z' if codes[0] == 9 and bits & _SHIFT else _CSI_U_KEYS[codes[0]]
	elif bits & _CTRL:
		# the control character, as legacy terminals send Ctrl with a letter, space or @[\]^_?
		if char in (' ', '@'):
			key = '\x00'
		elif char == '?':
			key = '\x7f'
		elif 'a' <= char <= 'z' or '@' <= char <= '_':
			key = chr(ord(char.upper()) - 64)
		else:
			return None
	else:
		if text:
			key = text
		elif bits & _SHIFT and shifted:
			key = shifted
		elif char.isalpha() and char.islower():
			key = char.upper() if bool(bits & _SHIFT) != bool(bits & _CAPS_LOCK) else char
		elif bits & _SHIFT and final == 'u' and not char.isupper():
			# the kitty protocol sends the key Shift was pressed with (xterm the character it made, as
			# in ~ and with upper case letters): what Shift makes of it depends on the keyboard layout
			return None
		else:
			key = char
		# the protocol's own codes (keypad, media and modifier keys) are private-use characters
		if not key.isprintable():
			return None
	return '\x1b' + key if bits & _ALT else key

def decode_keys(data):
	'''
	Split bytes read from a terminal into keys.

	Returns:
		list: (name, raw bytes) pairs. name is a key name ('up', 'enter', 'ctrl-r', 'alt-f', 'esc', 'unknown')
			or, for text, the character itself. A key sent the kitty keyboard protocol's way or by
			modifyOtherKeys has the bytes legacy terminals send for it as raw bytes: what readline
			understands when the editor hands it the key.
	'''
	text = data.decode('utf-8', 'replace')
	keys = []
	index = 0
	while index < len(text):
		char = text[index]
		if char == '\x1b':
			for length in range(min(len(text) - index, 7), 1, -1):
				sequence = text[index:index + length]
				if sequence in _KEY_SEQUENCES:
					keys.append((_KEY_SEQUENCES[sequence], sequence.encode()))
					index += length
					break
			else:
				if index + 1 < len(text) and text[index + 1] in '[O':
					# an escape sequence nobody named: up to its final byte
					end = index + 2
					while end < len(text) and not '@' <= text[end] <= '~':
						end += 1
					sequence = text[index:end + 1]
					legacy = _legacy_key(sequence[2:-1], sequence[-1]) if sequence[1] == '[' and end < len(text) else None
					found = decode_keys(legacy.encode('utf-8')) if legacy is not None else []
					keys.append(found[0] if len(found) == 1 else ('unknown', sequence.encode()))
					index = end + 1
				elif text[index + 1:index + 2] == '\x1b' and text[index + 2:index + 3] not in ('[', 'O'):
					# Esc twice (two presses that arrived together) or Alt+Esc: Esc either way
					keys.append(('esc', b'\x1b\x1b'))
					index += 2
				elif index + 1 < len(text):
					# Alt + key arrives as Esc then the key
					keys.append(('alt-' + text[index + 1], text[index:index + 2].encode('utf-8')))
					index += 2
				else:
					keys.append(('esc', b'\x1b'))
					index += 1
			continue
		if char in _KEY_NAMES:
			keys.append((_KEY_NAMES[char], char.encode()))
		elif ord(char) < 32:
			keys.append(('ctrl-' + chr(ord(char) + 96), char.encode()))
		else:
			keys.append((char, char.encode('utf-8')))
		index += 1
	return keys

def char_width(char):
	'''Columns a character takes on a terminal: 0 (combining, control, a Hangul letter that joins the syllable in front), 1, or 2 (wide).'''
	import unicodedata
	if ord(char) < 32 or ord(char) == 127 or unicodedata.combining(char) or unicodedata.category(char) in ('Mn', 'Me', 'Cf'):
		return 0
	# (Hangul's vowels and final consonants, letters to unicodedata: no column, as the C library has it)
	if '\u1160' <= char <= '\u11ff' or '\ud7b0' <= char <= '\ud7fb':
		return 0
	return 2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1

_ESCAPES = None

def strip_escapes(text):
	'''text without terminal escape sequences and readline's \\001 / \\002 markers.'''
	global _ESCAPES
	if _ESCAPES is None:
		import re
		_ESCAPES = re.compile('\x1b\\[[0-9;?<=>]*[ -/]*[@-~]|\x1b\\][^\x07\x1b]*(?:\x07|\x1b\\\\)|\x1b[()][0-9A-Za-z]|\x1b[@-Z\\\\-_]|[\x01\x02]')
	return _ESCAPES.sub('', text)

def text_width(text):
	'''Columns text takes on a terminal, escape sequences left out.'''
	return sum(char_width(char) for char in strip_escapes(text))

def fit(text, width):
	'''text cut to at most width columns (escape sequences are not counted and stay).'''
	out = []
	used = 0
	index = 0
	plain = strip_escapes(text)
	if text_width(plain) <= width:
		return text
	while index < len(text) and used < width:
		match = None
		if text[index] in '\x1b\x01\x02':
			match = _ESCAPES.match(text, index)
		if match:
			out.append(match.group())
			index = match.end()
			continue
		size = char_width(text[index])
		if used + size > width:
			break
		out.append(text[index])
		used += size
		index += 1
	return ''.join(out)

def ghost_style(term):
	'''The escape sequence that draws grey text on terminal type term, or None where grey text is not drawn.'''
	if not term or term in ('dumb', 'unknown') or term.startswith(('vt52', 'cons25')):
		return None
	if '256color' in term or 'truecolor' in term or 'direct' in term:
		return '\x1b[38;5;244m'
	return '\x1b[2m'

# bytes of a paste kept at most: all of it is read (none may reach the shell as typed keys), the rest dropped
PASTE_KEEP = 65536

class Idle(Exception):
	'''No key came for the terminal's idle limit (Terminal.read_key).'''

def idle_limit():
	'''
	The seconds without a key after which the picker and the editor give the terminal back: MSSH_COMPLETE_IDLE, which
	the bash glue sets to the shell's TMOUT (bash before 5.1 cannot log an idle shell out while they run); None when it
	is not a number above 0.
	'''
	try:
		limit = float(os.environ.get('MSSH_COMPLETE_IDLE', ''))
	except ValueError:
		return None
	return limit if 0 < limit < float('inf') else None

class Terminal(object):
	'''
	The controlling terminal in raw mode, for the picker and the editor. Restores the mode on exit and on
	SIGTERM / SIGHUP; a resize (SIGWINCH) ends the wait for a key (read_key returns 'resize'). With idle
	(seconds), read_key raises Idle once that long has passed without a key.
	'''
	def __init__(self, path='/dev/tty', idle=None):
		self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
		self._saved = None
		self._handlers = {}
		# a pipe the SIGWINCH handler writes to, so the wait for a key ends: Python would retry an
		# interrupted select() after running the handler
		self._resized = None
		self.idle = idle
		self._last_key = time.monotonic()

	def __enter__(self):
		import signal
		import termios
		import tty
		self._last_key = time.monotonic()
		self._saved = termios.tcgetattr(self.fd)
		for number in (signal.SIGTERM, signal.SIGHUP):
			self._handlers[number] = signal.signal(number, self._interrupted)
		if hasattr(signal, 'SIGWINCH'):
			self._resized = os.pipe()
			for end in self._resized:
				os.set_blocking(end, False)
			self._handlers[signal.SIGWINCH] = signal.signal(signal.SIGWINCH, self._resize)
		# TCSANOW: TCSAFLUSH (the default) would drop keys typed while the program started
		tty.setraw(self.fd, termios.TCSANOW)
		# line breaks as sent: raw mode before Python 3.12 keeps INLCR and IGNCR, and zsh runs its
		# widgets with INLCR on (a CR LF Enter would come as CR CR, two line breaks)
		mode = termios.tcgetattr(self.fd)
		if mode[0] & (termios.INLCR | termios.IGNCR):
			mode[0] &= ~(termios.INLCR | termios.IGNCR)
			termios.tcsetattr(self.fd, termios.TCSANOW, mode)
		return self

	def _interrupted(self, number, frame):
		self.restore()
		raise SystemExit(128 + number)

	def _resize(self, number, frame):
		try:
			os.write(self._resized[1], b'.')
		except OSError:
			# the pipe is full: a resize is waiting already
			pass

	def restore(self):
		import termios
		if self._saved is not None:
			try:
				termios.tcsetattr(self.fd, termios.TCSADRAIN, self._saved)
			except termios.error:
				pass

	def __exit__(self, *exc):
		import signal
		self.restore()
		for number, handler in self._handlers.items():
			signal.signal(number, handler)
		# after the handler is gone, which writes to it
		for end in self._resized or ():
			os.close(end)
		self._resized = None
		os.close(self.fd)

	def size(self):
		'''(rows, columns), 24x80 when the terminal does not say.'''
		import fcntl
		import struct
		import termios
		try:
			# a whole struct winsize: the kernel writes all of it (Python 3.14+ checks)
			rows, columns, _, _ = struct.unpack('HHHH', fcntl.ioctl(self.fd, termios.TIOCGWINSZ, b'\0' * 8))
			if rows > 0 and columns > 0:
				return rows, columns
		except OSError:
			pass
		return 24, 80

	def write(self, text):
		data = text.encode('utf-8', 'replace')
		while data:
			written = os.write(self.fd, data)
			data = data[written:]

	def _byte(self, timeout):
		import select
		if not select.select([self.fd], [], [], timeout)[0]:
			return None
		return os.read(self.fd, 1) or None

	def has_input(self, timeout=0):
		'''Whether more typed keys are waiting, or arrive within timeout seconds.'''
		import select
		return bool(select.select([self.fd], [], [], timeout)[0])

	def read_paste(self, limit=PASTE_KEEP, idle=0.5):
		'''
		After the paste key: the pasted text, read up to the mark that ends the paste and no further
		(keys typed after it stay in the terminal). All of the paste is read, so none of it reaches the
		shell as typed keys, but only its first limit bytes are kept. A paste whose end mark does not
		come within idle seconds of its last byte is taken as ended there.
		'''
		end = b'\x1b[201~'
		kept = bytearray()
		tail = b''
		while tail != end:
			byte = self._byte(idle)
			if byte is None:
				break
			tail = (tail + byte)[-len(end):]
			if len(kept) < limit + len(end):
				kept += byte
		if kept.endswith(end):
			del kept[-len(end):]
		return bytes(kept[:limit]).decode('utf-8', 'replace')

	def read_key(self, timeout=None):
		'''
		The next key typed, as (name, raw bytes) like decode_keys; ('resize', b'') when the terminal
		changed size first (keys typed meanwhile stay for the next reads); None when timeout seconds
		pass first (None: wait forever). Reads that key's bytes and no more: what was typed after it
		stays in the terminal, in order, for whoever reads next (the shell, once the picker or the
		editor is done). Raises Idle when the idle limit has passed since the last key.
		'''
		import select
		waiting = [self.fd] + ([self._resized[0]] if self._resized else [])
		wait = timeout
		if self.idle is not None:
			left = max(self._last_key + self.idle - time.monotonic(), 0.0)
			wait = left if timeout is None else min(timeout, left)
		ready = select.select(waiting, [], [], wait)[0]
		if self._resized and self._resized[0] in ready:
			try:
				# one report for all the resizes so far
				while os.read(self._resized[0], 64):
					pass
			except OSError:
				pass
			return 'resize', b''
		# (with no timeout of the caller's, only the idle limit ends the wait)
		if not ready and self.idle is not None and (timeout is None or time.monotonic() - self._last_key >= self.idle):
			raise Idle()
		data = os.read(self.fd, 1) if ready else b''
		if not data:
			return None
		self._last_key = time.monotonic()
		if data == b'\x1b':
			data += self._escape()
		else:
			data += self._utf8_rest(data)
		keys = decode_keys(data)
		if len(keys) == 1:
			return keys[0]
		# Esc again, or Esc and then a key, all at once: what was read cannot go back to the terminal,
		# so it comes with the Esc (the picker closes, the editor hands all of it to readline)
		return ('esc' if keys and keys[0][0] == 'esc' else 'unknown', data)

	def _utf8_rest(self, lead):
		'''The continuation bytes of a UTF-8 character that starts with lead.'''
		byte = lead[0]
		needed = 1 if byte & 0xE0 == 0xC0 else 2 if byte & 0xF0 == 0xE0 else 3 if byte & 0xF8 == 0xF0 else 0
		rest = b''
		for _ in range(needed):
			more = self._byte(0.05)
			if more is None:
				break
			rest += more
		return rest

	def _escape(self):
		'''After Esc: the rest of an escape sequence, Alt + a key, or nothing (a lone Esc).'''
		second = self._byte(0.03)
		if second is None:
			return b''
		if second == b'\x1b':
			# Esc Esc [ C: Alt + an arrow on some terminals; Esc Esc alone: Esc pressed twice, or Alt+Esc
			return second + self._escape()
		if second == b'O':
			return second + (self._byte(0.03) or b'')
		if second != b'[':
			return second + self._utf8_rest(second)
		out = second
		while True:
			byte = self._byte(0.03)
			if byte is None:
				return out
			out += byte
			# the final byte; "[[A" (linux console F1) has one more
			if 0x40 <= byte[0] <= 0x7E and out != b'[[':
				return out

def text_layout(text, width, row=0, column=0):
	'''
	Where the cursor is after text is written from (row, column) on a terminal width columns wide,
	wrapping before a character that does not fit. column == width: the row is full and the terminal
	has not wrapped yet.
	'''
	for char in strip_escapes(text):
		size = char_width(char)
		if column + size > width:
			row, column = row + 1, 0
		column += size
	return row, column

#%% ------------ Picker ----------------
PICKER_ROWS = 10       # candidate rows the picker shows at most
HISTORY_LIMIT = 5000   # distinct past invocations the history tab offers
# characters a paste brings to the filter at most: the filter is matched against every row at every key
PICKER_FILTER_LIMIT = 1000
# seconds: keys that come closer together than this came together (a paste, not typing)
PASTE_GAP = 0.05

class PickItem(object):
	'''A picker row: text replaces the word (slot tab) or the whole line (history tab).'''
	__slots__ = ('text', 'description', 'uses', 'last')

	def __init__(self, text, description='', uses=0, last=0):
		self.text = text
		self.description = description
		self.uses = uses
		self.last = last

	def __repr__(self):
		return 'PickItem({!r})'.format(self.text)

def fuzzy_score(query, text):
	'''
	How well query matches text: its characters in order (case-insensitive), with more for
	consecutive characters and word starts. Space-separated terms must all match.

	Returns:
		float, or None when it does not match
	'''
	lower = text.lower()
	score = 0.0
	for term in query.lower().split():
		position = 0
		last = -2
		for char in term:
			found = lower.find(char, position)
			if found < 0:
				return None
			score += 1.0
			if found == last + 1:
				score += 2.0
			if found == 0 or not lower[found - 1].isalnum():
				score += 1.5
			last = found
			position = found + 1
	return score

def _age(seconds):
	'''A short age: now, 5m, 2h, 3d, 4w, 1y.'''
	for size, unit in ((365 * 86400, 'y'), (7 * 86400, 'w'), (86400, 'd'), (3600, 'h'), (60, 'm')):
		if seconds >= size:
			return '{}{}'.format(int(seconds // size), unit)
	return 'now'

class Picker(object):
	'''
	The Ctrl-R menu as state: a slot tab (candidates for the word at the cursor) and a history tab
	(whole past invocations), a fuzzy filter and a selection. run() draws it below the prompt line.
	'''
	def __init__(self, slot_items, history_items, slot_title='', now=None, unicode=None, warnings=()):
		self.items = {'slot': list(slot_items), 'history': list(history_items)}
		# up to three warnings about the line, shown under the title
		self.warnings = [_printable(text) for text in list(warnings)[:3]]
		self.titles = {'slot': slot_title or 'candidates', 'history': 'history'}
		self.tab = 'slot' if self.items['slot'] else 'history'
		self.query = ''
		self.selected = 0
		self.offset = 0
		self.now = time.time() if now is None else now
		self.unicode = bool(unicode)
		# text typed right behind the Enter that chose: it goes after the choice (apply_pick)
		self.typed_after = ''

	def matches(self):
		'''The rows of the current tab that match the filter, best first.'''
		items = self.items[self.tab]
		if not self.query:
			return items
		scored = []
		for rank, item in enumerate(items):
			score = fuzzy_score(self.query, item.text)
			if score is not None:
				# the filter decides, the context rank breaks near ties
				scored.append((score - 3.0 * rank / len(items), rank, item))
		scored.sort(key=lambda entry: (-entry[0], entry[1]))
		return [item for _, _, item in scored]

	def handle(self, name):
		'''Apply one key. Returns 'choose', 'cancel' or None.'''
		count = len(self.matches())
		if name == 'enter':
			return 'choose' if count else 'cancel'
		if name in ('esc', 'ctrl-g', 'ctrl-c'):
			return 'cancel'
		if name in ('up', 'ctrl-p'):
			self.selected = max(0, self.selected - 1)
		elif name in ('down', 'ctrl-n', 'ctrl-r'):
			self.selected = min(max(count - 1, 0), self.selected + 1)
		elif name == 'pgup':
			self.selected = max(0, self.selected - PICKER_ROWS)
		elif name == 'pgdn':
			self.selected = min(max(count - 1, 0), self.selected + PICKER_ROWS)
		elif name == 'tab':
			other = 'history' if self.tab == 'slot' else 'slot'
			if self.items[other]:
				self.tab = other
				self.selected = self.offset = 0
		elif name == 'backspace':
			self.query = self.query[:-1]
			self.selected = self.offset = 0
		elif len(name) == 1 and name >= ' ':
			self.query += name
			self.selected = self.offset = 0
		return None

	def paste(self, text):
		'''
		Add pasted text to the filter. Its line breaks, tabs and other control characters only part
		words (a run of them is one space); escape sequences in it are left out.
		'''
		import re
		text = re.sub('[\\s\\x00-\\x1f\\x7f]+', ' ', strip_escapes(text))
		if not self.query or self.query.endswith(' '):
			text = text.lstrip(' ')
		self.query += text[:max(PICKER_FILTER_LIMIT - len(self.query), 0)]
		self.selected = self.offset = 0

	def _enter_with_keys_behind(self, term, raw):
		'''
		Enter (raw: its bytes) with more keys right behind it: read them all, each within PASTE_GAP of
		the last. Another line break among them makes it a paste the terminal did not mark (bracketed
		paste off): all of it filters, as choosing would leave the rest to the shell, which runs it.
		Else Enter chooses, and the text typed behind it (fast typing, keys a slow link brought
		together) goes after the choice, where the shell would have put it; other keys are left out.
		An LF or NUL right after a CR is the same Enter (CR LF and CR NUL terminals).

		Returns:
			str: 'choose', 'cancel', or None (it was a paste)
		'''
		parts = []
		size = 0
		pasted = False
		first = True
		while term.has_input(PASTE_GAP):
			name, more = term.read_key()
			joined = first and raw == b'\r' and more in (b'\n', b'\x00')
			first = False
			if joined:
				continue
			if name == 'paste':
				text = term.read_paste()
				pasted = True
			elif name == 'enter':
				text = '\n'
				pasted = True
			elif name == 'tab':
				text = '\t'
			elif len(name) == 1 and name >= ' ':
				text = name
			else:
				continue
			if size < PASTE_KEEP:
				parts.append(text)
				size += len(text)
		text = ''.join(parts)
		if pasted:
			self.paste('\n' + text)
			return None
		outcome = self.handle('enter')
		if outcome == 'choose':
			self.typed_after = text.replace('\t', '')
		return outcome

	def chosen(self):
		matches = self.matches()
		return matches[self.selected] if 0 <= self.selected < len(matches) else None

	def render(self, width, rows):
		'''
		The menu's lines: a title, rows candidate rows (blank when fewer match), a status line;
		each at most width columns. The selected row is in reverse video.
		'''
		matches = self.matches()
		if self.selected < self.offset:
			self.offset = self.selected
		if self.selected >= self.offset + rows:
			self.offset = self.selected - rows + 1
		horizontal, vertical, top_left, top_right, bottom_left, bottom_right = (
			('─', '│', '┌', '┐', '└', '┘') if self.unicode else ('-', '|', '+', '+', '+', '+'))
		inner = max(width - 3, 10)
		# what is drawn shows control characters as ?: option help holds config defaults, titles hosts from the line
		title = ' {} '.format(_printable(self.titles[self.tab] + (' · ' + self.query if self.query and self.unicode else (' : ' + self.query if self.query else ''))))
		counter = ' {}/{} '.format(self.selected + 1 if matches else 0, len(matches))
		fill = max(inner - text_width(title) - text_width(counter), 0)
		lines = [fit(top_left + title + horizontal * fill + counter + top_right, width)]
		for warning in self.warnings:
			text = fit(' {} {}'.format('⚠' if self.unicode else '!', warning), inner)
			lines.append(vertical + text + ' ' * (inner - text_width(text)) + vertical)
		for number in range(self.offset, self.offset + rows):
			if number >= len(matches):
				lines.append(vertical + ' ' * (inner) + vertical)
				continue
			item = matches[number]
			used = []
			if item.uses:
				used.append('used {}x'.format(item.uses))
			if item.last:
				age = _age(max(self.now - item.last, 0))
				used.append(age if age == 'now' else age + ' ago')
			right = '  '.join(([_printable(item.description)] if item.description else []) + ([(' · ' if self.unicode else ', ').join(used)] if used else []))
			marker = '> ' if number == self.selected else '  '
			left = fit(marker + _printable(item.text), max(inner - text_width(right) - 1, 8))
			middle = left + ' ' * max(inner - text_width(left) - text_width(right), 1) + right
			middle = fit(middle, inner)
			middle += ' ' * (inner - text_width(middle))
			if number == self.selected:
				middle = '\x1b[7m' + middle + '\x1b[27m'
			lines.append(vertical + middle + vertical)
		other = 'history' if self.tab == 'slot' else _printable(self.titles['slot'])
		status = ' type to filter · Tab: {} · Esc '.format(other) if self.unicode else ' type to filter - Tab: {} - Esc '.format(other)
		if not self.items['history' if self.tab == 'slot' else 'slot']:
			status = status.replace(' · Tab: {}'.format(other), '').replace(' - Tab: {}'.format(other), '')
		lines.append(fit(bottom_left + status + horizontal * max(inner - text_width(status), 0) + bottom_right, width))
		return lines

	def run(self, term, line=None, before=None):
		'''
		Show the menu below the line and read keys until a choice or a cancel.

		Args:
			term (Terminal): In raw mode (line feeds keep the column)
			line (str): The line to draw first when the shell cleared it (bash): the prompt's last line
				and the whole command line; the menu opens below all of it and the cursor ends at its
				start, where bash redraws it. None: the line is on screen, the menu opens below the
				cursor's row and the cursor ends where it was.
			before (str): With line: its part before the cursor

		When the terminal changes size, the menu opens again at the new size, from the line's start
		(line given) or the cursor as they were drawn: the terminal keeps what it shows, as readline
		assumes. It closes as cancelled when it no longer fits.

		Returns:
			str: 'choose', 'cancel', or 'unavailable' when the terminal is too small
		'''
		height, width = self._size(term)
		if height < 1 or width < 20:
			return 'unavailable'
		up, row, cursor = self._open(term, line, before, height, width)
		try:
			draw = True
			# A choice in the middle of a paste leaves the rest of it to the shell, which runs it (its
			# line breaks are Enter there): what comes right behind an Enter is looked at first. Not
			# behind one typed ahead (read before the picker first waited for a key) unless text came
			# right before it: keys typed ahead after a choice are for the shell, as they come.
			live = not term.has_input()
			after_text = False
			while True:
				if draw:
					menu = self.render(width - 1, height)
					# from the saved place below the line: between draws the cursor is in the line
					term.write('\x1b8' + ''.join('\r\n' + text + '\x1b[K' for text in menu) + '\x1b8' + cursor)
				name, raw = term.read_key()
				if name == 'resize':
					if line is not None:
						# back to the line's start, as it was drawn
						term.write(('\x1b[{}A'.format(row) if row else '') + '\r')
					height, width = self._size(term)
					up, row, cursor = self._open(term, line, before, height, width)
					# clear what is left of the menu drawn at the old size
					term.write('\r\n\x1b[J')
					if height < 1 or width < 20:
						return 'cancel'
					draw = True
					continue
				if name == 'paste':
					# the terminal marks the paste: all of it filters
					self.paste(term.read_paste())
				elif name == 'enter' and (live or after_text) and term.has_input(PASTE_GAP):
					outcome = self._enter_with_keys_behind(term, raw)
					if outcome:
						return outcome
				else:
					outcome = self.handle(name)
					if outcome:
						return outcome
				after_text = len(name) == 1 and name >= ' '
				# keys already typed are handled before the menu is drawn again
				draw = not term.has_input()
				live = live or draw
		finally:
			term.write('\x1b8\r\n\x1b[J\x1b8' + ('\x1b[{}A'.format(up) if up else '') + ('\r' if line is not None else ''))

	def _size(self, term):
		'''(candidate rows, columns) the menu gets: it fits with at least 1 row and 20 columns.'''
		rows, width = term.size()
		return min(PICKER_ROWS, rows - 4 - len(self.warnings)), width

	def _open(self, term, line, before, height, width):
		'''
		Draw the line when given (see run), make room below it for the menu and save that place.

		Returns:
			tuple: rows from the saved place up to the line's start, the row of the line the cursor is
				on, and the moves from the saved place to the cursor (line given)
		'''
		up = row = 0
		cursor = ''
		if line is not None:
			end_row, end_column = text_layout(line, width)
			row, column = text_layout(before, width)
			if column >= width:
				row, column = row + 1, 0
			out = '\r' + line + '\x1b[J'
			if end_column >= width:
				# the terminal waits to wrap until the next character: wrap now so moves are exact
				out += '\r\n'
				end_row += 1
			term.write(out)
			up = end_row
			# while the menu is open the cursor shows where it is in the line
			cursor = ('\x1b[{}A'.format(end_row - row) if end_row > row else '') + '\r' + ('\x1b[{}C'.format(column) if column else '')
		# make room below the line (the screen may scroll), come back to the same column and save it
		lines = max(height, 1) + 2 + len(self.warnings)
		term.write('\n' * lines + '\x1b[{}A\x1b7'.format(lines))
		return up, row, cursor

def _in_short(text):
	'''What a note or a warning of mssh's says first, without the word in front: "mssh takes -r for its own".'''
	text = text.partition(': ')[2]
	return min(text.partition('. ')[0], text.partition(': ')[0], key=len)

def reason_line(diagnostics, unicode=False):
	'''The one line shown under the prompt: the first warning, and how many more there are ('' for none).'''
	if not diagnostics:
		return ''
	# (the words that mssh takes for its own have one message)
	more = len({item.message for item in diagnostics}) - 1
	return '{} {}{}'.format('⚠' if unicode else '!', diagnostics[0].message, ' (+{} more)'.format(more) if more else '')

def picker_warnings(engine, request):
	'''Up to three warnings about the request's line, for the top of the picker.'''
	try:
		found, _ = engine.diagnose(Request(request.shell, request.before, request.after, ''))
	except Exception as e:
		_debug(lambda: 'diagnostics failed: {!r}'.format(e))
		return []
	return _unique(item.message for item in found)[:3]

def _sets_password(words, spec):
	'''
	Whether mssh words (options, hosts, commands; no program name) give a password option, or name a config file
	(--config_file=DIR/FILE) whose value holds a word that does (ParserSpec.holds_password_word).
	'''
	for token, (role, option) in zip(words, assign_roles(words, spec)):
		if option is None:
			continue
		if option.dest in PASSWORD_DESTS:
			return True
		if role == ROLE_OPTION and option.dest == 'config_file' and spec.holds_password_word(spec.lookup(token.text)[1] or ''):
			return True
	return False

def _history_items(engine, history_lines, name, features):
	'''
	The history tab: the past invocations mssh's history holds, those most like the line first, then
	the newest. HISTORY_LIMIT bounds the rows (lines of mssh's history past it are not read).
	'''
	entries = []   # [features shared with the line, unix time, text, uses]
	numbers = {}   # text -> its number in entries
	for line in reversed(history_lines):
		fields = line.rstrip('\r\n').split('\t')
		if len(fields) != 5:
			continue
		parts = [part for part in fields[2:5] if part and part != 'EMPTY_HOSTS']
		text = ' '.join([name] + parts)
		if text in numbers:
			# the same text passed the checks already: count it without parsing it again
			entries[numbers[text]][3] += 1
			continue
		if len(entries) >= HISTORY_LIMIT:
			continue
		if not safe_field(text) or _has_control(text) or _sets_password(lex(fields[2]), engine.spec):
			continue
		entry = parse_history_line(line, engine.spec)
		numbers[text] = len(entries)
		if fields[4].startswith('"') and entry is not None:
			# mssh 6.26 and older wrote commands in double quotes, where the shell expands $, ` and ! again:
			# the commands mssh ran, quoted as mssh quotes them now
			import shlex
			text = ' '.join([name] + parts[:-1] + [shlex.quote(command) for command in entry.commands])
		if entry is None:
			entries.append([0, 0, text, 1])
		else:
			entries.append([len(features & set(entry.features())), entry.ts, text, 1])
	order = sorted(range(len(entries)), key=lambda number: (-entries[number][0], -entries[number][1], number))
	return [PickItem(entries[number][2], '', entries[number][3], entries[number][1]) for number in order]

def _failed_skipped(unavailable, hosts, line_user):
	'''
	What the row of the hosts that failed adds when the next run would skip some of them: mssh's unreachable list asked for each host under
	the name a run of the row gives it (_run_name), as for the rows of _hosts.
	'''
	if not unavailable:
		return ''
	names = [name for word in split_hosts(hosts) for name in (_range_names(word) if _range_size(word) else [word])]
	skipped = sum(_run_name(host, user, line_user) in unavailable for user, _, host in (name.rpartition('@') for name in names))
	if not skipped:
		return ''
	return ', unreachable recently' if skipped == len(names) else ', {} of {} unreachable'.format(skipped, len(names))

def _add_last_failed(slot, engine, context, request, now):
	'''
	Put the hosts that the last run failed on (read_last_failed) among the rows of a hosts argument, where they go on from the text typed:
	second, as the hosts just used are meant more often. A row that holds them already moves up there (not down) and says so.
	'''
	found = read_last_failed(engine.directory, now)
	framed = engine._frame([Candidate(found[0])], context, request, _word_base(context, request)) if found else []
	if not framed:
		return
	age = _age(found[1])
	line_user = engine._line_user(next((value for option, value in reversed(context.options or ())
		if option.dest == 'username' and value is not None), None))
	place = next((number for number, item in enumerate(slot) if item.text == framed[0].text), None)
	item = PickItem(framed[0].text) if place is None else slot.pop(place)
	item.description = ('failed just now' if age == 'now' else 'failed {} ago'.format(age)) + _failed_skipped(
		engine._listed_for(context.words, context.roles), found[0], line_user)
	slot.insert(0 if place == 0 else 1, item)

def picker_items(request, engine, history_lines, now=None):
	'''
	What the picker offers for a request. A row's uses count runs of mssh, as mssh's history holds them.

	Returns:
		tuple: (slot items, slot title, history items, word): word is the text before the cursor the
			slot items replace (None when nothing can be framed: the slot tab is empty)
	'''
	now = time.time() if now is None else now
	context = parse_context(request.before, request.after, engine.spec, request.shell)
	name = 'mssh'
	tokens = lex(request.before)
	if tokens and _command_name(tokens[0].text) in MSSH_NAMES:
		name = tokens[0].raw
	features = set(context.features) if context is not None else set()
	history = _history_items(engine, history_lines, name, features)
	slot = []
	title = ''
	word = None
	if context is not None and request.before.endswith(context.prefix):
		word = context.prefix
		asked = word
		if request.shell in ('zsh', 'fish'):
			# their glues send the word as typed, quotes included: so does the picker
			tokens = lex(request.before)
			if tokens and tokens[-1].text == word and request.before.endswith(tokens[-1].raw):
				asked = tokens[-1].raw
		inserted = Request(request.shell, request.before, request.after, asked, request.shell_version, dict(request.flags, insert='1', menu='1'))
		response = engine.query(inserted)
		# uses are runs of mssh: the shell's history does not count
		counted = [knowledge for knowledge in engine.knowledges if not getattr(knowledge, 'shell', False)]
		for candidate in response.candidates:
			value = (candidate.raw or candidate.text)[context.value_start:]
			uses, last = engine.usage(context, value, counted)
			slot.append(PickItem(candidate.text, candidate.description, uses, last))
		if context.slot == SLOT_HOSTS:
			_add_last_failed(slot, engine, response.context, inserted, now)
		title = {SLOT_HOSTS: 'hosts', SLOT_OPTION: 'options'}.get(context.slot, '')
		if context.slot == SLOT_VALUE:
			title = context.option.long
		elif context.slot == SLOT_COMMAND:
			# not a hosts word holding a part that starts with "-", where mssh stops: what follows the "-" may be a password
			title = 'commands for ' + context.hosts if context.hosts and not hosts_word_holds_options(context.hosts) else 'commands'
	return slot, title, history, word

# what the word at the cursor holds behind it, by the quote open there: up to a blank or an operator of the shell's; a quote to its end, where no
# other letter follows
def _rests_of_a_word(single):
	"""The patterns, by the quote open at the cursor (single: what a single quote holds)."""
	plain = r"""(?:\\.|'""" + single + r"""'|"(?:\\.|[^"\\])*"|[^\s;&|<>()'"\\])*"""
	# (behind the closing quote the word goes on only in another quote or behind a backslash, '\'' and '"'"', as mssh writes one into its history:
	# a letter there says that the quote is not closed yet)
	end = r"""((?=['"\\])""" + plain + r""")?(?![^\s;&|<>()])"""
	return {'': plain, '"': r'(?:\\.|[^"\\])*"' + end, "'": single + "'" + end, "$'": r"(?:\\.|[^'\\])*'" + end}
_REST_OF_A_WORD = _rests_of_a_word(r"[^']*")
# (in fish a backslash in single quotes takes a ' or a backslash too)
_REST_OF_A_FISH_WORD = _rests_of_a_word(r"(?:\\.|[^'\\])*")

def _rest_of_the_word(context, after, shell):
	'''
	What the word at the cursor holds of after, the text behind it as typed: (its length, whether the word goes on there with another host).
	A choice stands for the whole word, but for one host in a list of them. Where the quote open at the cursor is not closed, the letters up to a blank.
	Nothing where the cursor stands in front of a word, or of a host in a list: the choice goes in there, and what was typed stays.
	'''
	import re
	if not context.prefix and not context.open_quote:
		return 0, False
	patterns = _REST_OF_A_FISH_WORD if shell == 'fish' else _REST_OF_A_WORD
	found = re.match(patterns[context.open_quote], after, re.S)
	if found and found.lastindex:
		# (it goes on behind the quote's end: not where a quote would be left open then, as that end opens a later word's)
		rest = after[found.end():]
		if any(token.open_quote for token in lex(_outer_view(_from_fish(rest) if shell == 'fish' else rest)[0])[-1:]):
			found = None
	held = (found or re.match(r'[^\s\'"]*', after)).end()
	if context.slot == SLOT_HOSTS or context.slot == SLOT_VALUE and context.option.dest == 'skip_hosts':
		at = len(context.value)
		ends = [found.end() - at for found in _host_word().finditer(context.value + after[:held]) if found.start() < at <= found.end()]
		if (ends[-1] if ends else 0) < held:
			return ends[-1] if ends else 0, True
	return held, False

def apply_pick(request, picker, word, context):
	'''
	The new line and cursor after a choice: (line, cursor). A slot's choice takes the place of the word at the cursor, also of what stands
	behind the cursor of it (_rest_of_the_word); text typed right behind the Enter that chose follows it. For fish the choice goes in as fish
	reads it, and what stands in front of the word and behind it stays as typed.
	'''
	text = picker.chosen().text
	if picker.tab == 'history':
		if request.shell == 'fish':
			text = _to_fish(text)
		return text + picker.typed_after, len(text) + len(picker.typed_after)
	if request.shell == 'fish' and context.open_quote == "'":
		text = text.replace('\\', '\\\\')
	held, goes_on = _rest_of_the_word(context, request.typed_behind, request.shell)
	after = request.typed_behind[held:]
	suffix = ' '
	if goes_on:
		# (a comma in front of a host that begins right at the cursor)
		suffix = ',' if after[:1].strip(' \t\n,;|/&"\'') else ''
	elif context.open_quote:
		suffix = ('"' if context.open_quote == '"' else "'") + ' '
	elif text.endswith('/') and not after[:1].strip():
		# (a folder may be typed deeper; right in front of a word it would join it)
		suffix = ''
	if suffix and not picker.typed_after and after[:1] == ' ':
		# (one blank is enough)
		after = after[1:]
	kept = request.typed if request.typed.endswith(word) else request.before
	kept = kept[:len(kept) - len(word)]
	if _half_escaped(kept):
		# (a backslash typed last: the choice brings its own escapes)
		kept = kept[:-1]
	before = kept + text + suffix + picker.typed_after
	return before + after, len(before)

#%% ------------ Line editor ----------------
def _first_word(text):
	'''
	Leading spaces, then the first word of text: a backslash and the character it escapes, and a
	quote and what follows up to the next one of its kind (or the end), kept together. Inside a
	quoted command the closing quote comes last, so its words are still taken one at a time.
	'''
	position = len(text) - len(text.lstrip(' '))
	quote = ''
	while position < len(text):
		char = text[position]
		if char == '\\' and quote != "'":
			position += 2
			continue
		if quote:
			if char == quote:
				quote = ''
		elif char in '"\'':
			quote = char
		elif char == ' ':
			break
		position += 1
	return text[:position]

def _half_escaped(text):
	'''Whether text ends in half an escape: a backslash, outside quotes, that takes the character typed next with it.'''
	return (len(text) - len(text.rstrip('\\'))) % 2 == 1 and not any(token.open_quote for token in lex(text)[-1:])

def _completed_word_end(before, folder=False):
	'''
	What follows a word completed at the end of before: its closing quote and a space, as at bash's own TAB. Nothing behind a directory of this
	machine's (folder), an open quote neither, nor behind a "/" outside a quote. A past command that ends in a "/" is whole: its quote is closed.
	'''
	tokens = lex(before)
	open_quote = tokens[-1].open_quote if tokens else ''
	if folder or not open_quote and before.endswith('/'):
		return ''
	return (open_quote and ('"' if open_quote == '"' else "'")) + ' '

def readline_keyseq(raw):
	'''raw key bytes written in readline's key sequence notation (for a bind macro).'''
	out = []
	for byte in bytearray(raw):
		if byte == 0x1b:
			out.append('\\e')
		elif byte == 0x5c:
			out.append('\\\\')
		elif byte == 0x22:
			out.append('\\"')
		elif byte == 0x7f:
			out.append('\\C-?')
		elif byte < 32:
			out.append('\\C-' + chr(byte + 96))
		elif byte < 127:
			out.append(chr(byte))
		else:
			out.append('\\{:03o}'.format(byte))
	return ''.join(out)

class LineEditor(object):
	'''
	The plain-bash editor for an mssh line, as state: text, cursor and the grey suggestion.

	The editor owns the text after its prefix (the line it started with, "mssh "). handle() returns
	None to keep editing or the bytes readline must replay when the editor hands the line back
	(the key that ended it; keys typed after it stay in the terminal for readline), or the action
	'abandon'.

	suggest(before) -> Ghost or None; complete(before) -> (candidate texts, word) where the texts
	replace word at the end of before; pick(text, cursor, slot_only) -> (text, cursor) or None.
	host_names(before, after) -> what the remote host has for TAB (editor_host_names), () where it was asked
	and gave no names, or None where it was not asked: then complete is asked (after (), only where no typed
	key waits); choose(names, title) -> (the name chosen in a menu of them, the text typed behind it) or None.
	icase: a CaseFold where complete and host_names match in any case (readline's completion-ignore-case).
	'''
	def __init__(self, text, suggest=None, complete=None, pick=None, diagnose=None, unicode=None, host_names=None, choose=None, icase=None):
		self.text = text
		self.cursor = len(text)
		self.prefix = len(text)
		# what the last Ctrl-W cut, those one behind another together, for Ctrl-Y; the key before
		self.cut = self._key = ''
		self.suggest = suggest
		self.complete = complete
		self.pick = pick
		self.diagnose = diagnose
		self.host_names = host_names
		self.choose = choose
		self.icase = icase
		self.ghost = ''
		self._ghost_for = None
		# more typed keys are waiting (set by run): no suggestion is asked for until they are handled
		self.busy = False
		# whether typed keys wait in the terminal right now (run sets it): TAB asks after it has waited for a host
		self.typed_ahead = lambda: False
		# warnings: spans of the text to underline, the line shown under it, when to ask again (monotonic)
		self.marks = []
		self.reason = ''
		self._warned_for = None
		self._asks = []
		# whether the reason line may hold Unicode
		self.unicode = unicode
		# the row of the cursor below the prompt's row, as drawn
		self._row = 0

	def refresh(self):
		'''Keep the suggestion in step with the text: ask again unless typing followed it.'''
		if self.cursor != len(self.text) or self.suggest is None:
			self.ghost = ''
			self._ghost_for = None
			return
		if self._ghost_for == self.text:
			return
		if self.busy:
			# no stale suggestion meanwhile; the next refresh asks
			self.ghost = ''
			return
		ghost = None
		try:
			ghost = self.suggest(self.text)
		except Exception as e:
			_debug(lambda: 'suggestion failed: {!r}'.format(e))
		self.ghost = ghost.text if ghost is not None else ''
		self._ghost_for = self.text

	def _insert(self, text):
		at_end = self.cursor == len(self.text)
		self.text = self.text[:self.cursor] + text + self.text[self.cursor:]
		self.cursor += len(text)
		if at_end and text and self.ghost.startswith(text):
			# typing along the suggestion keeps the rest of it
			self.ghost = self.ghost[len(text):]
			self._ghost_for = self.text

	def _go_on(self, typed, name):
		'''
		What goes on from typed, the text in front of the cursor, in name goes in; where name has typed in another case, that is written as there. A
		backslash typed behind typed (_half_escaped) goes where name adds to it: name brings the escape of its next character.
		'''
		if name != typed and _half_escaped(self.text[:self.cursor]):
			self.text = self.text[:self.cursor - 1] + self.text[self.cursor:]
			self.cursor -= 1
		if not name.startswith(typed):
			self.text = self.text[:self.cursor - len(typed)] + name[:len(typed)] + self.text[self.cursor:]
			self.ghost = ''
		self._insert(name[len(typed):])

	def _accept(self, whole):
		if self._ghost_for != self.text:
			# typed in a burst: ask now, the operator wants the suggestion
			busy, self.busy = self.busy, False
			self.refresh()
			self.busy = busy
		if not self.ghost:
			return False
		if whole:
			taken = self.ghost
		else:
			taken = _first_word(self.ghost)
		self._insert(taken)
		return True

	def _word_left(self):
		position = self.cursor
		while position > self.prefix and self.text[position - 1] == ' ':
			position -= 1
		while position > self.prefix and self.text[position - 1] != ' ':
			position -= 1
		return position

	def _word_right(self):
		position = self.cursor
		while position < len(self.text) and self.text[position] == ' ':
			position += 1
		while position < len(self.text) and self.text[position] != ' ':
			position += 1
		return position

	def handle(self, name, raw):
		'''
		Apply one key.

		Returns:
			None to keep editing; ('pass', bytes) to hand the line back with bytes for readline to
			replay; ('abandon', b'') to drop the line
		'''
		at_end = self.cursor == len(self.text)
		before, self._key = self._key, name
		if name == 'enter':
			return 'pass', raw
		if name == 'ctrl-c':
			return 'abandon', b''
		if len(name) == 1 and name >= ' ':
			self._insert(name)
		elif name == 'backspace':
			if self.cursor <= self.prefix:
				# deleting into the prefix: the line is readline's again
				if self.cursor > 0:
					self.text = self.text[:self.cursor - 1] + self.text[self.cursor:]
					self.cursor -= 1
				return 'pass', b''
			self.text = self.text[:self.cursor - 1] + self.text[self.cursor:]
			self.cursor -= 1
		elif name in ('delete', 'ctrl-d'):
			if self.cursor < len(self.text):
				self.text = self.text[:self.cursor] + self.text[self.cursor + 1:]
		elif name in ('left', 'ctrl-b'):
			if self.cursor <= self.prefix:
				return 'pass', raw
			self.cursor -= 1
		elif name in ('right', 'ctrl-f'):
			if not (at_end and self._accept(True)):
				self.cursor = min(len(self.text), self.cursor + 1)
		elif name in ('end', 'ctrl-e'):
			if not (at_end and self._accept(True)):
				self.cursor = len(self.text)
		elif name in ('home', 'ctrl-a'):
			self.cursor = self.prefix
		elif name in ('alt-right', 'ctrl-right', 'alt-f'):
			if not (at_end and self._accept(False)):
				self.cursor = self._word_right()
		elif name in ('alt-left', 'ctrl-left', 'alt-b'):
			self.cursor = self._word_left()
		elif name == 'ctrl-w' and self.cursor > self.prefix:
			start = self._word_left()
			self.cut = self.text[start:self.cursor] + (self.cut if before == name else '')
			self.text = self.text[:start] + self.text[self.cursor:]
			self.cursor = start
		elif name == 'ctrl-y' and self.cut:
			self._insert(self.cut)
		elif name == 'tab':
			self._tab()
		elif name == 'ctrl-r':
			self._pick(False)
		else:
			# (Ctrl-U too: what readline cuts is there for Ctrl-Y)
			return 'pass', raw
		self.refresh()
		self.refresh_warnings()
		return None

	def refresh_warnings(self, again=False):
		'''
		Ask for warnings about the line, unless more keys wait or the answer is for this line
		already. While the prober still owes answers (pending), ask again WARNING_ASKS seconds
		after the answer to a key; again: this is one of those asks (the schedule goes on).
		'''
		if self.diagnose is None or self.busy:
			return
		if not again and self._warned_for == (self.text, self.cursor):
			return
		try:
			found, pending = self.diagnose(self.text, self.cursor)
		except Exception as e:
			_debug(lambda: 'warnings failed: {!r}'.format(e))
			found, pending = [], False
		self.marks = [(item.start, item.end) for item in found if 0 <= item.start < item.end <= len(self.text)]
		self.reason = reason_line(found, self.unicode)
		self._warned_for = (self.text, self.cursor)
		if not pending:
			self._asks = []
		elif not again:
			now = time.monotonic()
			self._asks = [now + delay for delay in WARNING_ASKS]

	def _wait(self):
		'''Seconds until warnings are asked for again, or None (wait for a key).'''
		return max(self._asks[0] - time.monotonic(), 0.0) if self._asks else None

	def _marked_text(self):
		'''The text with the warned spans underlined (in red unless NO_COLOR is set).'''
		on = '\x1b[4m' if os.environ.get('NO_COLOR') else '\x1b[4;31m'
		out = []
		position = 0
		for start, end in sorted(self.marks):
			start = max(start, position)
			if start >= end:
				continue
			out.append(self.text[position:start] + on + self.text[start:end] + '\x1b[0m')
			position = end
		out.append(self.text[position:])
		return ''.join(out)

	def _tab(self):
		if self.complete is None or self.cursor < len(self.text) and _half_escaped(self.text[:self.cursor]):
			# (the cursor stands between a backslash and what it takes: what went in there would part the two)
			return
		listed = self.host_names(self.text[:self.cursor], self.text[self.cursor:]) if self.host_names is not None else None
		if listed:
			self._put_in(*listed)
			return
		texts, word = self.complete(self.text[:self.cursor])
		if listed is not None and self.typed_ahead():
			# keys typed while the host was asked go on from the line as it was seen: no word of the history goes in front of them
			return
		if not texts:
			return
		common = _shared_start(texts, word, self.icase)
		if len(set(texts)) > 1 and all(len(text) == len(common) for text in texts):
			# (names that differ in their case alone: as at bash's own TAB no space comes, and no "/". The next TAB opens the menu)
			common = common.rstrip('/')
		if _half_escaped(common):
			# (names that go on in different marks share the backslash alone, which is neither's)
			common = common[:-1]
		if common != word:
			self._go_on(word, common)
			if len(set(texts)) == 1 and self.cursor == len(self.text):
				self._insert(_completed_word_end(self.text, any(isinstance(text, _Folder) for text in texts)))
		else:
			self._pick(True)

	def _put_in(self, names, typed, title):
		'''
		TAB where the remote host lists the folder (names, typed, title: editor_host_names), as bash's own TAB: one name goes in, and behind
		a whole one at the line's end its closing quote and a space, the space not in front of keys typed while the host was asked; of several
		the start they share. Where that adds nothing the menu opens with them. A whole name chosen there has its quote closed and gets no space: of
		several names the listing does not say which is a link to a directory, which wants none.
		'''
		name, chosen, behind = _shared_start(list(names), typed, self.icase), False, ''
		if len(names) > 1 and name == typed:
			choice = self.choose(names, title)
			if choice is None:
				return
			(name, behind), chosen = choice, True
		self._go_on(typed, name)
		if (chosen or len(names) == 1) and names[name] and self.cursor == len(self.text) and not _half_escaped(self.text):
			end = _completed_word_end(self.text)
			self._insert(end.rstrip() if chosen or self.typed_ahead() else end)
		self._insert(behind)

	def _pick(self, slot_only):
		if self.pick is None:
			return
		result = self.pick(self.text, self.cursor, slot_only)
		if result is not None:
			self.text, self.cursor = result
			self._ghost_for = None

	def layout(self, prompt, width):
		'''
		Where things go on screen: (rows used, cursor row, cursor column, column after the last
		character), rows counted from the prompt's row, wrapped at width.
		'''
		row, column = text_layout(prompt, width)
		cursor_row, cursor_column = text_layout(self.text[:self.cursor], width, row, column)
		end_row, end_column = text_layout(self.text + self.ghost, width, row, column)
		return end_row + 1, cursor_row, cursor_column, end_column

	def draw(self, term, prompt, style):
		'''
		Draw the prompt's last line, the text (warned spans underlined), the grey suggestion and the
		warning's reason on the row below; leave the cursor at the text's cursor.
		'''
		width = term.size()[1]
		rows, cursor_row, cursor_column, end_column = self.layout(prompt, width)
		ghost = (style + self.ghost + '\x1b[0m') if (style and self.ghost) else ''
		reason = fit(_printable(self.reason), width - 1) if self.reason else ''
		out = []
		if self._row:
			out.append('\x1b[{}A'.format(self._row))
		out.append('\r' + prompt + self._marked_text() + ghost)
		end_row = rows - 1
		if end_column == width:
			# the terminal waits to wrap until the next character: wrap now so moves are exact
			out.append('\r\n' + reason)
			end_row += 1
		elif reason:
			out.append('\x1b[K\r\n' + reason)
			end_row += 1
		out.append('\x1b[J')
		if end_row > cursor_row:
			out.append('\x1b[{}A'.format(end_row - cursor_row))
		out.append('\r')
		if cursor_column:
			out.append('\x1b[{}C'.format(cursor_column))
		term.write(''.join(out))
		self._row = cursor_row

	def erase(self, term):
		'''Erase what the editor drew; the cursor ends at the start of the prompt's row.'''
		term.write(('\x1b[{}A'.format(self._row) if self._row else '') + '\r\x1b[J')
		self._row = 0

	def interrupted(self, term, prompt):
		'''
		Leave the screen as bash leaves it after Ctrl-C: the prompt and the text as typed (no grey
		suggestion, no warning), ^C, and the cursor at the start of the next row.
		'''
		term.write(('\x1b[{}A'.format(self._row) if self._row else '') + '\r' + prompt + self.text + '^C\x1b[J\r\n')
		self._row = 0

	def run(self, term, prompt, style=None):
		'''
		Edit until the line is handed back.

		Returns:
			tuple: ('pass', the bytes of the key readline replays) or ('abandon', b''); keys typed after
				that key were not read: readline reads them next
		'''
		self._row = 0
		self.typed_ahead = term.has_input
		self.refresh()
		self.refresh_warnings()
		self.draw(term, prompt, style)
		while True:
			key = term.read_key(self._wait())
			if key is None:
				# the prober may have answered by now
				self._asks.pop(0)
				self.refresh_warnings(again=True)
				self.draw(term, prompt, style)
				continue
			name, raw = key
			if name == 'resize':
				# draw again at the new width, from the prompt's row as the old width put it (the terminal
				# keeps what it shows, as readline assumes)
				self.draw(term, prompt, style)
				continue
			self.busy = term.has_input()
			outcome = self.handle(name, raw)
			if outcome is not None:
				if outcome[0] == 'abandon':
					self.interrupted(term, prompt)
				else:
					self.erase(term)
				return outcome
			if not self.busy:
				self.draw(term, prompt, style)

#%% ------------ Shell glue ----------------
# Every shell's glue runs the picker through this POSIX sh, and bash's its line editor too: sh -c START_SCRIPT sh SECONDS
# PICKER-COMMAND... The picker creates MSSH_COMPLETE_CLAIM just before it takes the terminal (_claim_terminal). It is
# given SECONDS to do so: then, or on Ctrl-C while it starts, the script creates it first and stops the
# picker, which has not touched the terminal (a hung file system can keep it from starting, deaf to
# Ctrl-C). mkdir succeeds for one of the two only. Exit status: the picker's, 124 when it was too slow,
# 130 on Ctrl-C. The picker runs in the background of this sh, in the shell's process group: it can
# read the terminal. Its answer goes through a file: a process it leaves behind when stopped cannot
# keep the shell's command substitution open.
START_SCRIPT = r"""limit=$1
shift
dir=$(mktemp -d 2>/dev/null) || exec "$@"
# a full disk or a quota can still make the folder: where it takes no byte either, the picker goes without it, as its answer would be lost
echo 2>/dev/null >"$dir/answer" || { rm -rf "$dir"; exec "$@"; }
# a hang-up (the terminal closed with the menu open) or a TERM ends the script here, not at its last line: the folder goes first
trap 'rm -rf "$dir"; exit 129' HUP
trap 'rm -rf "$dir"; exit 143' TERM
exec 3<&0
# (>|: the file is there, and an exported noclobber counts here where sh is bash)
MSSH_COMPLETE_CLAIM=$dir/claim "$@" <&3 3<&- >|"$dir/answer" &
pid=$!
exec 3<&-
stop() {
	mkdir "$dir/claim" 2>/dev/null && : > "$dir/$1" && kill -9 "$pid"
}
# the sleeper: nothing of it may keep the shell's command substitution open, and Ctrl-C is the
# trap's (bash does not make a background subshell ignore it, as dash and busybox do)
{ trap '' INT; sleep "$limit"; stop late; } </dev/null >/dev/null 2>&1 &
sleeper=$!
trap 'stop stopped' INT
while :; do
	wait "$pid"
	status=$?
	kill -0 "$pid" 2>/dev/null || break
done
kill "$sleeper" 2>/dev/null
[ -e "$dir/stopped" ] && status=130
[ -e "$dir/late" ] && status=124
cat "$dir/answer" 2>/dev/null
rm -rf "$dir"
exit "$status"
"""

GLUE_MARK = 'MSSH_COMPLETE_GLUE'

BASH_GLUE = r'''# MSSH_COMPLETE_GLUE @VERSION@ bash: autocomplete for mssh (multiSSH3), protocol MSSHC1
# Generated by `mssh --completion bash`. Sourcing it only defines functions and registers them.

_mssh_complete_slice() {
	# bash 4.2 counts COMP_POINT in bytes: cut the line in the C locale (restored on return)
	local LC_ALL=C
	_mssh_complete_before=${COMP_LINE:0:COMP_POINT}
	_mssh_complete_after=${COMP_LINE:COMP_POINT}
}

_mssh_complete_split() {
	# split $1 on tabs (or on $2 when not empty) into _mssh_complete_fields, keeping empty fields: read -a
	# would make a run of tabs one separator (a tab is IFS whitespace)
	local _mssh_complete_text=$1 _mssh_complete_separator=${2:-$'\t'}
	_mssh_complete_fields=()
	while [[ $_mssh_complete_text == *"$_mssh_complete_separator"* ]]; do
		_mssh_complete_fields+=("${_mssh_complete_text%%"$_mssh_complete_separator"*}")
		_mssh_complete_text=${_mssh_complete_text#*"$_mssh_complete_separator"}
	done
	_mssh_complete_fields+=("$_mssh_complete_text")
}

# bash's default IFS: space, tab, newline
_mssh_complete_default_ifs=$' \t\n'

# set while the guard has posix mode off (and the POSIXLY_CORRECT it took with it): a Ctrl-C that cut the call short leaves it
# set, and the next guard call puts posix mode back
_mssh_complete_posix_off=
_mssh_complete_posix_value=
_mssh_complete_posix_exported=0

_mssh_complete_posix_back() {
	# posix mode on again, with the POSIXLY_CORRECT it had: set -o posix alone sets it to y, not exported
	set -o posix
	POSIXLY_CORRECT=$_mssh_complete_posix_value
	(( _mssh_complete_posix_exported )) && export POSIXLY_CORRECT
	_mssh_complete_posix_off=
}

_mssh_complete_guard() {
	# run "$@", a glue function bash, readline or ble.sh calls, with nocasematch off (with it on, the glue's own
	# [[ ]] tests matched in any case: complete -p's -f passed for -F, and a remote command ran here as its
	# completion function) and IFS at bash's default (space, tab, newline), a local, for the glue's splits and
	# joins. The shell's nocasematch comes back on return, also after the shell's code changed it; a Ctrl-C
	# that cuts a call short leaves it off
	local IFS=$_mssh_complete_default_ifs _mssh_complete_was=0 _mssh_complete_rc=0 _mssh_complete_posix=0
	# (the operator's own match as it stands at the outermost call: a call inside one sees that one's local. Looked for first, as bash 4.4
	# makes a new local before it reads the value given for it. In an array, which `set -a` does not put into the environment)
	[[ -n ${_mssh_complete_matched+x} ]] || local -a _mssh_complete_matched=("${BASH_REMATCH[*]-}")
	# posix mode that a Ctrl-C left off: on again (not from inside another guard call, which has it off on purpose: the local of
	# that call is seen from here, and gone after a Ctrl-C. Not FUNCNAME, which bash 4.2 leaves with the cut call's frames)
	[[ -n $_mssh_complete_posix_off && -z ${_mssh_complete_posix_owner+x} ]] && _mssh_complete_posix_back
	shopt -q nocasematch && _mssh_complete_was=1
	shopt -u nocasematch
	# posix mode (set -o posix after the glue loaded) is off for the call on bash before 5.1, which has no <( ) in it, and the
	# glue uses them. It comes back on return
	if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 501 )) && shopt -oq posix; then
		local _mssh_complete_posix_owner=1
		_mssh_complete_posix=1
		_mssh_complete_posix_value=$POSIXLY_CORRECT
		_mssh_complete_posix_exported=0
		[[ $(declare -p POSIXLY_CORRECT 2>/dev/null) == 'declare -x'* ]] && _mssh_complete_posix_exported=1
		_mssh_complete_posix_off=1
		set +o posix
	fi
	"$@" || _mssh_complete_rc=$?
	# (BASH_REMATCH is a variable of the shell's own, which keeps the last match until the next: none of the glue's, on the line typed or a part of it,
	# stays behind a call of it. A call that matched nothing leaves the operator's own: a space typed or a prompt takes no match away)
	[[ ${BASH_REMATCH[*]-} == "${_mssh_complete_matched[0]-}" ]] || [[ x =~ x ]]
	(( _mssh_complete_posix )) && _mssh_complete_posix_back
	if (( _mssh_complete_was )); then
		shopt -s nocasematch
	else
		shopt -u nocasematch
	fi
	return $_mssh_complete_rc
}

_mssh_complete_read_locale() {
	# how bash, and readline with it, takes characters in the locale it runs in, as request flags: utf8=1
	# when it counts a two-byte UTF-8 character as one and two bytes that are none as two (GB18030, GBK,
	# EUC-KR, EUC-JP and Big5 count both as one), turkic=1 when it lowers I to another letter than i
	# (Turkish: a dotless i). Whatever LC_ALL, LC_CTYPE and LANG name, this is the locale bash took
	local _mssh_complete_two_bytes=$'\xc3\xa9' _mssh_complete_gb_pair=$'\xa1\xa1' _mssh_complete_capital=I _mssh_complete_turkic=1
	[[ ${_mssh_complete_capital,,} == i ]] && _mssh_complete_turkic=0
	_mssh_complete_locale="utf8=$(( ${#_mssh_complete_two_bytes} == 1 && ${#_mssh_complete_gb_pair} == 2 )) turkic=$_mssh_complete_turkic"
}

_mssh_complete_operator() {
	# run "$@", the shell's own code (a command's completion function, a loader, the binding ours took over):
	# one that turns nocasematch on leaves the glue's own tests exact all the same
	local _mssh_complete_rc=0
	"$@" || _mssh_complete_rc=$?
	shopt -u nocasematch
	return $_mssh_complete_rc
}

_mssh_complete_compspec() {
	# whether command $1 has a completion as bash finds it, its name in _mssh_complete_named: the word as
	# typed, else its last part (a full path's command: bash-completion registers that)
	_mssh_complete_named=$1
	complete -p -- "$1" >/dev/null 2>&1 && return 0
	[[ $1 == */* ]] || return 1
	_mssh_complete_named=${1##*/}
	complete -p -- "$_mssh_complete_named" >/dev/null 2>&1
}

_mssh_complete_unpack() {
	# the arguments of a printed complete command $1 (without the name it ends with) into the variables of
	# _mssh_complete_delegate, which fails when it finds one it does not know: _mssh_complete_generate (what compgen
	# takes as it is: the actions, -G, -W, -P, -S and -X), _mssh_complete_options (-o, each followed by a space),
	# _mssh_complete_filing (1 when a file name action or -G is there: bash completes file names then), and the
	# arguments of -C and -F in _mssh_complete_command and _mssh_complete_func. Read, never run: bash prints an
	# argument single-quoted, and -F's word (a function's name) as it is, or from bash 5.2 quoted when it holds a
	# metacharacter (_mssh_complete_unquote). No function's name holds a quote (bash 4.2 to 5.3 refuse one), so its
	# quoted form -F 'a^b' holds none inside; a quote there (complete -F "a'b" is accepted) names no function, which
	# declare -F tells in the delegate
	local _mssh_complete_text=$1 _mssh_complete_value
	local _mssh_complete_flag_pattern='^-([abcdefgjksuv])( +|$)' _mssh_complete_name_pattern='^-([oA]) ([a-z]+)( +|$)'
	local _mssh_complete_argument_pattern="^-([GWPSXC]) ((\\\\'|'[^']*')+)( +|\$)" _mssh_complete_function_pattern="^-F ([^ ']+|(\\\\'|'[^']*')+)( +|\$)"
	_mssh_complete_generate=()
	_mssh_complete_options=' '
	_mssh_complete_filing=0
	[[ $_mssh_complete_text == 'complete '* ]] || return 1
	_mssh_complete_text=${_mssh_complete_text#complete }
	while [[ -n $_mssh_complete_text ]]; do
		if [[ $_mssh_complete_text =~ $_mssh_complete_flag_pattern ]]; then
			_mssh_complete_generate+=("-${BASH_REMATCH[1]}")
			[[ ${BASH_REMATCH[1]} == [fd] ]] && _mssh_complete_filing=1
		elif [[ $_mssh_complete_text =~ $_mssh_complete_name_pattern ]]; then
			if [[ ${BASH_REMATCH[1]} == o ]]; then
				_mssh_complete_options+="${BASH_REMATCH[2]} "
			else
				_mssh_complete_generate+=(-A "${BASH_REMATCH[2]}")
				[[ ${BASH_REMATCH[2]} == file || ${BASH_REMATCH[2]} == directory ]] && _mssh_complete_filing=1
			fi
		elif [[ $_mssh_complete_text =~ $_mssh_complete_argument_pattern ]]; then
			_mssh_complete_unquote "${BASH_REMATCH[2]}"
			if [[ ${BASH_REMATCH[1]} == C ]]; then
				_mssh_complete_command=$_mssh_complete_value
			else
				[[ ${BASH_REMATCH[1]} == G ]] && _mssh_complete_filing=1
				_mssh_complete_generate+=("-${BASH_REMATCH[1]}" "$_mssh_complete_value")
			fi
		elif [[ $_mssh_complete_text =~ $_mssh_complete_function_pattern ]]; then
			_mssh_complete_func=${BASH_REMATCH[1]}
			if [[ $_mssh_complete_func == [\'\\]* ]]; then
				_mssh_complete_unquote "$_mssh_complete_func"
				_mssh_complete_func=$_mssh_complete_value
			fi
		else
			return 1
		fi
		_mssh_complete_text=${_mssh_complete_text:${#BASH_REMATCH[0]}}
	done
}

_mssh_complete_unquote() {
	# $1 as bash prints a word it quotes, into _mssh_complete_value: parts in single quotes, and a quote
	# alone as \' (inside a word it is '\'', but at its start or its end bash leaves out the empty '' there)
	local _mssh_complete_unquoting=$1 _mssh_complete_part
	_mssh_complete_value=
	while [[ -n $_mssh_complete_unquoting ]]; do
		if [[ $_mssh_complete_unquoting == \\\'* ]]; then
			_mssh_complete_value+="'"
			_mssh_complete_unquoting=${_mssh_complete_unquoting:2}
		else
			_mssh_complete_unquoting=${_mssh_complete_unquoting:1}
			# (cut by its length: a #*\' over a long list took bash the square of its length, 5 s and more for 1,000 names of 100 characters)
			_mssh_complete_part=${_mssh_complete_unquoting%%\'*}
			_mssh_complete_value+=$_mssh_complete_part
			_mssh_complete_unquoting=${_mssh_complete_unquoting:${#_mssh_complete_part}+1}
		fi
	done
}

_mssh_complete_run_command() {
	# a compspec's -C command $1 as bash runs it, with the command name, the word and the one before it as
	# its arguments ($2, $3, $4) added to its string, and the line, the key and the type of the completion in
	# the environment the command reads (aws_completer reads COMP_LINE and COMP_POINT); its output lines are
	# the results. The key and the type are those bash (or ble.sh) set for mssh's own completion, a tab and
	# the plain completion where none is set. Called in a subshell: the exports stay in it
	export COMP_LINE COMP_POINT COMP_KEY=${COMP_KEY:-9} COMP_TYPE=${COMP_TYPE:-9}
	eval "$1"' "$2" "$3" "$4"'
}

_mssh_complete_may_run() {
	# whether the text $1 may hold a command, read without its quotes and backslashes: a backtick, <( or >(, or a $ with any bracket behind it but a plain ${NAME}
	# (no =~ here: with some C libraries it finds nothing in a name with a byte that is no UTF-8)
	local _mssh_complete_in=${1//[\\\'\"]/}
	[[ $_mssh_complete_in == *[\$\<\>]\(* || $_mssh_complete_in == *\`* || $_mssh_complete_in == *\$\[* ]] && return
	while [[ $_mssh_complete_in == *\$\{* ]]; do
		_mssh_complete_in=${_mssh_complete_in#*\$\{}
		[[ ${_mssh_complete_in#"${_mssh_complete_in%%[!A-Za-z0-9_]*}"} == [!\}]* ]] && return
	done
	return 1
}

_mssh_complete_has_mark() {
	# whether the word $1 holds ; & | < or >, each escaped character counting as a letter. Not in a word that is one quoted text, nor in a
	# redirection that starts the word (>f, 2>&1, &>f, with one digit in front at most), which bash-completion takes out of the words
	local _mssh_complete_in=${1//\\?/x}
	[[ $1 == \'*\' && ${1:1:${#1}-2} != *\'* || $_mssh_complete_in == \"*\" && ${_mssh_complete_in:1:${#_mssh_complete_in}-2} != *\"* ]] && return 1
	[[ $_mssh_complete_in == [0-9][\<\>]* ]] && _mssh_complete_in=${_mssh_complete_in:1}
	_mssh_complete_in=${_mssh_complete_in//&>/>}
	_mssh_complete_in=${_mssh_complete_in//>[&|]/>}
	_mssh_complete_in=${_mssh_complete_in//<&/<}
	[[ ${_mssh_complete_in#"${_mssh_complete_in%%[!<>]*}"} == *[\;\&\|\<\>]* ]]
}

_mssh_complete_dequote() {
	# the name that the text $1 stands for, behind the open quote $2 (a ' or a ", or none), into _mssh_complete_value: its quotes and backslashes
	# off, its $ and backticks as they are
	local _mssh_complete_rest=$1 _mssh_complete_open=$2
	_mssh_complete_value=
	while [[ -n $_mssh_complete_rest ]]; do
		if [[ $_mssh_complete_open != \' && $_mssh_complete_rest == \\?* ]]; then
			# (in double quotes a backslash quotes four characters, and is one in front of any other)
			[[ $_mssh_complete_open == \" && $_mssh_complete_rest != \\[\"\\\$\`]* ]] && _mssh_complete_value+=\\
			_mssh_complete_value+=${_mssh_complete_rest:1:1}
			_mssh_complete_rest=${_mssh_complete_rest:2}
			continue
		fi
		if [[ -n $_mssh_complete_open && $_mssh_complete_rest == "$_mssh_complete_open"* ]]; then
			_mssh_complete_open=
		elif [[ -z $_mssh_complete_open && $_mssh_complete_rest == [\"\']* ]]; then
			_mssh_complete_open=${_mssh_complete_rest:0:1}
		else
			_mssh_complete_value+=${_mssh_complete_rest:0:1}
		fi
		_mssh_complete_rest=${_mssh_complete_rest:1}
	done
}

_mssh_complete_mapfile() {
	# mapfile -t $1 (an array's name, -O N in front of it to add to it) of what the command "${@:2}" prints. Not by <( ) in the
	# operator's shell: bash sets $! to its PID, and the operator's kill $! and wait $! would name that. The "." keeps the line breaks at
	# the end, which $( ) would drop. (IFS, to split $1: a command's completion function may have set it)
	local _mssh_complete_out IFS=$_mssh_complete_default_ifs
	{ _mssh_complete_out=$("${@:2}" || :; printf .); } 2>/dev/null
	_mssh_complete_out=${_mssh_complete_out%.}
	if [[ -n $_mssh_complete_out ]]; then
		mapfile -t $1 2>/dev/null <<< "${_mssh_complete_out%$'\n'}" || _mssh_complete_unfiled "${_mssh_complete_out%$'\n'}" $1
	else
		mapfile -t $1 </dev/null
	fi
}

_mssh_complete_unfiled() {
	# what mapfile -t "${@:2}" (an array's name, -O N in front of it to add to it) makes of the text $1, where its here string could not be
	# written: bash before 5.1 makes one a file, later ones a long one, and a full temporary directory takes none. No file here: the text
	# is split into words at its line breaks, empty lines left out, with no glob (set -f, put back: the operator's may be on). Only where
	# mapfile failed: on bash 4 in a UTF-8 locale this split is the slower of the two
	local IFS=$'\n' _mssh_complete_glob=1
	[[ $- != *f* ]] || _mssh_complete_glob=
	set -f
	# (the array's name, the last argument, as ${@:$#}: bash's posix mode gives nothing for ${!#})
	[[ ${2-} == -O ]] || eval "${@:$#}=()"
	eval "${@:$#}+=(\$1)"
	[[ -z $_mssh_complete_glob ]] || set +f
}

_mssh_complete_here() {
	# this machine's file names for the word $1, as compgen -f gives them; $2: the same word with the quoting its directories were typed with, $3
	# the quote open in front of it; $4: 1 for programs and directories alone (compgen -c reads the names it finds once more, on bash 5.1). A
	# directory whose name holds a quote or a backslash, or may hold a command, is read as it stands: compgen would read it once more, so the glue
	# enters it, and compgen gets the last part of the word alone. One that may hold a command and is not there has no names. Nor is a name given that
	# holds a line break (-X): these lines would give it in pieces, which are no names and do not all keep the folder typed
	local _mssh_complete_last=${1##*/} _mssh_complete_typed=${2%"${2##*/}"} _mssh_complete_value _mssh_complete_name _mssh_complete_in _mssh_complete_one
	_mssh_complete_dequote "$_mssh_complete_typed" "${3-}"
	_mssh_complete_name=$_mssh_complete_value
	if [[ ${4-} == 1 || $_mssh_complete_name == *[\\\'\"]* ]] || _mssh_complete_may_run "$_mssh_complete_name"; then
		_mssh_complete_in=$_mssh_complete_name
		if [[ $_mssh_complete_typed == '~'* || ! -d $_mssh_complete_in ]]; then
			_mssh_complete_local_path "$_mssh_complete_typed" && _mssh_complete_in=$_mssh_complete_value
		fi
		[[ $_mssh_complete_in == /* ]] || _mssh_complete_in=./$_mssh_complete_in
		if [[ -d $_mssh_complete_in ]]; then
			builtin cd -P "$_mssh_complete_in" 2>/dev/null || return
			if [[ ${4-} != 1 ]]; then
				compgen -X $'*\n*' -P "$_mssh_complete_name" -f -- "$_mssh_complete_last" 2>/dev/null
				return
			fi
			local -a _mssh_complete_found=()
			mapfile -t _mssh_complete_found < <(compgen -X $'*\n*' -f -- "$_mssh_complete_last" 2>/dev/null || :)
			for _mssh_complete_one in ${_mssh_complete_found[@]+"${_mssh_complete_found[@]}"}; do
				[[ -x $_mssh_complete_one || -d $_mssh_complete_one ]] && printf '%s\n' "$_mssh_complete_name$_mssh_complete_one"
			done
			return 0
		fi
		[[ ${4-} == 1 ]] || _mssh_complete_may_run "$_mssh_complete_name" && return
	fi
	compgen -X $'*\n*' -f -- "$1" 2>/dev/null
}

_mssh_complete_compgen() {
	# compgen "$@" for the remote word, its words added to _mssh_complete_results of _mssh_complete_delegate. A command
	# matches the whole word it is given (--user=roo); bash gives compgen only its own word, which starts after a : or
	# = (roo). Both are right where they match: a file name holding a : or = completes as one word, and a -W list
	# after a = completes too. So the whole word first, and bash's word (_mssh_complete_tail) only when that matched
	# nothing and readline broke the word, with the text before it (_mssh_complete_head) put back in front of each
	# word. An & in a -X pattern stands for the word compgen was given, as bash has it. A word naming a local directory ~
	# (\~/ as the remote shell reads it) gets ./ before it and off its words (_mssh_complete_dot): compgen would read the home
	local _mssh_complete_item _mssh_complete_before=${#_mssh_complete_results[@]}
	local -a _mssh_complete_found=()
	_mssh_complete_mapfile _mssh_complete_found _mssh_complete_operator compgen "$@" -- "${_mssh_complete_dot-}$_mssh_complete_current"
	for _mssh_complete_item in ${_mssh_complete_found[@]+"${_mssh_complete_found[@]}"}; do
		_mssh_complete_results+=("${_mssh_complete_item#"${_mssh_complete_dot-}"}")
	done
	if (( ${#_mssh_complete_results[@]} == _mssh_complete_before )) && [[ -n $_mssh_complete_head ]]; then
		_mssh_complete_mapfile _mssh_complete_found _mssh_complete_operator compgen "$@" -- "$_mssh_complete_tail"
		for _mssh_complete_item in ${_mssh_complete_found[@]+"${_mssh_complete_found[@]}"}; do
			_mssh_complete_results+=("$_mssh_complete_head$_mssh_complete_item")
		done
	fi
	return 0
}

_mssh_complete_delegate() {
	# $1: the word bash replaces, as the remote command's text (the end of the remote word), $2: index of the current word,
	# $3: text put in front of every result, then the remote command words. The results land in _mssh_complete_delegated.
	# Its variables
	# are prefixed, as _mssh_complete_tab's: the command's completion function runs inside it, and sees and
	# sets the variables of the functions that call it (one written without local sets word, cur, ...)
	local _mssh_complete_word=$1 _mssh_complete_cword=$2 _mssh_complete_prefix=$3 _mssh_complete_cmd _mssh_complete_spec
	local _mssh_complete_item _mssh_complete_lead _mssh_complete_fold _mssh_complete_typed _mssh_complete_compared
	local _mssh_complete_named _mssh_complete_quoted _mssh_complete_rest _mssh_complete_listed=0
	local _mssh_complete_options _mssh_complete_func= _mssh_complete_command= _mssh_complete_prev
	local -a _mssh_complete_generate=()
	local _mssh_complete_tail _mssh_complete_head _mssh_complete_filing=0
	shift 3
	local -a _mssh_complete_words=("$@") _mssh_complete_results=()
	local _mssh_complete_current=${_mssh_complete_words[_mssh_complete_cword]-}
	# (a command typed as a path goes by its name alone, but for one in a system folder: the path is the remote host's, and a completion asks the
	# program it is given for its options. /etc/init.d/NAME has its completion by its path)
	(( _mssh_complete_cword )) && case ${_mssh_complete_words[0]} in
	/bin/*|/etc/*|/opt/*|/sbin/*|/usr/*|*/) ;;
	*) _mssh_complete_words[0]=${_mssh_complete_words[0]##*/} ;;
	esac
	_mssh_complete_cmd=${_mssh_complete_words[0]-}
	_mssh_complete_delegated=()
	# bash's own word within the remote word, and what comes before it: readline breaks the word at a : or =, but not
	# inside a quoted command, where $1 is the whole quoted text and the remote word is only the end of it
	_mssh_complete_tail=$_mssh_complete_current
	[[ $_mssh_complete_current == *"$_mssh_complete_word" ]] && _mssh_complete_tail=$_mssh_complete_word
	_mssh_complete_head=${_mssh_complete_current%"$_mssh_complete_tail"}
	if _mssh_complete_may_run "${_mssh_complete_current%"${_mssh_complete_current##*/}"}"; then
		# (a word whose directories may hold a command goes to no completion: the file names there)
		_mssh_complete_mapfile _mssh_complete_results _mssh_complete_here "$_mssh_complete_current" "${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}"
		(( ${#_mssh_complete_results[@]} )) && { compopt -o filenames 2>/dev/null || :; }
	elif [[ $_mssh_complete_cword -eq 0 ]]; then
		if [[ $_mssh_complete_current == */* ]]; then
			_mssh_complete_mapfile _mssh_complete_results _mssh_complete_here "$_mssh_complete_current" "${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}" '' 1
		else
			_mssh_complete_mapfile _mssh_complete_results compgen -c -- "$_mssh_complete_current"
		fi
		# bash completes a command's name as a file name: quoted, and a directory marked
		(( ${#_mssh_complete_results[@]} )) && { compopt -o filenames 2>/dev/null || :; }
	else
		if ! _mssh_complete_compspec "$_mssh_complete_cmd"; then
			# the loaders source the command's completion file: the shell's code, in the shell's setting. They
			# get the word as typed, as from bash itself
			if declare -F _comp_load >/dev/null 2>&1; then
				_mssh_complete_operator _comp_load "$_mssh_complete_cmd" >/dev/null 2>&1 || :
			elif declare -F __load_completion >/dev/null 2>&1; then
				_mssh_complete_operator __load_completion "$_mssh_complete_cmd" >/dev/null 2>&1 || :
			elif declare -F _completion_loader >/dev/null 2>&1; then
				_mssh_complete_operator _completion_loader "$_mssh_complete_cmd" >/dev/null 2>&1 || :
			fi
			_mssh_complete_compspec "$_mssh_complete_cmd" || :
		fi
		# printed once, into a variable: the one fork of the lookup
		_mssh_complete_spec=$(complete -p -- "$_mssh_complete_named" 2>/dev/null) || _mssh_complete_spec=
		# bash prints the name last, and the arguments of -G, -W, -P, -S, -X and -C single-quoted before it,
		# which may hold the name themselves: take it off the end, as typed or, from bash 5.2, quoted when it
		# holds a metacharacter (a lone quote as \')
		if [[ $_mssh_complete_named == "'" ]]; then
			_mssh_complete_quoted="\\'"
		else
			_mssh_complete_quoted="'${_mssh_complete_named//\'/\'\\\'\'}'"
		fi
		_mssh_complete_rest=
		if [[ $_mssh_complete_spec == *" $_mssh_complete_named" ]]; then
			_mssh_complete_rest=${_mssh_complete_spec% "$_mssh_complete_named"}
		elif [[ $_mssh_complete_spec == *" $_mssh_complete_quoted" ]]; then
			_mssh_complete_rest=${_mssh_complete_spec% "$_mssh_complete_quoted"}
		fi
		if [[ -n $_mssh_complete_rest ]] && _mssh_complete_unpack "$_mssh_complete_rest"; then
			# the completion bash would give the remote command: the compspec's actions, -G and -W by compgen, which
			# applies its -X, -P and -S to them, then its function and its command, and the fallbacks of -o. The words
			# and the line are the remote command's, a function and a command read them: each is the remote shell's text, the one
			# at the cursor in a quote too, with its backslashes, as bash hands a word. One that holds a command for the remote shell
			# goes quoted, as plain text: some completions evaluate the words
			# (so does a word beside the one at the cursor that holds ; & | < or >)
			(( ${_mssh_complete_inquote:-0} )) && _mssh_complete_words[_mssh_complete_cword]=${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}
			for (( _mssh_complete_item = 0; _mssh_complete_item < ${#_mssh_complete_words[@]}; _mssh_complete_item++ )); do
				if _mssh_complete_may_run "${_mssh_complete_words[_mssh_complete_item]//\\?/}" ||
					{ (( _mssh_complete_item != _mssh_complete_cword )) && _mssh_complete_has_mark "${_mssh_complete_words[_mssh_complete_item]}"; }; then
					_mssh_complete_remote_quote "${_mssh_complete_words[_mssh_complete_item]}"
					_mssh_complete_words[_mssh_complete_item]=$_mssh_complete_value
				fi
			done
			local -a COMP_WORDS=("${_mssh_complete_words[@]}") COMPREPLY=()
			local COMP_CWORD=$_mssh_complete_cword COMP_LINE="${_mssh_complete_words[*]}" COMP_POINT
			COMP_POINT=${#COMP_LINE}
			_mssh_complete_prev=${_mssh_complete_words[_mssh_complete_cword-1]}
			# of -o, the options of the completion itself (the results of its fallbacks are file names)
			for _mssh_complete_item in filenames nospace noquote nosort fullquote; do
				[[ $_mssh_complete_options == *" $_mssh_complete_item "* ]] && { compopt -o "$_mssh_complete_item" 2>/dev/null || :; }
			done
			if (( ${#_mssh_complete_generate[@]} )); then
				_mssh_complete_compgen "${_mssh_complete_generate[@]}"
				(( _mssh_complete_filing && ${#_mssh_complete_results[@]} )) && { compopt -o filenames 2>/dev/null || :; }
			fi
			# bash runs only a function so named (else: function not found), never a command
			if [[ -n $_mssh_complete_func ]] && declare -F -- "$_mssh_complete_func" >/dev/null 2>&1; then
				# (under ble.sh, its bash-completion integration takes the words bash-completion's _comp_command_offset
				# completes, for sudo, nohup or time, out of COMPREPLY for ble.sh's own word: it steps aside unattached)
				(( ${_mssh_complete_ble:-0} )) && local BLE_ATTACHED=
				_mssh_complete_operator "$_mssh_complete_func" "$_mssh_complete_cmd" "${_mssh_complete_words[_mssh_complete_cword]}" \
					"$_mssh_complete_prev" >/dev/null 2>&1 || :
				_mssh_complete_results+=(${COMPREPLY[@]+"${COMPREPLY[@]}"})
			fi
			if [[ -n $_mssh_complete_command ]]; then
				# its output lines, blank ones left out (aws_completer prints a lone newline for nothing)
				local -a _mssh_complete_found=()
				_mssh_complete_mapfile _mssh_complete_found _mssh_complete_operator _mssh_complete_run_command "$_mssh_complete_command" "$_mssh_complete_cmd" \
					"${_mssh_complete_words[_mssh_complete_cword]}" "$_mssh_complete_prev" </dev/null
				for _mssh_complete_item in ${_mssh_complete_found[@]+"${_mssh_complete_found[@]}"}; do
					[[ -n $_mssh_complete_item ]] && _mssh_complete_results+=("$_mssh_complete_item")
				done
			fi
			# the fallbacks and plusdirs: directory names, then file names, as file names. (plusdirs that the function turned on
			# itself is taken over from ble.sh, which would add the same directories once more)
			(( ${_mssh_complete_ble:-0} )) && [[ ${comp_opts-} == *:plusdirs:* ]] && compopt +o plusdirs 2>/dev/null && _mssh_complete_options+='plusdirs '
			_mssh_complete_listed=${#_mssh_complete_results[@]}
			if [[ $_mssh_complete_options == *' plusdirs '* ]] || { (( _mssh_complete_listed == 0 )) && [[ $_mssh_complete_options == *' dirnames '* ]]; }; then
				_mssh_complete_compgen -d
			fi
			if (( ${#_mssh_complete_results[@]} == 0 )) && [[ $_mssh_complete_options == *' default '* ]]; then
				_mssh_complete_compgen -f
			fi
			if (( ${#_mssh_complete_results[@]} > _mssh_complete_listed )); then
				compopt -o filenames 2>/dev/null || :
			fi
		else
			# a command with no compspec, or one that cannot be read: its arguments are file names
			_mssh_complete_compgen -f
			(( ${#_mssh_complete_results[@]} )) && { compopt -o filenames 2>/dev/null || :; }
		fi
	fi
	# the results continue prefix + current word, but bash replaces only its own word, which ends
	# the same and can be shorter (it stops at ":" and "="): drop what comes before that word, as typed.
	# The word itself in any case when the engine matched so (_mssh_complete_icase), as compgen and
	# readline do (stor gives Storage-File): lowered, as nocasematch compares (bash 4.2 to 5.3, Turkish
	# locales too). The results are names, as the remote shell reads them: it reads the remote word without its backslashes
	# (zzq\&x/i, typed zzq\\\&x/i or "cat zzq\\&x/i, names zzq&x/in&1); the prefix stays the remote command's text
	_mssh_complete_fold=${_mssh_complete_icase-0}
	_mssh_complete_unescape "$_mssh_complete_current"
	_mssh_complete_lead=$_mssh_complete_prefix$_mssh_complete_value
	if [[ -n $_mssh_complete_prefix && $_mssh_complete_word == "$_mssh_complete_prefix"* ]]; then
		_mssh_complete_unescape "${_mssh_complete_word:${#_mssh_complete_prefix}}"
		_mssh_complete_typed=$_mssh_complete_prefix$_mssh_complete_value
	else
		_mssh_complete_unescape "$_mssh_complete_word"
		_mssh_complete_typed=$_mssh_complete_value
	fi
	_mssh_complete_lead=${_mssh_complete_lead%"$_mssh_complete_typed"}
	(( _mssh_complete_fold )) && _mssh_complete_typed=${_mssh_complete_typed,,}
	for _mssh_complete_item in ${_mssh_complete_results[@]+"${_mssh_complete_results[@]}"}; do
		# an empty result (a function's empty word: the sentinel of git, grub and pcp for no completions) is an
		# answer, which the -o fallbacks above met and which keeps mssh's own default off when nothing else is left
		# (_mssh_complete_dropped), but no candidate: readline would add a space to it as to a unique match
		if [[ -z $_mssh_complete_item ]]; then
			_mssh_complete_dropped=1
			continue
		fi
		# a function of ble.sh's, bash-completion's or the glue's own is no command on the remote host: such a name is left out,
		# unless a file here or a command on PATH has it (compgen -c lists them: mssh h bed got bled, sudo amb ble/amb, and under
		# ble.sh's second try sudo "amb _comp__reassemble_words). By name, not every function of this shell: module, ml and nvm
		# are shell functions here and on the remote host too. A leading underscore marks a completion's or a helper's internal
		# function by convention (_comp_*, _filedir, _ble_*, _mssh_complete*); bash-completion's helpers without one are quote,
		# dequote and quote_readline (the second try found dequote for sudo "dqt); ble.sh's own are ble, ble-*, ble/*, bleopt*,
		# blehook* (the wrappers it makes of builtins, bind, read, history, stay: they are the remote shell's builtins)
		case $_mssh_complete_item in
		_*|quote|dequote|quote_readline|ble|ble-*|ble/*|bleopt|bleopt/*|blehook|blehook/*)
			if declare -F -- "$_mssh_complete_item" >/dev/null 2>&1; then
				[[ -e $_mssh_complete_item ]] || type -P -- "$_mssh_complete_item" >/dev/null 2>&1 || continue
			fi
			;;
		esac
		_mssh_complete_item=$_mssh_complete_prefix$_mssh_complete_item
		if [[ -n $_mssh_complete_lead && $_mssh_complete_item == "$_mssh_complete_lead"* ]]; then
			_mssh_complete_item=${_mssh_complete_item:${#_mssh_complete_lead}}
			# a result that is exactly the text before bash's word (--opt= for --opt=) is empty once cut: the same
			# answer without a candidate, or readline would take it for a unique match and add a space
			if [[ -z $_mssh_complete_item ]]; then
				_mssh_complete_dropped=1
				continue
			fi
		elif [[ -n $_mssh_complete_lead ]] && (( _mssh_complete_fold )) && [[ ${_mssh_complete_item,,} == "${_mssh_complete_lead,,}"* ]]; then
			# its text before bash's word is the lead in another case: put in for bash's word, the lead would
			# come twice (Fi:fa.txt for fi:f), and readline's file names would do the same (Fi\:fa.txt)
			_mssh_complete_dropped=1
			continue
		fi
		_mssh_complete_compared=$_mssh_complete_item
		(( _mssh_complete_fold )) && _mssh_complete_compared=${_mssh_complete_item,,}
		if [[ $_mssh_complete_compared == "$_mssh_complete_typed"* ]]; then
			# (not a word twice in a row: bash-completion's _filedir gives a directory twice on bash 4.2 and 4.4, and readline
			# counts the words to tell a directory alone, which leaves a quote open. Not [-1]: bash 4.2 has no negative index)
			(( ${#_mssh_complete_delegated[@]} )) && [[ ${_mssh_complete_delegated[${#_mssh_complete_delegated[@]}-1]} == "$_mssh_complete_item" ]] ||
				_mssh_complete_delegated+=("$_mssh_complete_item")
		fi
	done
	return 0
}

_mssh_complete() {
	# TAB (complete -F). bash's own file names after an answer with no word (-o default, bashdefault) are asked for here and not by
	# complete -o: bash-completion, completing a line behind sudo or nohup, sets the -o options of the registration again after this
	# returns, over an answer that turned them off
	compopt -o default -o bashdefault 2>/dev/null || :
	_mssh_complete_guard _mssh_complete_tab "$@"
	# (behind sudo or nohup, ble.sh takes an empty COMPREPLY for no word, and adds its own file names to those that went in by
	# _mssh_complete_ble_words: a name came twice, and got no space)
	[[ -n ${BLE_VERSION-} ]] && (( ${cand_count:-0} )) && (( ! ${#COMPREPLY[@]} )) && [[ ${FUNCNAME[*]} == *command_offset* ]] &&
		compopt +o default +o dirnames -o ble/no-default
	return 0
}

_mssh_complete_unanswered() {
	# no answer from the engine (past MSSH_COMPLETE_TIMEOUT, failing, another protocol, cut short): the file names here, quoted for
	# this shell alone, from the glue, as for an answer that says files (status 0: go on with it), or from ble.sh itself (1). Right
	# for the first word, a word the engine would read as hosts, and for the value of one of mssh's file options (the word after it,
	# after its = too, not after a --, which ends mssh's options). Elsewhere, which the glue cannot tell without the engine, it may
	# be a remote command's word (zzamp\&b reached the remote shell as zzamp&b) or a password: nothing
	# (ble.sh's second try, for a word of its own that the line ends with, not the word typed, COMPS: its first ask decided)
	local _mssh_complete_at=$COMP_CWORD _mssh_complete_names=0
	if (( _mssh_complete_typed_line )) && [[ $_mssh_complete_before != *"$COMPS" ]]; then
		:
	elif (( _mssh_complete_at == 1 )); then
		[[ ${COMP_WORDS[1]-} != -* ]] && _mssh_complete_names=1
	else
		[[ ${COMP_WORDS[_mssh_complete_at-1]} == '=' ]] && (( _mssh_complete_at-- ))
		# (behind two words side by side that are no options, whatever quotes they stand in, plain names alone: the second one can be the remote command, whose
		# option it is then. One that ends in a / is none: a copy's destination, mssh h /srv/ -f. bash gives a @, a : and an = as words of their own)
		local _mssh_complete_two='@TWO_WORDS@' _mssh_complete_front=" ${COMP_WORDS[*]:1:_mssh_complete_at-1}"
		# (a word that starts with a - is no name there: an option typed behind -f, which ble.sh's own search would take apart)
		[[ " @FILE_OPTIONS@ " == *" ${COMP_WORDS[_mssh_complete_at-1]} "* && "$_mssh_complete_front " != *' -- '* && ${_mssh_complete_subword#[\"\']} != -* ]] && _mssh_complete_names=1
		[[ ! ${_mssh_complete_front//[\"\']/} =~ $_mssh_complete_two ]] || _mssh_complete_plainly=1
	fi
	if (( _mssh_complete_names )); then
		_mssh_complete_resp=$'MSSHC1\nD files\nE'
		! _mssh_complete_may_run "$_mssh_complete_before" || _mssh_complete_plainly=1
		return $_mssh_complete_ble
	fi
	compopt +o default +o bashdefault 2>/dev/null || :
	(( _mssh_complete_ble )) && { compopt -o ble/no-default 2>/dev/null || :; }
	return 1
}

_mssh_complete_unescape() {
	# $1 without the backslash of each \x, into _mssh_complete_value: a completion's shell text (scp's solo\ one.txt) as
	# the name it stands for. By parameter expansion, not read -r: ble.sh hooks read while a completion function runs
	# and cuts it short when a key is waiting
	local _mssh_complete_rest=$1
	_mssh_complete_value=
	while [[ $_mssh_complete_rest == *'\'?* ]]; do
		_mssh_complete_value+=${_mssh_complete_rest%%'\'*}
		_mssh_complete_rest=${_mssh_complete_rest#*'\'}
		_mssh_complete_value+=${_mssh_complete_rest:0:1}
		_mssh_complete_rest=${_mssh_complete_rest:1}
	done
	_mssh_complete_value+=$_mssh_complete_rest
}

# the characters a remote shell reads in a word, as a pattern: a backslash goes before each, and before a ~ the word
# starts with (mssh's own remote words from its history keep theirs: the engine writes them)
_mssh_complete_remote_chars='[]["'"'"'\\$`|&;<>()!*?{}#]'
# and in a quoted command, which mssh hands on whole, a space and a tab too
_mssh_complete_remote_spaced='[]["'"'"'\\$`|&;<>()!*?{}# 	]'

_mssh_complete_blank() {
	# whether $1 holds whitespace as mssh splits its command words (Python's str.split), byte by byte: [[:space:]] leaves
	# out the separators \x1c to \x1f and, in glibc, the no-break spaces U+00A0, U+2007 and U+202F
	local LC_ALL=C
	[[ $1 == *[$'\t\n\v\f\r\x1c\x1d\x1e\x1f ']* || $1 == *$'\xc2'[$'\x85\xa0']* || $1 == *$'\xe1\x9a\x80'* ]] ||
		[[ $1 == *$'\xe2\x80'[$'\x80'-$'\x8a\xa8\xa9\xaf']* || $1 == *$'\xe2\x81\x9f'* || $1 == *$'\xe3\x80\x80'* ]]
}

_mssh_complete_remote_quote() {
	# $1 as a word of the remote command that the remote shell reads back as $1, into _mssh_complete_value: a backslash
	# before each character of the pattern $2 (_mssh_complete_remote_chars when not given) and before a leading ~
	local _mssh_complete_rest=$1 _mssh_complete_head _mssh_complete_chars=${2:-$_mssh_complete_remote_chars}
	_mssh_complete_value=
	while [[ $_mssh_complete_rest == *$_mssh_complete_chars* ]]; do
		_mssh_complete_head=${_mssh_complete_rest%%$_mssh_complete_chars*}
		_mssh_complete_value+=$_mssh_complete_head\\${_mssh_complete_rest:${#_mssh_complete_head}:1}
		_mssh_complete_rest=${_mssh_complete_rest:${#_mssh_complete_head}+1}
	done
	_mssh_complete_value+=$_mssh_complete_rest
	[[ $1 == '~'* ]] && _mssh_complete_value=\\$_mssh_complete_value
	# (bash reads a ~ behind an = as a home in a command's words too, and one behind a : there)
	[[ $1 != *=*'~'* ]] || { _mssh_complete_value=${_mssh_complete_value//=~/=\\~}; _mssh_complete_value=${_mssh_complete_value//:~/:\\~}; }
	return 0
}

_mssh_complete_head() {
	# where the words the glue writes for the delegate's names start (the spec's "The word the glue writes"), for the current
	# remote word $1 as the remote command's text. The part kept as typed runs to the end of the last directory or name of the
	# word that holds an expansion (a $ or a backtick not quoted, or a leading ~ or ~user); it must be the remote
	# shell's text for what it names (a character the remote shell reads, unquoted for it outside the expansions: no
	# names). Into _mssh_complete_head_name, the text of the names that goes on the line as _mssh_complete_head_text: a
	# quoted command's prefix, then the kept part. Under readline the head is the text typed ($_mssh_complete_cur; in a
	# quoted command cut where the current word starts in it, the open quote in _mssh_complete_quote); ble.sh keeps the
	# typed text where a word starts with its value of it (COMPV), so there it is that value. Fails where the typed word
	# cannot be cut so
	local _mssh_complete_kept= _mssh_complete_seen= _mssh_complete_part=$1 _mssh_complete_one _mssh_complete_rest
	local _mssh_complete_typed=$_mssh_complete_cur _mssh_complete_value _mssh_complete_slashes _mssh_complete_bare=1
	# (outside a quoted command a leading ~ of mssh's word was typed bare, or quoted for this shell: \~, which in a word
	# without a / is a local name's, as compgen reads it there)
	if (( ! _mssh_complete_inquote )); then
		_mssh_complete_value=$_mssh_complete_cur
		(( _mssh_complete_ble )) && [[ -n ${COMPS+set} ]] && _mssh_complete_value=${COMPS#"${progcomp_prefix-}"}
		[[ $_mssh_complete_value == '~'* ]] || _mssh_complete_bare=0
	fi
	# (a directory holding one; the word itself when it is one, a ~user or a $VAR being typed: a $ in a name is the name's.
	# Not a $ or a backtick in directories that are there as written, zzd$x/: bash's completion reads them so whenever they
	# are, and its names are of that directory, which goes in written as the remote shell's word, as one holding a & does. A leading ~/
	# is tested as this shell's home, a ~+/ or ~-/ as its directory: the names are this machine's)
	local -i _mssh_complete_literal=0
	_mssh_complete_unescape "${1%/*}"
	case $_mssh_complete_value/ in '~+/'*) _mssh_complete_value=$PWD${_mssh_complete_value:2} ;; '~-/'*) _mssh_complete_value=${OLDPWD-}${_mssh_complete_value:2} ;; esac
	[[ $1 == */* && -d ${_mssh_complete_value/#'~/'/$HOME/} ]] && _mssh_complete_literal=1
	while [[ $_mssh_complete_part == */* ]]; do
		_mssh_complete_one=${_mssh_complete_part%%/*}
		_mssh_complete_seen+=$_mssh_complete_one
		if [[ $_mssh_complete_literal == 0 && ${_mssh_complete_one//\\?/} == *[\$\`]* || ( $_mssh_complete_seen == "$_mssh_complete_one" && $_mssh_complete_one == '~'* ) ]]; then
			_mssh_complete_kept=$_mssh_complete_seen
		fi
		_mssh_complete_part=${_mssh_complete_part#*/}
		_mssh_complete_seen+=/
	done
	_mssh_complete_value='^\$\{?([A-Za-z_][A-Za-z0-9_]*\}?)?$'
	if [[ $1 != */* ]] && { [[ $1 =~ $_mssh_complete_value ]] || { (( _mssh_complete_bare )) && [[ $1 == '~'* ]]; }; }; then
		_mssh_complete_kept=$1
	fi
	# (outside its quoted characters and its $NAME, ${NAME} and backticks: whitespace, or one of _mssh_complete_remote_chars)
	_mssh_complete_value=${_mssh_complete_kept//\\?/}
	_mssh_complete_one='^(.*)\$\{[A-Za-z_][A-Za-z0-9_]*\}(.*)$'
	while [[ $_mssh_complete_value =~ $_mssh_complete_one ]]; do
		_mssh_complete_value=${BASH_REMATCH[1]}${BASH_REMATCH[2]}
	done
	_mssh_complete_value=${_mssh_complete_value//[\$\`]/}
	if (( ! _mssh_complete_local )); then
		[[ $_mssh_complete_value == *$_mssh_complete_remote_chars* ]] && return 1
		# (in a quoted command, which mssh hands on whole, whitespace stays the remote shell's)
		(( ! _mssh_complete_qcommand )) && _mssh_complete_blank "$_mssh_complete_value" && return 1
	fi
	_mssh_complete_rest=${1:${#_mssh_complete_kept}}
	_mssh_complete_head_path= _mssh_complete_head_read=1
	if [[ -n $_mssh_complete_kept ]]; then
		if _mssh_complete_local_path "$_mssh_complete_kept"; then
			_mssh_complete_head_path=$_mssh_complete_value
		else
			_mssh_complete_head_read=0
		fi
	fi
	_mssh_complete_unescape "$_mssh_complete_kept"
	_mssh_complete_head_name=${_mssh_complete_xfields[1]-}$_mssh_complete_value
	if (( _mssh_complete_ble )); then
		# (not when ble.sh asks again for a word of its own, an empty one or its first letter, to match in any order: the
		# line it hands over then ends with that word, not with the one typed, COMPS)
		_mssh_complete_typed=${_mssh_complete_xfields[1]-}$1
		[[ -n ${COMPV+set} && $COMPV == "${progcomp_prefix-}"* && $_mssh_complete_before == *"${COMPS-}" ]] && _mssh_complete_typed=${COMPV:${#progcomp_prefix}}
		# (a word with a blank in it is as typed here, zz\ d/in, and ble.sh's value of it is not)
		(( ! _mssh_complete_spaced )) || { _mssh_complete_unescape "$_mssh_complete_rest"; _mssh_complete_rest=$_mssh_complete_value; }
		[[ $_mssh_complete_typed == *"$_mssh_complete_rest" ]] || return 1
		_mssh_complete_head_text=${_mssh_complete_typed%"$_mssh_complete_rest"}
		return 0
	fi
	_mssh_complete_head_text=
	if (( _mssh_complete_inquote )); then
		_mssh_complete_quote=$_mssh_complete_opener
		# readline's word is the command typed inside the quote: it ends with the current word, quoted for the quote (\$PWD in
		# double quotes) or as it is
		_mssh_complete_in_quote "$1" "$_mssh_complete_quote"
		if [[ $_mssh_complete_typed != *"$_mssh_complete_value" ]]; then
			[[ $_mssh_complete_typed == *"$1" ]] || return 1
			_mssh_complete_value=$1
		fi
		_mssh_complete_head_text=${_mssh_complete_typed%"$_mssh_complete_value"}
		_mssh_complete_typed=$_mssh_complete_value
	fi
	# the kept part as typed: as many directories as it has
	if [[ -z $_mssh_complete_rest ]]; then
		_mssh_complete_head_text+=$_mssh_complete_typed
	elif [[ -n $_mssh_complete_kept ]]; then
		_mssh_complete_slashes=${_mssh_complete_kept//[!\/]/}
		_mssh_complete_head_text+=${_mssh_complete_typed%%/*}
		while [[ -n $_mssh_complete_slashes ]]; do
			_mssh_complete_typed=${_mssh_complete_typed#*/}
			_mssh_complete_head_text+=/${_mssh_complete_typed%%/*}
			_mssh_complete_slashes=${_mssh_complete_slashes#/}
		done
	fi
	return 0
}

_mssh_complete_write() {
	# $1, a name the delegate gave for the remote word, as the word the line gets (the spec's "The word the glue writes"), into
	# _mssh_complete_value; fails for a name left out. Its part _mssh_complete_head_name goes in as _mssh_complete_head_text,
	# the rest as the remote shell's word for it (_mssh_complete_remote_quote; in a quoted command, which mssh hands on whole,
	# a space and a tab quoted too), which readline then gets quoted for this shell: with printf %q, or for the open quote.
	# ble.sh quotes it itself, but not the words of a noquote spec ($2 text): those get printf %q too. In a quote of this
	# shell (a quoted command, a quoted argument) it is quoted for the open quote. Left out: a name holding whitespace as mssh
	# reads it (_mssh_complete_blank, a no-break space too: mssh would run each command word as a command of its own; in a
	# quoted command, which mssh hands on whole, only a newline. Behind an option of the command mssh quotes such a name for the hosts:
	# _mssh_complete_spaced, and it goes in for this shell alone), in readline's double quotes one holding a ! (bash would
	# expand it there), and before bash 4.3 one below a directory for a word that opens a quote inside a quoted command (the
	# delegate there does not read that quote, and the line would name another file). A name of mssh's own file word
	# (_mssh_complete_local) is this shell's alone: no remote shell reads it, and any name goes
	local _mssh_complete_name=${1#"$_mssh_complete_head_name"} _mssh_complete_chars=$_mssh_complete_remote_chars
	(( ! _mssh_complete_unsplit )) && [[ $1 == "$_mssh_complete_head_name"?* ]] || return 1
	if (( _mssh_complete_qcommand )); then
		[[ $_mssh_complete_name == *$'\n'* ]] && return 1
		_mssh_complete_chars=$_mssh_complete_remote_spaced
	elif (( ! _mssh_complete_local )) && _mssh_complete_blank "$_mssh_complete_name"; then
		if (( _mssh_complete_spaced )); then
			[[ $_mssh_complete_name != *$'\n'* && $_mssh_complete_name == [![:space:]]*[![:space:]] ]] || return 1
			# (ble.sh quotes every word as a name, also a completion's description, delete (Delete resources): under it only what is a file here goes in.
			# And none behind a $NAME typed bare whose value holds a blank: COMPV holds its words then, and ble.sh looked for names by the first alone)
			(( ! _mssh_complete_ble )) || { (( ${#COMPV[@]} < 2 )) && [[ -e $_mssh_complete_head_path$_mssh_complete_name || -L $_mssh_complete_head_path$_mssh_complete_name ]]; } || return 1
			local _mssh_complete_local=1
		else
			return 1
		fi
	fi
	# (behind a " of the remote command's own that is open, what the remote shell reads in one)
	(( _mssh_complete_inner )) && _mssh_complete_chars='["\\$`]'
	(( _mssh_complete_inquote && ! _mssh_complete_ble && ! _mssh_complete_local )) && [[ $_mssh_complete_quote == '"' && $_mssh_complete_name == *'!'* ]] && return 1
	if (( _mssh_complete_ble && BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 3 )) && [[ $_mssh_complete_name == */* ]]; then
		_mssh_complete_value=${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}
		[[ ${_mssh_complete_value//\\?/} != *[\'\"]* ]] || return 1
	fi
	_mssh_complete_value=$_mssh_complete_name
	(( _mssh_complete_local )) || _mssh_complete_remote_quote "$_mssh_complete_name" "$_mssh_complete_chars"
	# (behind a folder of a variable that holds a blank mssh quotes the whole word for the hosts, so a name written for their shell, zza\&b, would be
	# another one there: names go in up to such a character, as where the word is read once more)
	[[ $_mssh_complete_value != "$_mssh_complete_name" ]] && (( ! _mssh_complete_qcommand )) && _mssh_complete_blank "$_mssh_complete_head_path" && _mssh_complete_plainly=1
	if (( _mssh_complete_ble )) && [[ ${2-} != text ]]; then
		:
	elif (( _mssh_complete_inquote )); then
		_mssh_complete_in_quote "$_mssh_complete_value" "$_mssh_complete_quote"
		# (a name of mssh's own file word that holds a ! goes in all the same: "a"\!"b is a!b, which this shell expands nothing in)
		(( _mssh_complete_local && ! _mssh_complete_ble )) && [[ $_mssh_complete_quote == '"' ]] && _mssh_complete_value=${_mssh_complete_value//!/\"\\!\"}
	else
		printf -v _mssh_complete_value %q "$_mssh_complete_value"
	fi
	_mssh_complete_value=$_mssh_complete_head_text$_mssh_complete_value
}

_mssh_complete_local_path() {
	# $1, a part of the remote word kept as typed (mssh's text), as the path here, into _mssh_complete_value: its leading ~
	# or ~user and its $VAR and ${VAR} expanded, its backslashes off. Fails for another expansion (a backtick, $(...),
	# ${VAR:-x}), which the glue does not read
	local _mssh_complete_rest=$1 _mssh_complete_name _mssh_complete_lead
	local _mssh_complete_pattern='^([^$\\]*)(\\(.)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*))(.*)$'
	_mssh_complete_value=
	if [[ $_mssh_complete_rest == '~'* ]]; then
		_mssh_complete_lead=${_mssh_complete_rest%%/*}
		[[ $_mssh_complete_lead == '~'*[!A-Za-z0-9._-]* ]] && return 1
		eval "_mssh_complete_value=$_mssh_complete_lead"
		_mssh_complete_rest=${_mssh_complete_rest:${#_mssh_complete_lead}}
	fi
	while [[ $_mssh_complete_rest =~ $_mssh_complete_pattern ]]; do
		_mssh_complete_value+=${BASH_REMATCH[1]}
		if [[ -n ${BASH_REMATCH[3]} ]]; then
			_mssh_complete_value+=${BASH_REMATCH[3]}
		else
			_mssh_complete_name=${BASH_REMATCH[4]}${BASH_REMATCH[5]}
			_mssh_complete_value+=${!_mssh_complete_name-}
		fi
		_mssh_complete_rest=${BASH_REMATCH[6]}
	done
	[[ $_mssh_complete_rest == *[\$\`]* ]] && return 1
	_mssh_complete_value+=$_mssh_complete_rest
}

_mssh_complete_is_dir() {
	# whether $1, a name the delegate gave, is a directory here: its part kept as typed (_mssh_complete_head_name) read as
	# this shell reads it (_mssh_complete_head_path, when _mssh_complete_head_read: an unset $ZZNONE reads as nothing), then
	# the rest; a name without one as it is. A ~user being typed (~bi, for the one name ~bin) is one where this shell knows the
	# user: the home itself is not looked at, which could mount it
	local _mssh_complete_value _mssh_complete_name=$_mssh_complete_head_path${1:${#_mssh_complete_head_name}}
	if [[ $_mssh_complete_head_path == '~'* && $_mssh_complete_name != */* ]]; then
		(( ${#_mssh_complete_delegated[@]} == 1 )) && _mssh_complete_local_path "$_mssh_complete_name" && [[ $_mssh_complete_value != "$_mssh_complete_name" ]]
	elif [[ -n $_mssh_complete_head_name ]]; then
		(( _mssh_complete_head_read )) && [[ -d $_mssh_complete_name ]]
	else
		[[ -d $1 ]]
	fi
}

_mssh_complete_remote() {
	# the delegate's words as mssh's remote command needs them. mssh joins its command words into one command for the remote
	# shell only when none of them holds whitespace (else it runs each as a command of its own), and the remote shell reads
	# that command again: each name goes in as _mssh_complete_write makes it (zza&b as zza\\\&b), or is left out
	# (_mssh_complete_dropped). $1: value (the words are names that readline's file name mode or ble.sh quotes) or text (words
	# readline, or ble.sh for a noquote spec, inserts as they are: one holding a backslash is this shell's text for a name, as
	# scp's completion gives zza\&b, unescaped first; others stay as they are under readline, as for the command run here, and
	# are names under ble.sh and in a quoted argument). $2: 1 when they are file names: under ble.sh a directory whose word changed gets its / here
	# (ble.sh's mark looks for the word as changed, and finds no directory).
	# Under readline the file name mode stays on while every name goes in as it quotes it (none changes for the remote shell,
	# no leading ~ or $ part kept as typed, nothing before the word in a quoted command, whose first word's names readline
	# quotes for the open quote); else it goes off and the glue writes them all
	# (_mssh_complete_filenames): readline's own quoting of a changed name differs by version (bash 5.2 left the $ of
	# Outer\$Inner.class bare, for this shell to expand; 4.2 and 5.1 quote the $ of a typed $HOME/). In a quoted command the
	# words of a function that readline inserts as they are, and ble.sh's when they are no file names, are the command's own
	# text and stay. Reads and sets _mssh_complete_delegated of _mssh_complete_tab
	local _mssh_complete_item _mssh_complete_value _mssh_complete_space _mssh_complete_path _mssh_complete_typed _mssh_complete_changing=0 _mssh_complete_asis=0
	local -a _mssh_complete_words=()
	local -A _mssh_complete_own=()
	(( _mssh_complete_qcommand && _mssh_complete_ble )) && [[ ${2-} != 1 ]] && return 0
	if [[ $1 == value ]] && (( ! _mssh_complete_ble )); then
		# (a word that is not split goes so too where readline replaces it whole, not behind a quote in it, w/"k, where the folder would come twice)
		if [[ -z $_mssh_complete_head_name ]] && { (( ! _mssh_complete_unsplit )) || [[ ${_mssh_complete_before%"$_mssh_complete_cur"} != *[\"\'] ]]; }; then
			for _mssh_complete_item in ${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"}; do
				if [[ $_mssh_complete_item == *$'\n'* ]] || { (( ! _mssh_complete_qcommand )) && _mssh_complete_blank "$_mssh_complete_item"; }; then
					(( ! _mssh_complete_spaced )) || { _mssh_complete_changing=1; break; }
					_mssh_complete_dropped=1
					continue
				fi
				if (( _mssh_complete_qcommand )); then
					_mssh_complete_remote_quote "$_mssh_complete_item" "$_mssh_complete_remote_spaced"
				else
					_mssh_complete_remote_quote "$_mssh_complete_item"
				fi
				if [[ $_mssh_complete_value != "$_mssh_complete_item" ]]; then
					_mssh_complete_changing=1
					break
				fi
				_mssh_complete_words+=("$_mssh_complete_item")
			done
			if (( ! _mssh_complete_changing )); then
				_mssh_complete_delegated=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
				return 0
			fi
		fi
		if [[ ${2-} == 1 ]]; then
			_mssh_complete_filenames ' -o filenames '
		else
			_mssh_complete_filenames ' -o fullquote '
		fi
		return 0
	fi
	# the remote word typed, as the remote shell reads it
	_mssh_complete_unescape "${_mssh_complete_subword:${#_mssh_complete_xfields[1]}}"
	_mssh_complete_typed=$_mssh_complete_value
	# (a word that reads as it stands, with no quote or backslash of the operator's for this shell to take: the words go on from it as they are.
	# A quoted command's stay without the loop, which takes a second over thousands of them)
	[[ $_mssh_complete_cur == "${_mssh_complete_xfields[1]}$_mssh_complete_typed" ]] && _mssh_complete_asis=1
	[[ $1 == text ]] && (( _mssh_complete_asis && _mssh_complete_qcommand && ! _mssh_complete_ble )) && return 0
	for _mssh_complete_item in ${_mssh_complete_reply[@]+"${_mssh_complete_reply[@]}"}; do
		_mssh_complete_own["x$_mssh_complete_item"]=1
	done
	for _mssh_complete_item in ${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"}; do
		_mssh_complete_space=
		if [[ $1 == text ]]; then
			# (in a quoted argument, which mssh joins with the other words, every word is a name: written for its quote)
			if (( ! _mssh_complete_ble )) && { (( _mssh_complete_qcommand )) || { (( ! _mssh_complete_inquote )) && [[ $_mssh_complete_item != *'\'* ]]; }; }; then
				# (what is typed stays as typed, and what the word adds goes in behind it: the word has it as the remote shell reads it. In another case,
				# the word goes in for its letters)
				if (( _mssh_complete_asis )); then
					_mssh_complete_words+=("$_mssh_complete_item")
					continue
				fi
				_mssh_complete_item=${_mssh_complete_item:${#_mssh_complete_xfields[1]}}
				if [[ $_mssh_complete_item == "$_mssh_complete_typed"* ]]; then
					_mssh_complete_words+=("$_mssh_complete_cur${_mssh_complete_item:${#_mssh_complete_typed}}")
				elif [[ $_mssh_complete_cur == *"$_mssh_complete_typed" ]]; then
					_mssh_complete_words+=("${_mssh_complete_cur%"$_mssh_complete_typed"}$_mssh_complete_item")
				else
					_mssh_complete_words=() _mssh_complete_dropped=1
					break
				fi
				continue
			fi
			# the space a nospace spec's word ends with is not part of the name
			if [[ $_mssh_complete_item == *' ' && $_mssh_complete_item != *'\ ' ]]; then
				_mssh_complete_space=' '
			fi
			_mssh_complete_unescape "${_mssh_complete_item%"$_mssh_complete_space"}"
			_mssh_complete_item=$_mssh_complete_value
		fi
		_mssh_complete_path=$_mssh_complete_item
		if ! _mssh_complete_write "$_mssh_complete_item" "$1"; then
			_mssh_complete_dropped=1
			continue
		fi
		_mssh_complete_item=$_mssh_complete_value$_mssh_complete_space
		# (in a quote not on ble.sh's second try, whose word it matches its own way; not for a word mssh offers itself, which is the same
		# word: the dedup keeps one, as under readline)
		if (( _mssh_complete_ble && ( ! _mssh_complete_inquote || ! _mssh_complete_asked_again ) )) && [[ ${2-} == 1 && $_mssh_complete_item != */ && -z ${_mssh_complete_own["x$_mssh_complete_item"]-} ]]; then
			# (alone, the word wants no space after its /)
			if [[ ! -d $_mssh_complete_item ]] && _mssh_complete_is_dir "$_mssh_complete_path"; then
				_mssh_complete_item+=/
				_mssh_complete_marked=1
			fi
		fi
		_mssh_complete_words+=("$_mssh_complete_item")
	done
	_mssh_complete_delegated=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
}

_mssh_complete_unspace() {
	# a remote command's spec asked for nospace (compopt applies it to all the candidates, the engine's too), and its
	# words end with the space they want (bash-completion adds it, as __gitcomp does). Reads and sets
	# _mssh_complete_reply and _mssh_complete_delegated of _mssh_complete_tab.
	# When all the delegate's words end in a space (or it gave none), the space comes off them and nospace off the
	# completion, for readline and ble.sh alike: they add it themselves, as for a spec without nospace (on a unique
	# match only, over a space already there in the middle of a line, after the closing quote). ble.sh quotes what it
	# inserts, so a word that is shell text (scp's solo\ one.txt) goes as the name it stands for, unless the remote
	# command is quoted: there it is the command's own text, which ble.sh quotes for the open quote. Otherwise
	# (--opt= beside spaced words) nospace stays and the words are as given: neither shell appends a space to any of
	# them, readline not to the engine's either (ble.sh gets those one by one: _mssh_complete_ble_words), and the dedup reads an
	# engine's word the same as a spaced one of the delegate's
	local _mssh_complete_item _mssh_complete_value
	local -a _mssh_complete_words=()
	for _mssh_complete_item in ${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"}; do
		[[ $_mssh_complete_item == *' ' ]] || { _mssh_complete_trim=' '; return 0; }
		_mssh_complete_item=${_mssh_complete_item% }
		if (( _mssh_complete_ble && ! _mssh_complete_qcommand )); then
			_mssh_complete_unescape "$_mssh_complete_item"
			_mssh_complete_item=$_mssh_complete_value
		fi
		_mssh_complete_words+=("$_mssh_complete_item")
	done
	_mssh_complete_delegated=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
	compopt +o nospace 2>/dev/null || :
}

_mssh_complete_filenames() {
	# readline's file name mode off (one switch for the whole reply), and the delegate's names as the glue writes them
	# (_mssh_complete_write), unless noquote without fullquote outside a quoted command (as they are); / after a directory's
	# name when filenames was on (not for a word mssh offers itself, which is the same word: the dedup keeps one). The mode
	# would put / after mssh's own remote words that name a local directory, and leave a leading ~ of theirs for this shell
	# to expand. $1: the options compopt printed, ending in a space. Reads _mssh_complete_reply, sets _mssh_complete_delegated of _mssh_complete_tab. fullquote is new in bash 5.3:
	# one compopt call for both would fail before it
	local _mssh_complete_item _mssh_complete_path _mssh_complete_quoting=0 _mssh_complete_mark=0 _mssh_complete_value
	local -a _mssh_complete_words=()
	local -A _mssh_complete_own=()
	compopt +o filenames 2>/dev/null || :
	compopt +o fullquote 2>/dev/null || :
	(( _mssh_complete_inquote )) || [[ $1 == *' -o fullquote '* || $1 != *' -o noquote '* ]] && _mssh_complete_quoting=1
	[[ $1 == *' -o filenames '* ]] && _mssh_complete_mark=1
	for _mssh_complete_item in ${_mssh_complete_reply[@]+"${_mssh_complete_reply[@]}"}; do
		_mssh_complete_own["x$_mssh_complete_item"]=1
	done
	for _mssh_complete_item in ${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"}; do
		_mssh_complete_path=$_mssh_complete_item
		if (( _mssh_complete_quoting )); then
			if ! _mssh_complete_write "$_mssh_complete_item"; then
				_mssh_complete_dropped=1
				continue
			fi
			_mssh_complete_item=$_mssh_complete_value
		fi
		if [[ -z ${_mssh_complete_own["x$_mssh_complete_item"]-} ]] && (( _mssh_complete_mark )) && [[ $_mssh_complete_item != */ ]]; then
			# (with the mode off, readline would add a space after it, alone: _mssh_complete_marked asks for none)
			if _mssh_complete_is_dir "$_mssh_complete_path"; then
				_mssh_complete_item+=/
				_mssh_complete_marked=1
			fi
		fi
		# (readline closes the open quote behind the one name there is, but not where the name ends in that character: the quote's end comes with it)
		if (( _mssh_complete_inquote && ! _mssh_complete_ble )) && [[ -n $_mssh_complete_quote && $_mssh_complete_item == *"${_mssh_complete_quote: -1}" ]]; then
			_mssh_complete_item+=${_mssh_complete_quote: -1}
		fi
		_mssh_complete_words+=("$_mssh_complete_item")
	done
	_mssh_complete_delegated=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
}

_mssh_complete_in_quote() {
	# $1 as typed inside the open quote $2 (', " or $'), into _mssh_complete_value: in double quotes a backslash, $, ` and
	# " get a backslash; in single quotes a ' goes in as '\''; in $'...' a backslash and a ' get a backslash. With no quote
	# open (the command's quote is closed, and the word goes on behind it, "cat "zz) it is quoted as a word of its own; ble.sh does that itself
	_mssh_complete_value=$1
	if [[ $2 == "\$'" ]]; then
		_mssh_complete_value=${_mssh_complete_value//\\/\\\\}
		_mssh_complete_value=${_mssh_complete_value//\'/\\\'}
	elif [[ $2 == '"' ]]; then
		_mssh_complete_value=${_mssh_complete_value//\\/\\\\}
		_mssh_complete_value=${_mssh_complete_value//\$/\\\$}
		_mssh_complete_value=${_mssh_complete_value//\`/\\\`}
		_mssh_complete_value=${_mssh_complete_value//\"/\\\"}
	elif [[ $2 == "'" ]]; then
		_mssh_complete_value=${_mssh_complete_value//\'/\'\\\'\'}
	elif (( ! _mssh_complete_ble )); then
		printf -v _mssh_complete_value %q "$1"
	fi
}

_mssh_complete_open_quote() {
	# the quote open at the end of the line $1, ', " or $', into _mssh_complete_opener (empty: none): the one behind the line's plain text and its closed
	# quotes. In a UTF-8 locale read byte by byte, as a byte that is no character would end the match there. Not in another one: the second byte of a
	# character may be a backslash (GBK, GB18030), and bash prints a warning at each change of a locale that the machine lacks
	[[ $_mssh_complete_locale == utf8=1* ]] && local LC_ALL=C 2>/dev/null
	local _mssh_complete_one='^([^\\"'\''$]|\\.|\$(\\.|[^\\"'\''])|\$?"([^"\\]|\\.)*"|\$'\''([^'\''\\]|\\.)*'\''|'\''[^'\'']*'\'')*(\$?["'\''])?'
	[[ $1 =~ $_mssh_complete_one ]]
	_mssh_complete_opener=${BASH_REMATCH[5]/#\$\"/\"}
	# (the match is of the line typed, and a Ctrl-C may end the call before the guard looks at it)
	[[ x =~ x ]]
}

_mssh_complete_leaves_open() {
	# whether a quote is open at the end of $1
	local _mssh_complete_opener
	_mssh_complete_open_quote "$1"
	[[ -n $_mssh_complete_opener ]]
}

_mssh_complete_tab() {
	# first: bash 4.3 to 5.2 take no SIGINT in a completion function (^C, no prompt, and Enter runs the line without its first
	# letter), so until mssh's query is answered a Ctrl-C makes none (_mssh_complete_signals_off): readline reads it after the
	# answer, as a key bound to nothing. On 4.2 and 5.3 it drops the line, as bash does. (Under ble.sh it does nothing: the
	# returns of ble.sh's part below need no _back)
	local _mssh_complete_signals= _mssh_complete_answered=0
	(( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 403 && BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 503 )) && _mssh_complete_signals_off
	# its variables are prefixed: a command's completion function runs below it (_mssh_complete_delegate)
	local _mssh_complete_cur=$2 _mssh_complete_resp _mssh_complete_line _mssh_complete_item _mssh_complete_one _mssh_complete_flags
	local _mssh_complete_ble=0 _mssh_complete_files=0 _mssh_complete_nodefault=0 _mssh_complete_delegating=0 _mssh_complete_trim=
	local _mssh_complete_locale _mssh_complete_dropped=0 _mssh_complete_before _mssh_complete_after _mssh_complete_icase=0
	local _mssh_complete_subword=$2 _mssh_complete_typed_line=0 _mssh_complete_plain=$2 _mssh_complete_value
	local _mssh_complete_marking= _mssh_complete_marked=0 _mssh_complete_quote= _mssh_complete_head_name= _mssh_complete_head_text=
	local _mssh_complete_unsplit=0 _mssh_complete_head_path= _mssh_complete_head_read=0 _mssh_complete_qcommand=0 _mssh_complete_inquote=0
	local _mssh_complete_raw _mssh_complete_lead _mssh_complete_dot= _mssh_complete_again= _mssh_complete_asked_again=0 _mssh_complete_request
	local _mssh_complete_local=0 _mssh_complete_there=0 _mssh_complete_first=0 _mssh_complete_hosted=0 _mssh_complete_unfinished= _mssh_complete_mine=0
	local _mssh_complete_above= _mssh_complete_asked _mssh_complete_breaks _mssh_complete_inner=0 _mssh_complete_opener _mssh_complete_plainly=0 _mssh_complete_cut=0 _mssh_complete_behind=0 _mssh_complete_spaced=0
	local -a _mssh_complete_reply=() _mssh_complete_xfields=() _mssh_complete_fields=() _mssh_complete_delegated=() _mssh_complete_words=()
	local -A _mssh_complete_seen=() _mssh_complete_known=()
	if (( BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 3 )); then
		_mssh_complete_slice
	else
		_mssh_complete_before=${COMP_LINE:0:COMP_POINT}
		_mssh_complete_after=${COMP_LINE:COMP_POINT}
	fi
	# ble.sh quotes what it inserts, readline does not: ble=1 only while ble.sh is attached (0.4 says so)
	[[ -n ${BLE_VERSION-} && ( -n ${BLE_ATTACHED-} || -z ${BLE_ATTACHED+set} ) ]] && _mssh_complete_ble=1
	# ble.sh hands a completion function the words evaluated and quoted again ($2 is 'fakecmd al' for "fakecmd al, a ~ or
	# $VAR is expanded here, a backslash is gone) and builds COMP_LINE from them: not the line as typed, which the engine
	# reads. It keeps the line as typed in its own variables, which its fzf integration reads the same way: comp_line and
	# comp_point (the current command), COMPS (the word up to the cursor) and progcomp_prefix (the part before the = or :
	# it split the word at; ble.sh replaces what comes after it). Without them (another ble.sh) the request is built from
	# bash's COMP_LINE and $2, as before
	if (( _mssh_complete_ble )) && [[ -n ${comp_line+set} && -n ${comp_point+set} && -n ${COMPS+set} && $COMPS == "${progcomp_prefix-}"* ]]; then
		_mssh_complete_typed_line=1
		# (in a word that ble.sh cannot evaluate to its end, "cat zz $(date)" with the cursor in front of that, progcomp_prefix is the text typed, its
		# quote with it, and no start of the value up to the cursor. It ends at the quote there, or what is in front would go in twice: --file="zz keeps
		# its --file=. An escaped quote is text: it\'s=zz)
		_mssh_complete_one='^([^\\"'\'']|\\.)*["'\'']'
		[[ -z ${COMPV-} || $COMPV == "${progcomp_prefix-}"* || ! ${progcomp_prefix-} =~ $_mssh_complete_one ]] || local progcomp_prefix=${BASH_REMATCH[0]%?}
		_mssh_complete_before=${comp_line:0:comp_point}
		# (behind sudo or nohup, bash-completion hands on the words from mssh's name on, and the line starts there for the engine too: at the first
		# word of the line that is that name, behind a directory or a \ or neither. ble.sh's own words do not say where that is, being evaluated:
		# "a b" has lost its quotes, and $USER stands there as its value)
		if [[ ${comp_words[0]-} != "${COMP_WORDS[0]-}" && $_mssh_complete_before =~ (^|[[:blank:]])([^[:blank:]]*[/\\])?"${COMP_WORDS[0]##*/}"[[:blank:]] ]]; then
			_mssh_complete_before=$BASH_REMATCH${_mssh_complete_before#*"$BASH_REMATCH"}
		fi
		_mssh_complete_after=${comp_line:comp_point}
		_mssh_complete_subword=${COMPS:${#progcomp_prefix}}
		# the name to complete files for: ble.sh's own value of the word, COMPV (quotes off, a ~ and a $HOME expanded here), which
		# it takes the names for and puts back as typed; the typed $HOME/x would come back as a value, which ble.sh quotes as
		# \$HOME/x. Else $2. A ~mail is a user being typed, whose value (/var/mail) starts other names: as typed
		if [[ $_mssh_complete_subword == '~'* && $_mssh_complete_subword != */* ]]; then
			_mssh_complete_plain=$_mssh_complete_subword
		elif [[ -n ${COMPV+set} && $COMPV == "${progcomp_prefix-}"* && ( -n ${COMPV:${#progcomp_prefix}} || -z $_mssh_complete_subword ) ]]; then
			# (not an empty value of a typed word: ble.sh evaluates zz!x and zz`x to nothing, and compgen -f on nothing
			# offers every file, one of which a second TAB puts in place of the word)
			_mssh_complete_plain=${COMPV:${#progcomp_prefix}}
		fi
		# ble.sh asks again when the word typed got nothing, to match names in any order: for the word's start, an empty word
		# or its first character (comp_words[comp_cword]), on a line that ends with that word, outside the quote the typed word
		# opened (COMPS), and inserts the names it matches in that quote. For a word in a quote the engine gets the line as
		# typed, the first ask's, and the delegate the remote word cut as ble.sh cut it (_mssh_complete_again, below): so the
		# names are written by the rules of the quote (mssh h cat "zz got "zz\\ a" from the line without it, which mssh ran
		# as two commands). ble.sh's own names neither (-- "zz got "ble/"zz, the start of local functions)
		if [[ $_mssh_complete_before != *"$COMPS" ]] && [[ $_mssh_complete_subword == [\"\']* || $_mssh_complete_subword == \$\'* ]]; then
			compopt +o default +o bashdefault 2>/dev/null || :
			compopt -o ble/no-default 2>/dev/null || :
			_mssh_complete_again=${comp_words[comp_cword]-}
			[[ -n ${comp_cword-} && $_mssh_complete_before == *"$_mssh_complete_again" ]] || return 0
			_mssh_complete_request=${_mssh_complete_before%"$_mssh_complete_again"}$COMPS
			_mssh_complete_asked_again=1
			# (mssh's own option value, D files, cut the same)
			[[ -n $_mssh_complete_again ]] || _mssh_complete_plain=
			_mssh_complete_plain=${_mssh_complete_plain:0:1}
		elif [[ $_mssh_complete_before != *"$COMPS" && $COMPS == -* ]]; then
			# the same second try for a word starting with a dash (an option, or its value after the =: -p=secret): its line is
			# the words before it, so the engine cannot say there that the word is a password, and ble.sh's own file names
			# (which it takes after the = or the option's letter) would be offered for it. The first try gave this word all it has
			compopt +o default +o bashdefault 2>/dev/null || :
			compopt -o ble/no-default 2>/dev/null || :
		fi
	fi
	(( _mssh_complete_asked_again )) || _mssh_complete_request=$_mssh_complete_before
	# the engine is asked for the word from behind its last blank or line break on, as for bash's own word behind a ":" (in a quote, readline's word
	# is all typed so far in it), there from behind its last quote on too, and what stands in front goes back in front of each word it gives, as typed: so a
	# backslash typed there, which this shell takes, leaves the word asked for the end of what the engine reads, and no line break comes in the answer, which
	# is lines of text. ble.sh's word is cut at a line break alone: the engine reads it as a quote does, and what goes in front is ble.sh's value of the
	# word, which has lost the quotes typed there (where that has no line break, the word is asked for whole)
	_mssh_complete_asked=$_mssh_complete_subword
	_mssh_complete_breaks=$'\n'
	_mssh_complete_read_locale
	_mssh_complete_open_quote "$_mssh_complete_before"
	if (( ! _mssh_complete_ble )); then
		_mssh_complete_breaks=$' \t\n'
		[[ -z $_mssh_complete_opener ]] || _mssh_complete_breaks+=$'"\''
	fi
	if [[ $_mssh_complete_subword == *[$_mssh_complete_breaks]* && $_mssh_complete_plain == *[$_mssh_complete_breaks]* ]]; then
		_mssh_complete_above=${_mssh_complete_plain%"${_mssh_complete_plain##*[$_mssh_complete_breaks]}"}
		_mssh_complete_asked=${_mssh_complete_subword##*[$_mssh_complete_breaks]}
	fi
	_mssh_complete_flags="nosort=0 ble=$_mssh_complete_ble term=${TERM-} $_mssh_complete_locale"
	# (COMP_TYPE 37: menu-complete)
	(( ${COMP_TYPE:-9} == 37 )) && _mssh_complete_flags+=" cycle=1"
	if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
		_mssh_complete_flags="nosort=1 ${_mssh_complete_flags#nosort=0 }"
	fi
	# a path on the remote host: the engine may ask that host for its names, over the connection ssh has open already, for this many
	# seconds (none given: the engine's own limit; 0: never). At a TAB: bash's own, the line editor's (_mssh_complete_run_edit), and in ble.sh, which
	# completes while the operator types too, one that was pressed
	if (( ! _mssh_complete_ble )) || _mssh_complete_ble_pressed; then
		_mssh_complete_flags+=" ask=${MSSH_COMPLETE_REMOTE_TIMEOUT-}"
	fi
	# readline's completion-ignore-case is read at every TAB (a bind or a re-read ~/.inputrc changes it), in
	# the subshell writing the request: beside the engine's start, the subshell bind -v needs costs no time.
	# No comment inside: bash 4.2 reads a quote or a parenthesis in a comment in <( ) as code
	# The timed read in a subshell ($( )): before bash 5.2 one in this shell cancels the alarm of the line's TMOUT, for good on that
	# line: on a host logging idle shells out, a TAB on an mssh line and walking away stayed logged in. And for the same reason no
	# plain read below, on what this function goes through (mapfile instead): read takes TMOUT for its timeout when it has none
	# given and does not read a regular file (a pipe, or a here string from bash 5.1).
	# An answer with more=SECONDS among its directives is whole, and another one may follow for so long, with the host's own names: that
	# one stands in its place, if it comes whole. Keys typed while the host was asked go on from the line as it was seen: where it gave
	# no names ("vain") and keys wait in the terminal (read -t 0), an answer with nothing in it takes the place of the first, whose words
	# (of mssh's history, names of this machine) would go in front of them. No second one comes where there is no connection to ask over. So too where a key
	# ends the wait under ble.sh, which gives the TAB up: nothing is worked out for it then (file names here, a command's own completion)
	_mssh_complete_item=$'^MSSHC1\nD ([^\n]* )?more=([0-9.]+)'
	_mssh_complete_resp=$(
		{
			IFS= read -r -d '' -t "${MSSH_COMPLETE_TIMEOUT:-0.3}" _mssh_complete_resp || return 1
			if [[ ${_mssh_complete_resp:0:99} =~ $_mssh_complete_item ]]; then
				_mssh_complete_one=${BASH_REMATCH[2]}
				if (( _mssh_complete_ble )) && ! _mssh_complete_ble_ready "$_mssh_complete_one"; then
					! ble/decode/has-input || _mssh_complete_resp=$'MSSHC1\nD nodefault\nE'
				elif IFS= read -r -d '' -t "$_mssh_complete_one" _mssh_complete_one; then
					if [[ $_mssh_complete_one != $'MSSHC1\nD vain\n'* ]]; then
						_mssh_complete_resp=$_mssh_complete_one
					elif read -t 0 2>/dev/null </dev/tty; then
						_mssh_complete_resp=$'MSSHC1\nD nodefault\nE'
					fi
				fi
			fi
		} < <(
			{
				local _mssh_complete_ignoring=0 _mssh_complete_dots=1 _mssh_complete_set=$(bind -v 2>/dev/null)
				[[ $_mssh_complete_set == *'completion-ignore-case on'* ]] && _mssh_complete_ignoring=1
				[[ $_mssh_complete_set == *'match-hidden-files off'* ]] && _mssh_complete_dots=0
				printf '%s\0' MSSHC1 bash "$BASH_VERSION" "$_mssh_complete_flags icase=$_mssh_complete_ignoring dots=$_mssh_complete_dots" "$_mssh_complete_request" "$_mssh_complete_after" "$_mssh_complete_asked"
				_mssh_complete_fetch_lines
			} | _mssh_complete_engine query 2>/dev/null || :
		)
		printf '%s' "$_mssh_complete_resp"
	) && _mssh_complete_answered=1
	_mssh_complete_signals_back
	# (readline ends a $'...' at a \' in it, so behind one its word is not the one typed: a name took typed words off the line on bash 4.2, or came with a
	# quote too many. Nothing goes in there. Not where the $' stands in a quote, '\''^$'\'': readline's word is the one typed there)
	_mssh_complete_item='\$'\''([^'\''\]|\\.)*\\'\''([^'\''\]|\\.)*'\'
	(( _mssh_complete_ble )) || [[ ! $_mssh_complete_before =~ $_mssh_complete_item ]] || _mssh_complete_leaves_open "${_mssh_complete_before%%"$BASH_REMATCH"*}" ||
		_mssh_complete_answered=1 _mssh_complete_resp=$'MSSHC1\nD nodefault\nE'
	# ble.sh evaluates the typed word, and where that gives no word (an unset $ZZNONE, a glob that fits nothing: its comps_flags f) it has already
	# added the names that the word with a * globs to, its own file names quoted for this shell alone: $FILE became the one file here, and rm $ZZNONE
	# got rm \* in an empty directory (every host ran rm *). They go
	if (( _mssh_complete_ble )) && [[ ${comps_flags-} == *f* ]] && declare -F ble/complete/candidates/clear >/dev/null; then
		ble/complete/candidates/clear
	fi
	if (( ! _mssh_complete_answered )) || [[ $_mssh_complete_resp != MSSHC1$'\n'* || $_mssh_complete_resp != *$'\n'E ]]; then
		_mssh_complete_unanswered || { (( ! _mssh_complete_ble )) || _mssh_complete_ble_words; return 0; }
	fi
	local -a _mssh_complete_lines=()
	mapfile -t _mssh_complete_lines 2>/dev/null <<< "$_mssh_complete_resp" || _mssh_complete_unfiled "$_mssh_complete_resp" _mssh_complete_lines
	for _mssh_complete_line in "${_mssh_complete_lines[@]}"; do
		case ${_mssh_complete_line:0:1} in
			D)
				_mssh_complete_split "${_mssh_complete_line:2}" ' '
				for _mssh_complete_item in "${_mssh_complete_fields[@]}"; do
					case $_mssh_complete_item in
						nosort) compopt -o nosort 2>/dev/null || : ;;
						nodefault)
							_mssh_complete_nodefault=1
							compopt +o default +o bashdefault 2>/dev/null || :
							(( _mssh_complete_ble )) && { compopt -o ble/no-default 2>/dev/null || :; }
							;;
						files) _mssh_complete_files=1 ;;
						icase) _mssh_complete_icase=1 ;;
						# the host's own names: a word ending in / is a directory there, which gets no space and leaves a quote open
						listed)
							_mssh_complete_marked=1 _mssh_complete_hosted=1
							# (no space in front of keys typed while the host was asked: what they add stays a part of the name. A quote is closed as at
							# any time: Enter typed fast behind TAB runs the command)
							read -t 0 2>/dev/null </dev/tty && compopt -o nospace 2>/dev/null
							;;
						# the one word is a link to a directory there, with no "/" until it is typed whole, or the start of a name that cannot stand
						# on the line whole: it counts as a directory below
						unfinished) _mssh_complete_unfinished=/ ;;
						# not sure how what goes in here is read: plain characters alone (below)
						plain) _mssh_complete_plainly=1 ;;
						# a name with a blank in it goes in too, written for this shell alone: mssh quotes the word for the hosts
						spaced) _mssh_complete_spaced=1 ;;
						# a name of the host's is no more than its start (and under menu-complete such names are left out), under menu-complete (37) or
						# insert-completions (42): below
						cut) (( ${COMP_TYPE:-9} != 37 && ${COMP_TYPE:-9} != 42 )) || _mssh_complete_cut=1 ;;
						# the current word is in a quote of this shell (a quoted command, or a quoted argument mssh joins with the
						# command's other words); whole: a quoted command's, its first one too (whose prefix is empty)
						quoted) _mssh_complete_inquote=1 ;;
						whole) _mssh_complete_qcommand=1 ;;
						# a copy's path on the remote host, with a directory in it: ble.sh's own file names stay out, which take each directory
						# typed for the start of one here (sub/zz for subx/zzother), and compgen's, which do not, go in where mssh has no
						# name of its own (files 2, below): in ble.sh's second try, which matches in any order, every name in the directory
						# typed, and ble.sh takes the ones that fit. A word with no / names no directory, and is ble.sh's (~roo)
						remote)
							_mssh_complete_there=1
							if (( _mssh_complete_ble )) && [[ $_mssh_complete_subword == */* ]]; then
								[[ $_mssh_complete_files == 1 && $_mssh_complete_before == *"${COMPS-}" ]] || _mssh_complete_files=2
								compopt +o default 2>/dev/null || :
								compopt -o ble/no-default 2>/dev/null || :
								(( _mssh_complete_typed_line && ! _mssh_complete_asked_again )) && [[ $_mssh_complete_before != *"$COMPS" ]] &&
									_mssh_complete_plain=${_mssh_complete_plain%"${_mssh_complete_plain##*/}"}
							fi
							;;
					esac
				done
				;;
			C)
				# text, description, group (and the unescaped text when escaping changed it: 6.39's glue handed it to
				# readline's file name mode, which mssh's words are no longer in)
				# (not beside names of this machine behind a typed backslash: those come as this shell reads them, and would not start as these do, so
				# that TAB put in less than is typed)
				(( _mssh_complete_files && ! _mssh_complete_ble )) && [[ $_mssh_complete_above == *\\* ]] && continue
				_mssh_complete_split "${_mssh_complete_line:2}"
				_mssh_complete_reply+=("$_mssh_complete_above${_mssh_complete_fields[0]}")
				(( ! _mssh_complete_plainly )) || _mssh_complete_known["x$_mssh_complete_above${_mssh_complete_fields[0]}"]=1
				;;
			X)
				_mssh_complete_split "${_mssh_complete_line:2}"
				_mssh_complete_xfields=("${_mssh_complete_fields[@]}")
				_mssh_complete_delegating=1
				;;
		esac
	done
	# (an engine before 6.41 sends neither: text before the word, or a word opening a quote, is a quoted command's there.
	# Under ble.sh the word typed is COMPS, unless ble.sh asks again for a word of its own, an empty one, to match in any
	# order: the line it hands over then ends with that word, not with COMPS)
	if (( ! _mssh_complete_inquote )); then
		_mssh_complete_one=$_mssh_complete_opener
		if (( _mssh_complete_ble )); then
			_mssh_complete_one=
			[[ -n ${COMPS+set} && $_mssh_complete_before == *"$COMPS" ]] && _mssh_complete_one=$COMPS
		fi
		[[ -n ${_mssh_complete_xfields[1]-} || $_mssh_complete_one == [\"\']* || $_mssh_complete_one == "\$'" ]] && _mssh_complete_qcommand=1
	fi
	(( _mssh_complete_qcommand )) && _mssh_complete_inquote=1
	# (readline, a quote behind an = in a word of the command, --file="zz and --file="zz": readline's word starts behind the = and the quote that is open, so
	# the names are looked for, and go in, for that word, as with no quote, and not for the whole word that the remote shell gets)
	(( ! _mssh_complete_ble && _mssh_complete_inquote && ! _mssh_complete_qcommand )) &&
		[[ $_mssh_complete_opener != \$* && $_mssh_complete_before == *="$_mssh_complete_opener$_mssh_complete_cur" ]] && _mssh_complete_behind=1
	# readline: a " that the command's own word opens, "cat \"zz, is text in front of the word, like the words before it: it stays as typed, and
	# what goes in behind it is written for that quote (_mssh_complete_inner) and closes none, as the operator may type on in it. Any other word
	# that opens with a quote gets nothing, as compgen would give names without it, unless that quote is closed with more of the word behind it,
	# "a b"/zz. So does a " word with another ", a \, $ or a backtick behind it. Where mssh's history goes on from the word, its words stand alone
	if (( _mssh_complete_delegating && ! _mssh_complete_ble && ${#_mssh_complete_xfields[@]} >= 3 )); then
		_mssh_complete_item=$((_mssh_complete_xfields[0] + 2))
		_mssh_complete_one=${_mssh_complete_xfields[_mssh_complete_item]-}
		if (( _mssh_complete_inquote && ! ${#_mssh_complete_reply[@]} )) && [[ $_mssh_complete_one == \"* && ${_mssh_complete_one:1} != *[\"\\\$\`]* && $_mssh_complete_one != '"~'* ]]; then
			_mssh_complete_xfields[1]+=\"
			_mssh_complete_xfields[_mssh_complete_item]=${_mssh_complete_one:1}
			_mssh_complete_inner=1 _mssh_complete_plainly=1 _mssh_complete_unfinished=/
		elif _mssh_complete_value='^("([^"\\]|\\.)*"|'\''[^'\'']*'\'').'; [[ $_mssh_complete_one == [\"\']* || $_mssh_complete_one == \$[\"\']* ]] && ! [[ $_mssh_complete_one =~ $_mssh_complete_value ]]; then
			_mssh_complete_delegating=0 _mssh_complete_nodefault=1
			compopt +o default +o bashdefault 2>/dev/null || :
		fi
	fi
	if (( _mssh_complete_delegating )) && (( ${#_mssh_complete_xfields[@]} >= 3 )); then
		# ble.sh's second try (above): the remote word cut as ble.sh cut the typed word, to nothing or its first character (a
		# backslash with the one it quotes), and a first word of the remote command to that character always (an empty one would
		# bring every command here). Nothing for a remote word holding a quote of its own,
		# an expansion, a leading ~ or a directory, which the cut would drop: ble.sh matches the names against its value of the
		# typed word, in which an unset "rm $ZZNONE is "rm , and every name matched (rm ${ZZNONE}zzo went in)
		if (( _mssh_complete_asked_again )); then
			_mssh_complete_one=${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}
			[[ ${_mssh_complete_one//\\?/} == *[\"\'\$\`/]* || $_mssh_complete_one == '~'* ]] && return 0
			_mssh_complete_item=1
			[[ $_mssh_complete_one == '\'?* ]] && _mssh_complete_item=2
			[[ -z $_mssh_complete_again ]] && (( _mssh_complete_xfields[0] > 0 )) && _mssh_complete_item=0
			_mssh_complete_xfields[_mssh_complete_xfields[0]+2]=${_mssh_complete_one:0:_mssh_complete_item}
		fi
		# the word the delegate completes, as bash would hand it, in the remote command's text: the remote word after
		# progcomp_prefix under ble.sh; under readline its word without this shell's backslashes, or in a quoted command (its
		# word is the text as typed, in which the remote shell's text may be quoted again: zzamp\\&b in "..." for zzamp\&b) the
		# quoted command's prefix and the remote word (the prefix is part of the word, readline breaks nothing inside it)
		if (( _mssh_complete_typed_line )); then
			_mssh_complete_subword=${_mssh_complete_xfields[1]}${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}
			_mssh_complete_subword=${_mssh_complete_subword#"$progcomp_prefix"}
		elif (( _mssh_complete_behind )); then
			# (as the remote shell gets it, "\$HOME/zz as $HOME/zz)
			_mssh_complete_dequote "$_mssh_complete_cur" "$_mssh_complete_opener"
			_mssh_complete_subword=$_mssh_complete_value
		elif (( _mssh_complete_inquote )); then
			_mssh_complete_subword=${_mssh_complete_xfields[1]}${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}
		elif (( ! _mssh_complete_spaced )); then
			_mssh_complete_unescape "$_mssh_complete_cur"
			_mssh_complete_subword=$_mssh_complete_value
		fi
		# where the words the glue writes start (_mssh_complete_write)
		_mssh_complete_head "${_mssh_complete_subword:${#_mssh_complete_xfields[1]}}" || _mssh_complete_unsplit=1
		# a remote word starting with a quoted ~ names a local directory ~, which compgen would take for the home: it gets ./
		# before the word (_mssh_complete_compgen, the default below)
		[[ ${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-} == '\~'* ]] && _mssh_complete_dot=./
		_mssh_complete_fields=("${_mssh_complete_xfields[@]}")
		if (( _mssh_complete_inquote )); then
			# inside the open quote readline has compgen dequote a word by that quote's rules (\& stays in "..."), and ble.sh's
			# compgen before bash 4.3 left the backslash of zz\&a: the delegate gets the current word of a quoted command as the
			# remote shell reads it
			_mssh_complete_unescape "${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}"
			_mssh_complete_fields[_mssh_complete_xfields[0]+2]=$_mssh_complete_value
		fi
		# (behind a " of the command's own file names alone go in: those below)
		(( _mssh_complete_inner )) || _mssh_complete_delegate "$_mssh_complete_subword" "${_mssh_complete_fields[@]}"
		# the glue gives the file names mssh's own -o default would (below): the shell's own default is off for its word,
		# readline's and ble.sh's (which asks again for an empty word, to match in any order, and else offers its own file
		# names, quoted for this shell alone), and so are the folder names that the command's completion may have asked for
		compopt +o default +o dirnames 2>/dev/null || :
		(( _mssh_complete_ble )) && { compopt -o ble/no-default 2>/dev/null || :; }
		# and for a word holding a glob, readline's bashdefault would insert the names it matches quoted for this shell
		# alone (zz?b gave zz\;b, and the remote shell ran b): nothing comes for it
		[[ $_mssh_complete_subword == *[*?[]* ]] && { compopt +o bashdefault 2>/dev/null || :; }
		# the options end with a space for the patterns below (ble.sh's compopt prints no command name). Under ble.sh they are its own list of them,
		# comp_opts: 0.4.0-devel3's compopt prints none
		_mssh_complete_item=$(compopt 2>/dev/null) || :
		(( ! _mssh_complete_ble )) || [[ -z ${comp_opts-} ]] || _mssh_complete_item=${comp_opts//:/ -o }
		_mssh_complete_item+=' '
		[[ $_mssh_complete_item == *' -o filenames '* ]] && _mssh_complete_marking=1
		# a space the spec brought for nospace is not part of a name: off before the glue quotes the names (quoted it would be
		# zzfeature\ , and the unspace would leave the backslash)
		[[ $_mssh_complete_item == *' -o nospace '* ]] && (( ! _mssh_complete_files )) && _mssh_complete_unspace
		# readline's file name mode (filenames, or fullquote from bash 5.3) quotes, marks and lists every word of the
		# reply as a local file name: right for the delegate's names alone, wrong for mssh's own remote words beside them
		if (( ! _mssh_complete_ble && ${#_mssh_complete_reply[@]} )) && [[ $_mssh_complete_item == *' -o fullquote '* || $_mssh_complete_item == *' -o filenames '* ]]; then
			_mssh_complete_filenames "$_mssh_complete_item"
		elif [[ $_mssh_complete_item == *' -o fullquote '* || ( $_mssh_complete_item == *' -o filenames '* && $_mssh_complete_item != *' -o noquote '* ) ]] ||
			{ (( _mssh_complete_ble )) && [[ $_mssh_complete_item != *' -o noquote '* ]]; }; then
			# names readline quotes itself (not with noquote, unless fullquote), as long as none changes, and ble.sh quotes
			# every word as a name (the unspace above made names of the delegate's text)
			_mssh_complete_remote value "$_mssh_complete_marking"
		else
			# readline inserts them as they are, and ble.sh a noquote spec's
			_mssh_complete_remote text
		fi
		# (a word of mssh's history that names a file which is there anyway and is spelled otherwise than the glue writes that name, h\#i beside h\\#i: readline
		# would put in what the two spellings share, which can end inside an escape. The file's spelling stands for both. With the backslashes taken out the two
		# read the same; a name that holds a backslash of its own is written with four outside of '...', and is left out of this)
		if (( ${#_mssh_complete_reply[@]} && ${#_mssh_complete_delegated[@]} )); then
			local -A _mssh_complete_spelled=() _mssh_complete_folders=()
			for _mssh_complete_item in "${_mssh_complete_delegated[@]}"; do
				[[ $_mssh_complete_item == *'\\\\'* ]] && continue
				_mssh_complete_spelled["x${_mssh_complete_item//\\/}"]=$_mssh_complete_item
				# (a directory's name, for a word of the history that names it without its /: that word is then written as the directory is)
				_mssh_complete_value=${_mssh_complete_item%/}
				[[ $_mssh_complete_value == "$_mssh_complete_item" ]] || _mssh_complete_folders["x${_mssh_complete_value//\\/}"]=$_mssh_complete_value
			done
			_mssh_complete_words=()
			for _mssh_complete_item in "${_mssh_complete_reply[@]}"; do
				_mssh_complete_value=${_mssh_complete_spelled["x${_mssh_complete_item//\\/}"]-}
				[[ -n $_mssh_complete_value ]] || _mssh_complete_words+=("${_mssh_complete_folders["x${_mssh_complete_item//\\/}"]-$_mssh_complete_item}")
				[[ $_mssh_complete_value != "$_mssh_complete_item" ]] || _mssh_complete_words+=("$_mssh_complete_item")
			done
			_mssh_complete_reply=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
		fi
		# (how many of the words are mssh's own, for _mssh_complete_ble_words)
		(( _mssh_complete_ble )) && declare -F ble/complete/cand/yield >/dev/null && _mssh_complete_mine=${#_mssh_complete_reply[@]}
		_mssh_complete_reply+=(${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"})
	fi
	# (2, a copy's path on the remote host: mssh's own words, a destination used before, stand alone, as where ble.sh gave the names, and so do
	# the host's names, also where none goes on)
	(( _mssh_complete_files == 2 && ( ${#_mssh_complete_reply[@]} || _mssh_complete_hosted ) )) && _mssh_complete_files=0
	# (where mssh has no word of its own, the file names that readline's default would give come from the glue too)
	(( ! _mssh_complete_ble && ! _mssh_complete_delegating && ! _mssh_complete_nodefault && ! ${#_mssh_complete_reply[@]} )) && _mssh_complete_files=1
	if (( _mssh_complete_files )); then
		# (the quote open in front of readline's word, for _mssh_complete_here. Where the word's directories may hold a command, the glue's names are
		# all there are: readline adds none of its own)
		local _mssh_complete_opened=
		[[ $_mssh_complete_opener == [\"\'] && $_mssh_complete_before == *"$_mssh_complete_opener$_mssh_complete_plain" ]] && _mssh_complete_opened=$_mssh_complete_opener
		if (( ! _mssh_complete_typed_line )) && _mssh_complete_may_run "${_mssh_complete_plain%"${_mssh_complete_plain##*/}"}"; then
			compopt +o default +o bashdefault 2>/dev/null || :
		fi
		if (( ! _mssh_complete_typed_line )) && [[ ${_mssh_complete_cur//\\?/} == *\$* ]] && ! shopt -q direxpand 2>/dev/null; then
			# a $ this shell expands, in mssh's own file word: readline's file name mode escaped it (in double quotes always, outside
			# them before bash 5.2), and mssh got the literal text. The glue writes the names, as it does a remote command's, with the
			# typed part kept. The engine's words go: they are written for that mode, and history holds such a path expanded. Not
			# under direxpand: bash expands the word itself before completing, and the names compgen gives are the expanded ones.
			# Nor in ble.sh, whose value of the word has the $ expanded, and which keeps the part typed itself
			_mssh_complete_local=1
			_mssh_complete_head "$_mssh_complete_cur" || _mssh_complete_unsplit=1
			_mssh_complete_mapfile _mssh_complete_delegated _mssh_complete_here "$_mssh_complete_plain" "$_mssh_complete_plain" "$_mssh_complete_opened"
			_mssh_complete_reply=()
			_mssh_complete_filenames ' -o filenames '
			_mssh_complete_reply=(${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"})
		else
			compopt -o filenames 2>/dev/null || :
			if (( _mssh_complete_typed_line )); then
				# ble.sh's value of the word is a plain text, but compgen expands a $, a ` or a ~ in front of the last /, and can run a command standing
				# there ('${x:-$(...)}/): it gets only what is behind the /, inside that directory (-P: as mssh opens a .. behind a link).
				# mssh's own words for a ~ go as its value too: the directories typed, as many as the word holds a /, by ble.sh's value of them.
				# ble.sh gives a directory its /, but not behind an =, nor behind a ~ it does not expand (it looks for the whole word): there
				# the directories come once more, behind all the names, with a / of the glue's (below)
				_mssh_complete_value=${_mssh_complete_plain##*/}
				_mssh_complete_one=${_mssh_complete_plain%"$_mssh_complete_value"}
				if [[ $_mssh_complete_subword == '~'*/* && $_mssh_complete_one == /* ]]; then
					_mssh_complete_raw=${_mssh_complete_subword//[!\/]/}
					for (( _mssh_complete_item = 0; _mssh_complete_item < ${#_mssh_complete_reply[@]}; _mssh_complete_item++ )); do
						_mssh_complete_reply[_mssh_complete_item]=$_mssh_complete_one${_mssh_complete_reply[_mssh_complete_item]#${_mssh_complete_raw//?/*/}}
					done
				fi
				_mssh_complete_item=./$_mssh_complete_one
				[[ $_mssh_complete_one == /* ]] && _mssh_complete_item=$_mssh_complete_one
				[[ $_mssh_complete_one == '~/'* ]] && _mssh_complete_item=${HOME-}/${_mssh_complete_one:2}
				[[ -n ${progcomp_prefix-} || $_mssh_complete_one == '~/'* ]] && _mssh_complete_trim=/ _mssh_complete_marked=1
				_mssh_complete_first=${#_mssh_complete_reply[@]}
				# (no name that holds a line break: these lines would give it in pieces, which are no names, one of them empty or without the folder typed.
				# Where no other word is there, ble.sh's own file names give such a name whole)
				local _mssh_complete_broken=$'*\n*'
				_mssh_complete_mapfile "-O ${#_mssh_complete_reply[@]} _mssh_complete_reply" eval 'builtin cd -P "$_mssh_complete_item" && {
					compgen -X "$_mssh_complete_broken" -P "$_mssh_complete_one" -f -- "$_mssh_complete_value"
					(( _mssh_complete_marked )) && compgen -X "$_mssh_complete_broken" -P "$_mssh_complete_one" -S / -d -- "$_mssh_complete_value"
				}'
			else
				_mssh_complete_mapfile "-O ${#_mssh_complete_reply[@]} _mssh_complete_reply" _mssh_complete_here "$_mssh_complete_plain" "$_mssh_complete_plain" "$_mssh_complete_opened"
				if (( ! ${#_mssh_complete_reply[@]} )); then
					# (none: what bash's own default gives then, a variable that is being typed, is no file name: its $ stays bare)
					compopt +o filenames 2>/dev/null || :
				elif [[ "${_mssh_complete_reply[*]-}" == *[\$\`]* || $_mssh_complete_opener == "\$'" ]] || (( _mssh_complete_plainly )); then
					# (a word with a $ or a backtick of its own, mssh's from its history or a name here: the glue writes them all, as text for this shell. How
					# readline writes such a word depends on the bash and on whether a file of that name is here. Under direxpand most names come with what a $
					# or a ~ typed stands for, and then no part of the word stays as typed; those of _mssh_complete_here's own keep it)
					_mssh_complete_local=1
					_mssh_complete_head "$_mssh_complete_cur" || _mssh_complete_unsplit=1
					if [[ ${_mssh_complete_reply[${#_mssh_complete_reply[@]}-1]} != "$_mssh_complete_head_name"* ]]; then
						_mssh_complete_cur= _mssh_complete_unsplit=0
						_mssh_complete_head '' || _mssh_complete_unsplit=1
					fi
					_mssh_complete_delegated=(${_mssh_complete_reply[@]+"${_mssh_complete_reply[@]}"})
					_mssh_complete_reply=()
					_mssh_complete_filenames ' -o filenames '
					_mssh_complete_reply=(${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"})
				fi
			fi
		fi
	fi
	# each word once. mssh's own beside names of this machine (the first _mssh_complete_first) are all different, and a / at the end of one is part
	# of what it says (to rsync, what the directory holds): both conf and conf/ stay. A name of this machine is known with its / and without: a
	# directory comes once more, with its /, in the place of its name, or of mssh's own word for it, unless mssh has that with its / too, or it is
	# a path on the remote host, of which a directory here says nothing
	COMPREPLY=()
	for _mssh_complete_item in ${_mssh_complete_reply[@]+"${_mssh_complete_reply[@]}"}; do
		_mssh_complete_one=x${_mssh_complete_item%"$_mssh_complete_trim"}
		_mssh_complete_value=${_mssh_complete_seen[$_mssh_complete_one]-}
		if [[ -z $_mssh_complete_value ]] || (( ${#COMPREPLY[@]} < _mssh_complete_first )); then
			COMPREPLY+=("$_mssh_complete_item")
			[[ -n $_mssh_complete_value && $_mssh_complete_item != */ ]] || _mssh_complete_seen[$_mssh_complete_one]=${#COMPREPLY[@]}
		elif [[ $_mssh_complete_trim == / && $_mssh_complete_item == */ ]] && (( ! _mssh_complete_there || _mssh_complete_value > _mssh_complete_first )); then
			COMPREPLY[_mssh_complete_value-1]=$_mssh_complete_item
		fi
	done
	# nothing for a remote command's word (not even the empty answer of a command's completion), and mssh offers nothing
	# either: the local file names mssh's own -o default gives, for bash's word (_mssh_complete_subword: readline's, or
	# ble.sh's after its split; compgen dequotes it under readline, as that shell would), written as the delegate's file
	# names are. In a quoted command too, where a completion that quotes the word again for compgen (bash-completion's
	# _filedir: zz\&a1) finds nothing inside readline's open quote. For a ~user being typed, the users' homes (~bin/); for
	# a variable being typed, the variables its name starts, as bash lists them, one alone naming a directory with its /
	# ($HOME/): bash's own default gives them, ble.sh's did
	if (( ${#COMPREPLY[@]} == 0 && _mssh_complete_delegating && ! _mssh_complete_dropped )); then
		# the remote word as the remote command's text, and as compgen gets it: its value, but under readline outside a quoted
		# command as it is (compgen dequotes it, as that shell would). In a quoted command bash's word is the command typed: the
		# names go after the text before the remote word (_mssh_complete_xfields[1])
		_mssh_complete_raw=$_mssh_complete_subword
		_mssh_complete_lead=
		if (( _mssh_complete_inquote && ! _mssh_complete_behind )); then
			_mssh_complete_lead=${_mssh_complete_xfields[1]}
			_mssh_complete_raw=${_mssh_complete_xfields[_mssh_complete_xfields[0]+2]-}
		fi
		_mssh_complete_value=$_mssh_complete_raw
		(( _mssh_complete_ble || _mssh_complete_inquote )) && _mssh_complete_unescape "$_mssh_complete_raw"
		_mssh_complete_delegated=()
		_mssh_complete_one='^\$(\{?)([A-Za-z_][A-Za-z0-9_]*)\}?$'
		if [[ $_mssh_complete_raw == '~'* && $_mssh_complete_raw != */* ]]; then
			_mssh_complete_mapfile _mssh_complete_words compgen -u -- "${_mssh_complete_value:1}"
			for _mssh_complete_item in ${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"}; do
				_mssh_complete_delegated+=("$_mssh_complete_lead~$_mssh_complete_item/")
			done
			_mssh_complete_marked=1
		elif [[ $_mssh_complete_raw =~ $_mssh_complete_one ]]; then
			# the variables the typed name starts ($ZZW: ZZW and ZZWX), as bash lists them; one alone (or the one a ${ names)
			# with its / when it names a directory
			_mssh_complete_one=${BASH_REMATCH[2]}
			_mssh_complete_words=("$_mssh_complete_one")
			if [[ -z ${BASH_REMATCH[1]} ]]; then
				_mssh_complete_mapfile _mssh_complete_words compgen -v -- "$_mssh_complete_one"
			fi
			if (( ${#_mssh_complete_words[@]} > 1 )); then
				# (as typed, the name changed: ble.sh lists them itself)
				if (( ! _mssh_complete_ble )); then
					compopt +o filenames 2>/dev/null || :
					for _mssh_complete_item in "${_mssh_complete_words[@]}"; do
						COMPREPLY+=("$_mssh_complete_cur${_mssh_complete_item:${#_mssh_complete_one}}")
					done
				fi
			else
				_mssh_complete_one=${_mssh_complete_words[0]-}
				if [[ -n $_mssh_complete_one && -d ${!_mssh_complete_one-} ]]; then
					_mssh_complete_item=$_mssh_complete_value
					[[ $_mssh_complete_value == '${'* ]] || _mssh_complete_item=\$$_mssh_complete_one
					_mssh_complete_delegated=("$_mssh_complete_lead$_mssh_complete_item/")
					_mssh_complete_marked=1
				fi
			fi
		else
			_mssh_complete_mapfile _mssh_complete_words _mssh_complete_here "$_mssh_complete_dot$_mssh_complete_value" "$_mssh_complete_raw"
			_mssh_complete_unescape "$_mssh_complete_raw"
			_mssh_complete_one=${_mssh_complete_value,,}
			for _mssh_complete_item in ${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"}; do
				_mssh_complete_item=${_mssh_complete_item#"$_mssh_complete_dot"}
				# (compgen takes a quote that is a letter of the name, \", or that the word leaves open, log/", for one of its own, and gives the names
				# without it: they go. Under ble.sh not behind a quote that starts the word, which there goes as a name is written for the hosts)
				[[ $_mssh_complete_raw == *[\"\']* && ${_mssh_complete_item,,} != "$_mssh_complete_one"* ]] &&
					{ (( ! _mssh_complete_ble )) || [[ $_mssh_complete_raw != [\"\']* ]]; } &&
					{ [[ ${_mssh_complete_raw//\\?/} != *[\"\']* ]] || _mssh_complete_leaves_open "$_mssh_complete_raw"; } && continue
				_mssh_complete_delegated+=("$_mssh_complete_lead$_mssh_complete_item")
			done
		fi
		if (( ${#_mssh_complete_delegated[@]} )); then
			(( _mssh_complete_ble )) || { compopt -o filenames 2>/dev/null || :; }
			_mssh_complete_remote value 1
			COMPREPLY=(${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"})
		fi
	fi
	# plain (in a substitution or behind one whose quotes are not plain, where the open quote read above may not be the one, and where the word is read once
	# more, in a quote of the command's own): whatever was written for a word, it goes in as the text typed, untouched, and what it adds up to its first character
	# that a shell may read, not finished there, as a name of the host's does. mssh's own words stand (the engine leaves out those that are not plain)
	# (a listing, 63, of more than one word puts nothing on the line, so there the names are shown whole. Not where the first two differ only in case:
	# those are cut all the same, as the case block below would make whole ones into one word)
	if (( _mssh_complete_plainly && ! _mssh_complete_ble )) &&
		! { (( ${COMP_TYPE:-9} == 63 && ${#COMPREPLY[@]} > 1 )) && [[ ${COMPREPLY[0],,} != "${COMPREPLY[1],,}" ]]; }; then
		_mssh_complete_words=() _mssh_complete_seen=() _mssh_complete_lead=${_mssh_complete_cur,,}
		# (bash's own default stays off, as it writes names for one reading of the quotes. Not where the glue has no word and a variable's name is being
		# typed, -f $HOM: bash completes the name)
		_mssh_complete_one='^\$\{?[A-Za-z_][A-Za-z0-9_]*$'
		(( ! ${#COMPREPLY[@]} )) && [[ $_mssh_complete_cur =~ $_mssh_complete_one ]] || _mssh_complete_dropped=1
		for _mssh_complete_item in ${COMPREPLY[@]+"${COMPREPLY[@]}"}; do
			if [[ -z ${_mssh_complete_known["x$_mssh_complete_item"]-} ]]; then
				[[ ${_mssh_complete_item,,} == "$_mssh_complete_lead"* ]] || continue
				_mssh_complete_one=${_mssh_complete_item:${#_mssh_complete_cur}}
				# (printf %q writes a comma as \,)
				_mssh_complete_one=${_mssh_complete_one//\\,/,}
				_mssh_complete_value=${_mssh_complete_one%%[![:alnum:]/._+,@%=:-]*}
				if [[ $_mssh_complete_value != "$_mssh_complete_one" ]]; then
					_mssh_complete_cut=1 _mssh_complete_marked=1 _mssh_complete_unfinished=/
					# (menu-complete: left out, below)
					(( ${COMP_TYPE:-9} != 37 )) || continue
					# (a word the glue wrote anew, as under direxpand, does not start with what was typed: cut, it would take typed text off, so nothing)
					[[ -n $_mssh_complete_cur || -z $2 ]] || { _mssh_complete_words=(); break; }
				fi
				_mssh_complete_item=${_mssh_complete_item:0:${#_mssh_complete_cur}}$_mssh_complete_value
			fi
			[[ -n ${_mssh_complete_seen["x$_mssh_complete_item"]-} ]] || _mssh_complete_words+=("$_mssh_complete_item")
			_mssh_complete_seen["x$_mssh_complete_item"]=1
		done
		COMPREPLY=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
	fi
	# menu-complete (37) and insert-completions (42) put each word in as a finished one, spaced and its quote closed: a cut name would look whole. So
	# insert-completions puts none in where a name is cut. menu-complete cycles the whole ones, without the cut ones, where two or more are there:
	# one alone would look like the only name
	(( _mssh_complete_cut && (${COMP_TYPE:-9} == 42 || ${COMP_TYPE:-9} == 37 && ${#COMPREPLY[@]} < 2) )) && COMPREPLY=() _mssh_complete_dropped=1
	# (what goes in and ends in the quote that stands behind the cursor takes that one for its end, "ls \"|": nothing where the words add nothing)
	if [[ -n $_mssh_complete_opener && $_mssh_complete_cur == *"${_mssh_complete_opener: -1}" && $_mssh_complete_after == "${_mssh_complete_opener: -1}"* ]] &&
		(( ${COMP_TYPE:-9} != 63 && ! _mssh_complete_ble )) && [[ ${#COMPREPLY[@]} != 1 || $COMPREPLY == "$_mssh_complete_cur" ]]; then
		COMPREPLY=() _mssh_complete_dropped=1
	fi
	if (( ${#COMPREPLY[@]} == 0 && _mssh_complete_dropped )); then
		compopt +o default +o bashdefault 2>/dev/null || :
	fi
	(( _mssh_complete_ble && _mssh_complete_hosted )) && { _mssh_complete_ble_names; return 0; }
	# a directory the glue marked for the remote shell (readline's mark found no such name) is a whole word: no space
	(( _mssh_complete_marked && ${#COMPREPLY[@]} == 1 )) && [[ $COMPREPLY$_mssh_complete_unfinished == */ ]] && { compopt -o nospace 2>/dev/null || :; }
	# readline ignoring case cannot tell apart words differing only in case and stops at their common start:
	# when they alone are left (the engine's, a command's own and file names), the one starting with the word
	# in its case goes in, else the first. test's = compares exactly, whatever nocasematch says (the answer with the host's names carries no
	# icase: there TAB stops where it does at a prompt)
	# (not beside a cut name: one of the two, finished, would look like the only name)
	if (( _mssh_complete_icase && ${#COMPREPLY[@]} > 1 && ! _mssh_complete_cut )); then
		_mssh_complete_one=${COMPREPLY[0]}
		if (( _mssh_complete_typed_line )) && [[ $_mssh_complete_subword == '~'* && $_mssh_complete_one == '~'* ]]; then
			# (mssh's own words with no name of this machine beside them keep the ~ typed: the word they start with does too)
			_mssh_complete_unescape "$_mssh_complete_subword"
			_mssh_complete_plain=$_mssh_complete_value
		fi
		for _mssh_complete_item in "${COMPREPLY[@]}"; do
			if [ "${_mssh_complete_item,,}" != "${_mssh_complete_one,,}" ]; then
				_mssh_complete_one=
				break
			fi
			if [ "${_mssh_complete_item:0:${#_mssh_complete_plain}}" = "$_mssh_complete_plain" ] && [ "${_mssh_complete_one:0:${#_mssh_complete_plain}}" != "$_mssh_complete_plain" ]; then
				_mssh_complete_one=$_mssh_complete_item
			fi
		done
		if [ -n "$_mssh_complete_one" ]; then
			COMPREPLY=("$_mssh_complete_one")
		fi
	fi
	# readline lists the words as they stand (it lists file names by their last part): for a listing of the host's names the directory typed is
	# taken off them, with the command typed in a quoted one. 63 is a second TAB's; not 33 (show-all-if-ambiguous), which inserts what the
	# same words share. Never off a word that stands alone: after a TAB that found nothing bash 5.1 and later put it on the line at a listing too
	if (( _mssh_complete_hosted && ${COMP_TYPE:-9} == 63 && ${#COMPREPLY[@]} > 1 )); then
		_mssh_complete_one=${_mssh_complete_cur%"${_mssh_complete_cur##*/}"}
		COMPREPLY=("${COMPREPLY[@]#"$_mssh_complete_one"}")
	fi
	(( _mssh_complete_inquote && (${#_mssh_complete_delegated[@]} || _mssh_complete_hosted) && ${#COMPREPLY[@]} == 1 )) &&
		[[ $COMPREPLY$_mssh_complete_unfinished == */ ]] && _mssh_complete_stay
	(( ! _mssh_complete_ble )) || { _mssh_complete_ble_words; return 0; }
	# readline puts in what the words share as they are written, which can end inside an escape: zz\\\ of zz\\\$x and zz\\\&y. One word more, that start without
	# the backslashes at its end, but never less than what is typed, ends it at a whole character, as at a prompt. Not at a listing (63), nor where whole words
	# go in: menu-complete (37) and insert-completions (42); nor of an mssh that is the remote command: the outer one, which may leave the names out, would
	# take that start for a whole name
	if (( ${#COMPREPLY[@]} > 1 && ${COMP_TYPE:-9} != 63 && ${COMP_TYPE:-9} != 37 && ${COMP_TYPE:-9} != 42 )) && [[ ${FUNCNAME[*]} != *_mssh_complete_delegate* ]]; then
		# (under completion-ignore-case readline shares the start whatever the case of the letters: so it is looked for, and written as the first word has it)
		_mssh_complete_lead=${COMPREPLY[0]} _mssh_complete_one=$_mssh_complete_cur
		(( ! _mssh_complete_icase )) || { _mssh_complete_lead=${_mssh_complete_lead,,}; _mssh_complete_one=${_mssh_complete_one,,}; }
		for _mssh_complete_item in "${COMPREPLY[@]}"; do
			(( ! _mssh_complete_icase )) || _mssh_complete_item=${_mssh_complete_item,,}
			while [[ $_mssh_complete_item != "$_mssh_complete_lead"* ]]; do _mssh_complete_lead=${_mssh_complete_lead%?}; done
			[[ $_mssh_complete_lead == "$_mssh_complete_one"*\\* ]] || break
		done
		# (words that printf %q writes as $'...', for a tab or a byte that is no character, share one that is not closed, $'zz\t : there the word added is
		# what is typed, which stays. Nor is a \ cut off where every word goes on behind it with a letter, a digit or one of ._-, which no writing here
		# puts a \ in front of: the \ are a name's own then, whole, zz\\\\ of zz\\\\a and zz\\\\b)
		if [[ $COMPREPLY == *\$\'* && $COMPREPLY != "$_mssh_complete_cur"* ]]; then
			COMPREPLY+=("$_mssh_complete_cur")
		elif [[ $_mssh_complete_lead == "$_mssh_complete_one"*\\ ]]; then
			for _mssh_complete_item in "${COMPREPLY[@]}"; do
				[[ ${_mssh_complete_item:${#_mssh_complete_lead}} == [[:alnum:]._-]* ]] && continue
				_mssh_complete_lead=${_mssh_complete_lead%"${_mssh_complete_lead##*[!\\]}"}
				(( ${#_mssh_complete_lead} >= ${#_mssh_complete_cur} )) && _mssh_complete_lead=${COMPREPLY[0]:0:${#_mssh_complete_lead}} || _mssh_complete_lead=$_mssh_complete_cur
				COMPREPLY+=("$_mssh_complete_lead")
				break
			done
		fi
	fi
	return 0
}

_mssh_complete_ble_cuts() {
	# where the word typed (COMPS) can be cut: at its end, or behind a blank or one of /,=:;&|( with no $ or backtick for this shell behind it
	# (_mssh_complete_expanded: the word holds one). For each place, what stands in front of it: as mssh reads it, quotes and backslashes off and a
	# $NAME as it is (_mssh_complete_heads), as ble.sh evaluated it (_fronts), and as typed, with the quotes typed behind it (_kept)
	local _mssh_complete_rest=$COMPS _mssh_complete_open= _mssh_complete_length _mssh_complete_literal= _mssh_complete_one
	local -a _mssh_complete_quotes=()
	# (byte by byte in a UTF-8 locale, as in _mssh_complete_open_quote, and the last character alone looked at below: a quoted command of 3,500 characters took
	# bash 4.2 thirteen times as long here)
	[[ $_mssh_complete_locale == utf8=1* ]] && local LC_ALL=C 2>/dev/null
	while :; do
		_mssh_complete_length=1
		if [[ -n $_mssh_complete_open && $_mssh_complete_rest == "${_mssh_complete_open: -1}"* ]]; then
			_mssh_complete_open=
		elif [[ -z $_mssh_complete_open && ( $_mssh_complete_rest == [\"\']* || $_mssh_complete_rest == \$[\"\']* ) ]]; then
			[[ $_mssh_complete_rest == \$* ]] && _mssh_complete_length=2
			_mssh_complete_open=${_mssh_complete_rest:0:_mssh_complete_length}
		else
			if [[ -z $_mssh_complete_rest || ${_mssh_complete_literal: -1} == [/,=:\;\&\|\($' \t\n'] ]]; then
				_mssh_complete_heads+=("$_mssh_complete_literal")
				_mssh_complete_kept+=("${COMPS:0:${#COMPS}-${#_mssh_complete_rest}}")
				_mssh_complete_quotes+=("$_mssh_complete_open")
			fi
			[[ -n $_mssh_complete_rest ]] || break
			if [[ $_mssh_complete_open != *\' && $_mssh_complete_rest == [\$\`]* ]]; then
				_mssh_complete_expanded=1 _mssh_complete_heads=() _mssh_complete_kept=() _mssh_complete_quotes=()
			elif [[ $_mssh_complete_rest == \\?* && $_mssh_complete_open != \' ]] && [[ $_mssh_complete_open != *\" || $_mssh_complete_rest == \\[\"\\\$\`]* ]]; then
				_mssh_complete_length=2
			fi
			_mssh_complete_literal+=${_mssh_complete_rest:_mssh_complete_length-1:1}
		fi
		_mssh_complete_rest=${_mssh_complete_rest:_mssh_complete_length}
	done
	for _mssh_complete_one in "${!_mssh_complete_heads[@]}"; do
		_mssh_complete_rest=${_mssh_complete_literal:${#_mssh_complete_heads[_mssh_complete_one]}}
		# (by length: in the C locale bash 4.2 takes seconds to cut a long ending off a text, 15 to 25 s for 1,500 Chinese characters)
		_mssh_complete_fronts[_mssh_complete_one]=$COMPV
		[[ $COMPV != *"$_mssh_complete_rest" ]] || _mssh_complete_fronts[_mssh_complete_one]=${COMPV:0:${#COMPV}-${#_mssh_complete_rest}}
		[[ ${_mssh_complete_quotes[_mssh_complete_one]} == "$_mssh_complete_open" ]] ||
			_mssh_complete_kept[_mssh_complete_one]+=${_mssh_complete_quotes[_mssh_complete_one]: -1}$_mssh_complete_open
	done
}

_mssh_complete_ble_words() {
	# the words of _mssh_complete_ble_yield, and where names were left out beside them what those share with the text typed (_mssh_complete_left) for
	# what TAB puts in: among the words that ble.sh takes the common start from (cand_word) and not among those of its menu and of M-* (cand_pack). The
	# menu is shown but not kept (update-items, without init): a later TAB would finish a name from it alone, where one left out goes on from the text too
	local _mssh_complete_left=
	_mssh_complete_ble_yield
	if [[ ${comp_type-} == *:mssh-left* && :$comp_type: != *:auto:* && ${WIDGET-} != *insert_braces* ]] && (( cand_count )); then
		# (in front: where case is ignored ble.sh writes the common start as the first word has it, and this one has the text typed)
		cand_word=("$_mssh_complete_left" "${cand_word[@]}")
		(( cand_count++ ))
		ble/complete/menu/clear
		menu_show_opts=update-items _ble_complete_state=complete
	fi
}

_mssh_complete_ble_yield() {
	# hand COMPREPLY to ble.sh, by an action of the glue's own: it keeps the text typed in front of the part that changes, a $NAME in it as typed,
	# and shows no value in the menu or the grey text. It does all else as ble.sh's own
	local _mssh_complete_expanded=0 _mssh_complete_kind=progcomp _mssh_complete_item _mssh_complete_one _mssh_complete_option=
	local -a _mssh_complete_heads=() _mssh_complete_fronts=() _mssh_complete_kept=() _mssh_complete_words=()
	local -A _mssh_complete_given=()
	[[ -n ${COMPS+set} && -n ${COMPV+set} && -n ${comp_opts-} ]] || return 0
	declare -F ble/complete/cand/yield ble/complete/cand/yield.batch ble/complete/action/quote-insert ble/complete/source/test-limit >/dev/null || return 0
	# (a backslash typed last outside quotes, B in ble.sh's flags, is no text of the word: the word is read without it, here and by ble.sh's quoting,
	# so a name goes in quoted whole. Behind a $NAME it stays, or the name would go on that variable's)
	_mssh_complete_one='\$[A-Za-z_][A-Za-z_0-9]*\\$'
	[[ $comps_flags != *B* || $COMPS =~ $_mssh_complete_one ]] || { local COMPS=${COMPS%\\} comps_flags=${comps_flags//B}; }
	# (ble.sh takes a \ typed right behind the cursor for the first one of what goes in, and what it quoted is bare then: nothing goes in there)
	[[ ${_ble_edit_str:_ble_edit_ind:1} != \\ ]] || { compopt +o default +o dirnames -o ble/no-default 2>/dev/null || :; COMPREPLY=(); return 0; }
	# (where mssh says nothing of the word and file names are off for it, nothing goes in)
	(( ${#COMPREPLY[@]} )) || [[ $comp_opts == *:ble/default:* ]] || return 0
	# (a word that ble.sh cannot evaluate, as one holding $(...), has no value to cut by: it counts as one with an expansion. Not where all it holds of
	# quotes, $ and backticks is a $ in front of a / or of a mark that starts no name, as in C$/da and Main$.cl: the shell reads that $ as it stands.
	# Nor does a word that starts with $ and is its own value: ble.sh gives that for an unset $NAME where the folder holds one name, and by it $Pro
	# went on to $Pro\xy0.class)
	if [[ $comps_flags == *v* && ( $COMPS != \$* || $COMPV != "$COMPS" ) ]]; then _mssh_complete_ble_cuts; elif [[ ${COMPS//\$[\/.,:=%+~^]/} == *[\"\'\$\`]* ]]; then _mssh_complete_expanded=1; fi
	# (where the word holds an expansion or a brace list, a name of this machine's goes on from the value of what is typed, as this shell reads the line.
	# Any other word goes on from its text: ble.sh's value of a{1} has lost a brace)
	local _mssh_complete_valued=0
	(( ! _mssh_complete_files && ${#COMPREPLY[@]} )) || { (( ! _mssh_complete_expanded )) && [[ $COMPS != *\{*,*\}* ]]; } || _mssh_complete_valued=1
	# (behind an expansion ble.sh's own search does not follow, nor where a name that is not plain stays out: one left out here stays out)
	(( ! _mssh_complete_expanded && ! _mssh_complete_plainly )) || compopt +o default +o dirnames -o ble/no-default 2>/dev/null || :
	# (nor where ble.sh, for want of a name, looks on for any that holds the letters typed: it would write that one over them)
	[[ ${comp_type-} != *:mssh-left* ]] || { COMPREPLY=(); return 0; }
	function ble/complete/action:mssh_word/initialize {
		local _mssh_complete_one _mssh_complete_at= _mssh_complete_shown
		[[ -z $_mssh_complete_option ]] ||
			CAND=$_mssh_complete_option$CAND DATA=$_mssh_complete_option COMP_PREFIX=$_mssh_complete_option${COMP_PREFIX#"$_mssh_complete_option"}
		# (of a word that ble.sh splits at an = or : behind an expansion or a quote closed, in a quoted command: the glue's words are whole)
		[[ -n ${progcomp_prefix-} && $COMPS != "$progcomp_prefix"* && $CAND == "$progcomp_prefix$progcomp_prefix"* ]] && CAND=${CAND:${#progcomp_prefix}}
		# (but a #HOST# and its like, which mssh puts behind the text typed, goes on from that. A path of mssh's history is one as mssh got it: its $ is the name's)
		(( ! _mssh_complete_valued )) || [[ $CAND == *\#[A-Z]*\# ]] || local -a _mssh_complete_heads=(${_mssh_complete_fronts[@]+"${_mssh_complete_fronts[@]}"})
		for _mssh_complete_one in "${!_mssh_complete_heads[@]}"; do
			[[ $CAND == "${_mssh_complete_heads[_mssh_complete_one]}"* || $CAND == "${_mssh_complete_fronts[_mssh_complete_one]}"* ]] || continue
			_mssh_complete_shown=${_mssh_complete_fronts[${_mssh_complete_at:-$_mssh_complete_one}]} _mssh_complete_at=$_mssh_complete_one
		done
		if [[ -n $_mssh_complete_at ]]; then
			local COMPS=${_mssh_complete_kept[_mssh_complete_at]} COMPV=${_mssh_complete_fronts[_mssh_complete_at]}
			_mssh_complete_one=${_mssh_complete_heads[_mssh_complete_at]}
			# (without an expansion the text is what the shell reads, the value of a{1} is not)
			[[ $CAND != "$_mssh_complete_one"* ]] || if (( _mssh_complete_expanded )); then CAND=$COMPV${CAND:${#_mssh_complete_one}}; else COMPV=$_mssh_complete_one; fi
			# (what the menu leaves off a word: always as much as holds a value)
			(( _mssh_complete_expanded )) && { [[ $CAND != "$COMP_PREFIX"* ]] || (( ${#COMP_PREFIX} < ${#_mssh_complete_shown} )); } &&
				COMP_PREFIX=$_mssh_complete_shown
		elif (( _mssh_complete_expanded )); then
			# (left out: it would take an expansion typed in front of it off the line)
			return 1
		fi
		[[ $DATA == :* ]] && local comp_opts=$DATA
		INSERT=$CAND
		# (a name goes in as one word, its braces too: ble.sh quotes a brace only where its flag b says so)
		local "${_ble_complete_quote_insert_varnames[@]/%/=}"
		ble/complete/action/quote-insert.initialize "$_mssh_complete_kind"
		[[ $CAND != *\{* ]] || quote_escape_flags=b$quote_escape_flags
		ble/complete/action/quote-insert "$_mssh_complete_kind"
		# (one that ble.sh takes as it is, a noquote command's, goes behind the text typed too)
		[[ -z $_mssh_complete_at || $INSERT != "$CAND" ]] || INSERT=$COMPS${CAND:${#COMPV}}
		# (plain, but for mssh's own words: a name with a character that a shell may read, behind what the word holds of typed text, stays out)
		if (( _mssh_complete_plainly )) && [[ $DATA != :ble/no-mark-directories:* && ${CAND#"$COMPV"} == *[![:alnum:]/._+,@%=:-]* ]]; then
			_mssh_complete_one=${CAND:${#COMPV}}
			_mssh_complete_one=$COMPS${_mssh_complete_one%%[![:alnum:]/._+,@%=:-]*}
			# (comp_type: ble.sh's own, one for each TAB)
			[[ ${comp_type-} == *:mssh-left* ]] || { comp_type=${comp_type-}:mssh-left; _mssh_complete_left=$_mssh_complete_one; }
			while [[ $_mssh_complete_one != "$_mssh_complete_left"* ]]; do _mssh_complete_left=${_mssh_complete_left%?}; done
			return 1
		fi
	}
	# (500 names and more, ble.sh's number: quoted in one go, as ble.sh does its own, where the line then reads as one by one.
	# Every name goes on from what is typed, none from the text of a cut in front of it, and none goes in unquoted:
	# a noquote command's, or one ending in a space. Nor does any word hold a ! or start with # or ~, which ble.sh's one go leaves bare and
	# one by one quotes: with such a name all go one by one. 5,000 names one by one took 1.2 to 3.3 s at a TAB, in one go 0.5 to 1.9 s)
	function ble/complete/action:mssh_word/initialize.batch {
		local _mssh_complete_one "${_ble_complete_yield_varnames[@]/%/=}"
		[[ -z $_mssh_complete_option && -n ${_mssh_complete_heads[*]+set} && $DATA != *:noquote:* && $DATA != *:ble/syntax-raw:* ]] || return 1
		local comp_opts=$DATA _mssh_complete_end=${_mssh_complete_heads[@]: -1}
		for _mssh_complete_one in "${cands[@]}"; do
			[[ $_mssh_complete_one == "$COMPV"* && $_mssh_complete_one != *' ' && $_mssh_complete_one != *'!'* && $_mssh_complete_one != [#~]* ]] || return 1
			[[ $_mssh_complete_end == "$COMPV" || $_mssh_complete_one != "$_mssh_complete_end"* ]] || return 1
			(( ! _mssh_complete_plainly )) || [[ ${_mssh_complete_one:${#COMPV}} != *[![:alnum:]/._+,@%=:-]* ]] || return 1
		done
		# (what the menu leaves off a word is what it leaves off the word typed)
		local CAND=$COMPV INSERT=$COMPV
		ble/complete/action:mssh_word/initialize || return 1
		ble/complete/action/quote-insert.initialize "$_mssh_complete_kind"
		[[ "${cands[*]}" != *\{* ]] || quote_escape_flags=b$quote_escape_flags
		ble/complete/action/quote-insert.batch
	}
	# (DATA: the options of the completion, or for a file name of ble.sh's the option in front of it)
	function ble/complete/action:mssh_word/complete {
		[[ $DATA != *:mssh/open:* ]] || return 0
		[[ $DATA == :* ]] || local CAND=${CAND:${#DATA}} DATA=:filenames:
		# (of ble.sh's ending of a word what ends it alone is taken, what goes in stays. Kept and put back, as its setting for
		# that is not in every release)
		local _mssh_complete_insert=$insert
		# (behind a brace that is closed a word ends with a space too: ble.sh's , is for a list still open)
		[[ ${insert##*\{} != *\}* ]] || local comps_flags=${comps_flags//x}
		ble/complete/action:progcomp/complete
		# (but for a name that spells what is typed, its $ included: price$5 goes in as 'price$5.txt', where behind the text typed it would be price$5\$5.txt)
		[[ $COMPS == *\$* && ${insert//[\\\'\{\}]/} == "${COMPS//[\{\}]/}"* ]] || insert=$_mssh_complete_insert
		[[ $DATA != *:mssh/more:* ]] || suffix=${suffix%[\"\']*}
	}
	function ble/complete/action:mssh_word/init-menu-item {
		# (under menu-complete-display-prefix too)
		[[ ${INSERT//\\?/} != *[\$\`]* ]] || show=${CAND:PREFIX_LEN}
		[[ $DATA == :* ]] || local CAND=${CAND:${#DATA}} DATA=:filenames:
		ble/complete/action:progcomp/init-menu-item
	}
	function ble/complete/action:mssh_word/get-desc { [[ $DATA == :* && $DATA != *:filenames:* ]] || ble/complete/action:file/get-desc; }
	if (( ! ${#COMPREPLY[@]} )); then
		# (where mssh says nothing of the word, ble.sh's own file names, by its own search, also behind an option: -fNAME, --opt=NAME)
		_mssh_complete_kind=plain _mssh_complete_item=$cand_count
		ble/complete/source:file action=mssh_word || :
		(( cand_count == _mssh_complete_item )) && [[ $COMPV =~ ^/?[-_a-zA-Z0-9.]+\+?[:=]|^-[^-/=:] ]] || return 0
		_mssh_complete_option=$BASH_REMATCH
		local COMPV=${COMPV:${#_mssh_complete_option}}
		ble/complete/source:file action=mssh_word || :
		return 0
	fi
	ble/complete/source/test-limit "${#COMPREPLY[@]}" || { COMPREPLY=(); return 0; }
	# (with more of the quoted command behind the cursor the quote stays open and no space goes in: that text stays a part of it)
	local _mssh_complete_more=
	if [[ ( ${comps_flags-} == *[SE]* && $_mssh_complete_after != \'* || ${comps_flags-} == *[DI]* && $_mssh_complete_after != \"* ) && $_mssh_complete_after == *[![:blank:]]* ]]; then
		_mssh_complete_more=mssh/more:
	fi
	[[ $comp_opts == *:filenames:* && $COMPV == */* ]] && COMP_PREFIX=${COMPV%/*}/
	# mssh's own remote words (the first _mssh_complete_mine of the reply) go in each as a word like any other: quoted, with its space. The options
	# of a completion function hold for its whole reply: with them ble.sh put a / and no space after a word that names a directory of this machine,
	# no space after any word beside a nospace command's (--format=), and a bare ~ in front of a remote path, for this shell to expand (one typed
	# bare stays so). A word that a nospace command gives too, without a space, is the command's
	if [[ $_mssh_complete_trim == ' ' ]]; then
		for _mssh_complete_item in ${_mssh_complete_delegated[@]+"${_mssh_complete_delegated[@]}"}; do
			_mssh_complete_given["x$_mssh_complete_item"]=1
		done
	fi
	for _mssh_complete_item in "${COMPREPLY[@]}"; do
		_mssh_complete_one=x${_mssh_complete_item%"$_mssh_complete_trim"}
		_mssh_complete_one=${_mssh_complete_seen[$_mssh_complete_one]-0}
		# (and a directory alone, whose quote stays open: mssh/open, _mssh_complete_stay)
		if (( _mssh_complete_one < 1 || _mssh_complete_one > _mssh_complete_mine )) || [[ -n ${_mssh_complete_given["x$_mssh_complete_item"]-} || $comp_opts == *:mssh/open:* ]]; then
			_mssh_complete_words+=("${progcomp_prefix-}$_mssh_complete_item")
		else
			_mssh_complete_kind=progcomp
			[[ $_mssh_complete_item == '~'* && $COMPS != '~'* && -z ${progcomp_prefix-} ]] && _mssh_complete_kind=plain
			ble/complete/cand/yield mssh_word "${progcomp_prefix-}$_mssh_complete_item" ":ble/no-mark-directories:$_mssh_complete_more" || :
		fi
	done
	_mssh_complete_kind=progcomp
	(( ${#_mssh_complete_words[@]} > 1 )) && [[ $comp_opts != *:nosort:* && "${_mssh_complete_words[*]}" != *$'\n'* ]] &&
		_mssh_complete_mapfile _mssh_complete_words eval 'printf "%s\n" "${_mssh_complete_words[@]}" | LC_ALL=C command sort'
	# (by ble.sh's way for many names, which also stops at a key that waits: in a completion function stdin is /dev/null, which
	# ble.sh 0.4.0-devel3 would read as one)
	local -a cands=(${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
	(( ! ${#cands[@]} )) || ble/complete/cand/yield.batch mssh_word "$comp_opts$_mssh_complete_more" </dev/tty || :
	COMPREPLY=()
}

_mssh_complete_stay() {
	# a directory alone in a quote (one of the glue's own file names or the command's own completion, both in
	# _mssh_complete_delegated, or one the remote host listed, or a word that is not finished there): the quote stays
	# open, so the operator goes on into it. Neither readline nor ble.sh closes it by a directory's own rule, as both
	# test the word as a path here, and the word is the command typed (ls zzdir/) or the remote shell's (zzd\\&x/).
	# Neither has an option for it either (readline's nospace only leaves out the space).
	# ble.sh: an option of the glue's own, for its action (_mssh_complete_ble_words), which then adds nothing after the word. readline: a second word
	# that continues this one, so it inserts what they share and adds nothing. A bell for it then, as for any TAB with more than one name,
	# and the two listed under show-all-if-ambiguous. Only for the completions that insert a word and may close the quote
	# (COMP_TYPE 9 TAB, 33 and 64 with show-all-if-ambiguous and show-all-if-unmodified): not for listing (63, ?) nor for
	# insert-completions (42, M-*), where the second word would be a stray word, nor under menu-complete (37), which would
	# cycle to the second word: it closes as before
	# (a word of mssh's own history that ends in a / is no directory: the gate leaves it out, and it closes)
	if (( _mssh_complete_ble )); then
		[[ -z ${comp_opts-} ]] || comp_opts+=mssh/open:
	else
		case ${COMP_TYPE:-9} in
		9|33|64) COMPREPLY+=("$COMPREPLY.") ;;
		esac
	fi
}

_mssh_complete_ble_pressed() {
	# whether ble.sh completes at a TAB pressed. Its variable comp_type holds auto for the grey text and for the menu that opens by itself, and m, a
	# or A when it tries again after a TAB that found nothing, to match in any order. Not for a word it cannot evaluate (its comps_flags without v):
	# it has no value of it to go by. Not in a ble.sh that does not say so, that does not say what was typed, or that lacks what the names go in by
	(( _mssh_complete_typed_line )) && [[ ${comp_type-auto} != *auto* && :$comp_type: != *:[maA]:* && ${comps_flags-} == *v* ]] &&
		declare -F ble/complete/cand/yield ble/decode/has-input ble/util/clock ble/util/msleep >/dev/null
}

_mssh_complete_ble_ready() {
	# wait until stdin has something to read, or its end; 1 when a key is pressed, which gives up what ble.sh completes, or past $1 seconds: their
	# whole ones and one more, as they come with a fraction. It looks as _mssh_complete_ble_wait
	# does, whose comment says why
	local ret _mssh_complete_until
	ble/util/clock
	_mssh_complete_until=$((ret + (${1%%.*} + 1) * 1000))
	until builtin read -t 0; do
		ble/decode/has-input && return 1
		ble/util/clock
		((ret < _mssh_complete_until)) || return 1
		ble/util/msleep 5
	done
}

_mssh_complete_ble_names() {
	# hand the host's names (COMPREPLY) to ble.sh, by an action of the glue's own, which writes the text as typed up to its last /, the quotes
	# typed behind that, then the name, which is of plain characters: nothing to quote. ble.sh's own actions take a name for one of this
	# machine's (a / behind the name of a directory here, a space behind a directory chosen in its menu, none that FIGNORE leaves out), and write
	# the word from ble.sh's value of it, a variable's value in it, where the name does not go on from that. The menu shows the name alone
	# (COMP_PREFIX, show), under menu-complete-display-prefix too, where ble.sh's own shows the directory with that value
	local _mssh_complete_front=${progcomp_prefix-}${_mssh_complete_plain%"${_mssh_complete_plain##*/}"} _mssh_complete_typed=${_mssh_complete_asked//[!\/]/}
	local _mssh_complete_kept=${COMPS%/*}/
	_mssh_complete_item=${COMPS##*/}
	_mssh_complete_kept+=${_mssh_complete_item//[^\'\"]/}
	_mssh_complete_typed=${_mssh_complete_typed//?/*/}
	# (ble.sh's own variables, local to its TAB: no FIGNORE)
	COMP_PREFIX=${COMPV%/*}/ flag_force_fignore=
	# (DATA, what goes in behind the name: a /, a space or nothing. A directory gets its / as it goes in or is shown, as ble.sh's own do: with the
	# / in the word, TAB behind a directory typed whole at the menu would find that word there and ask nobody)
	function ble/complete/action:mssh/initialize { INSERT=$_mssh_complete_kept${CAND##*/}; }
	function ble/complete/action:mssh/complete {
		[[ $DATA != ' ' ]] && (( ${cand_count-1} < 2 )) || ble/complete/action/complete.close-quotation
		ble/complete/action/complete.addtail "$DATA"
	}
	function ble/complete/action:mssh/init-menu-item { show=${CAND##*/}; [[ $DATA != / ]] || suffix=/; }
	# (the first name in the case typed goes to the front: where the case is ignored, ble.sh writes what several share as the front one has it, and
	# readline as that one does)
	_mssh_complete_words=()
	for _mssh_complete_item in ${COMPREPLY[@]+"${COMPREPLY[@]}"}; do
		_mssh_complete_item=${_mssh_complete_item#"$_mssh_complete_above"}
		_mssh_complete_item=$_mssh_complete_front${_mssh_complete_item#$_mssh_complete_typed}
		if (( _mssh_complete_first )) || [[ $_mssh_complete_item != "$COMPV"* ]]; then
			_mssh_complete_words+=("$_mssh_complete_item")
		else
			_mssh_complete_words=("$_mssh_complete_item" ${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"})
			_mssh_complete_first=1
		fi
	done
	# a space, and an open quote closed, only behind a name that alone goes on and is finished, at the line's end: one chosen of several may be a
	# link to a directory or cut short; in front of what stands behind the cursor a space makes that a word of its own (rm -rf data *), and a
	# closed quote ends the command, whose rest this shell runs. Alt-* puts in all of several (cand_count), and closes each one's quote
	_mssh_complete_one=
	(( ${#_mssh_complete_words[@]} == 1 )) && [[ -z $_mssh_complete_unfinished && $_mssh_complete_after != *[![:blank:]]* ]] &&
		_mssh_complete_one=' '
	for _mssh_complete_item in ${_mssh_complete_words[@]+"${_mssh_complete_words[@]}"}; do
		if [[ $_mssh_complete_item == */ && $_mssh_complete_item != "$_mssh_complete_front" ]]; then
			ble/complete/cand/yield mssh "${_mssh_complete_item%/}" /
		else
			ble/complete/cand/yield mssh "$_mssh_complete_item" "$_mssh_complete_one"
		fi
	done
	# (where no name goes on, the word typed is the one there is, and stays as typed: with none, ble.sh tries again, in any order)
	(( ${#COMPREPLY[@]} )) || { _mssh_complete_kept=$COMPS; ble/complete/cand/yield mssh '' ''; }
	COMPREPLY=()
}

# (nothing below bash 4, macOS's /bin/bash 3.2: the glue needs mapfile, local -A and ${var,,}, and registers nothing there)
(( BASH_VERSINFO[0] >= 4 )) && complete -F _mssh_complete mssh mssh3 multissh multissh3 multiSSH3 2>/dev/null

# ---- grey suggestions, the Ctrl-R picker and the mssh line editor (SP2) ----

_mssh_complete_engine() {
	@ENGINE@ "$@"
}

_mssh_complete_is_mssh() {
	# whether $1 is an mssh command line: an mssh name, then a space. No "=" in front of the first "/": a setting that ends in one (A=/x/mssh) is none
	[[ $1 =~ ^[[:space:]]*([^[:space:]=]*/([^[:space:]]*/)?)?(mssh|mssh3|multissh|multissh3|multiSSH3)[[:space:]] ]]
}

_mssh_complete_fetch_lines() {
	# the last lines of this shell's history, for a subshell to call. No fc where there is none: on a history that had lines and has none (history -c,
	# HISTSIZE=0) bash 5.1's fc -l dies of SIGSEGV (RHEL 9; mended in 5.2)
	[[ -z $(builtin history 1 2>/dev/null) ]] || fc -ln -"${MSSH_COMPLETE_SHELL_HISTORY:-1000}" 2>/dev/null
}

_mssh_complete_request() {
	# print a request with flags $1 for the line $2 (before the cursor) $3 (after it), then the history tail. Call it only in a
	# subshell, as <( ) is: it turns history off (as the editor does for its own fc), which in the operator's shell would last. With
	# history on, fc in $( ) or <( ) takes the newest line for the command running it and leaves it out (TAB's fc runs in a pipeline's
	# group, where it gets that line with history on)
	local _mssh_complete_locale
	_mssh_complete_read_locale
	printf '%s\0' MSSHC1 bash "$BASH_VERSION" "$1 term=${TERM-} $_mssh_complete_locale" "$2" "$3" ''
	builtin set +o history
	_mssh_complete_fetch_lines
}

_mssh_complete_expand_prompt() {
	# PS1 expanded (_mssh_complete_prompt), run by the operator: its command substitutions are the shell's code
	_mssh_complete_ps1=${PS1@P}
}

_mssh_complete_trace_prompt() {
	# the same before bash 4.4, which has no @P: set -x writes PS4, which bash expands as it does PS1, in front of the command it
	# traces, its first character once for each level (a shell that traces already stops first: its own lines would stand in front).
	# None where the end of it is missing
	_mssh_complete_ps1=$(exec 2>/dev/null; set +x; PS4="+|${PS1-}|" BASH_XTRACEFD=1; set -x; :)
	[[ $_mssh_complete_ps1 == *'|:' ]] || _mssh_complete_ps1=
	_mssh_complete_ps1=${_mssh_complete_ps1#*'|'}
	_mssh_complete_ps1=${_mssh_complete_ps1%'|:'}
}

_mssh_complete_prompt() {
	# the prompt the picker and the editor redraw (bash clears the line before a bind -x command)
	_mssh_complete_ps1=
	if (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
		_mssh_complete_operator _mssh_complete_expand_prompt
	else
		_mssh_complete_operator _mssh_complete_trace_prompt
	fi
}

_mssh_complete_cut() {
	# READLINE_LINE before and after READLINE_POINT, which readline counts in bytes before bash 5
	(( _mssh_complete_bytes )) && local LC_ALL=C
	_mssh_complete_before=${READLINE_LINE:0:READLINE_POINT}
	_mssh_complete_after=${READLINE_LINE:READLINE_POINT}
}

_mssh_complete_set() {
	# READLINE_LINE=$1 with the cursor after its first $2 characters
	local _mssh_complete_head=${1:0:$2}
	READLINE_LINE=$1
	(( _mssh_complete_bytes )) && local LC_ALL=C
	READLINE_POINT=${#_mssh_complete_head}
}

_mssh_complete_apply() {
	# apply a pick or edit response ($1): the line, the cursor, and _mssh_complete_action / _keys. The line, which may hold line breaks, stands
	# between its cursor and the editor's K record, the last one, or the end
	local _mssh_complete_line=$1 _mssh_complete_cursor _mssh_complete_last=$'\nK (pass|abandon)\t[^\n]*$'
	_mssh_complete_action=
	_mssh_complete_keys=
	[[ $_mssh_complete_line == MSSHC1$'\n''L '*$'\n'E ]] || return 1
	_mssh_complete_line=${_mssh_complete_line#*'L '}
	_mssh_complete_line=${_mssh_complete_line%$'\n'E}
	if [[ $_mssh_complete_line =~ $_mssh_complete_last ]]; then
		_mssh_complete_action=${BASH_REMATCH[1]}
		_mssh_complete_line=${_mssh_complete_line%"${BASH_REMATCH[0]}"}
		_mssh_complete_keys=${BASH_REMATCH[0]#*$'\t'}
	fi
	_mssh_complete_cursor=${_mssh_complete_line%%$'\t'*}
	[[ $_mssh_complete_cursor =~ ^[0-9]+$ ]] || return 1
	_mssh_complete_set "${_mssh_complete_line#*$'\t'}" "$_mssh_complete_cursor"
}

_mssh_complete_start_script=@START@

_mssh_complete_started() {
	# the engine's picker or editor ("$@", its input on stdin) through START_SCRIPT, as zsh and fish run the picker:
	# MSSH_COMPLETE_START_TIMEOUT seconds (2) at most to take the terminal (its claim), then as long as the operator takes. Its
	# answer on stdout; 124 when it was too slow, 130 on Ctrl-C while it started. It replaces the shell that calls it (exec), the
	# subshell of _mssh_complete_start's command substitution, so that no bash is left waiting for it: one left waiting outlived
	# a bash 5.2 or 5.3 that TMOUT logged out with the menu open, and as it ended gave the terminal to that dead shell's process
	# group, so a shell above it (sudo -i) read end-of-file and ended too
	local _mssh_complete_limit=${MSSH_COMPLETE_START_TIMEOUT:-2}
	[[ $_mssh_complete_limit =~ ^([0-9]+|[0-9]+\.[0-9]*|\.[0-9]+)$ ]] || _mssh_complete_limit=2
	exec sh -c "$_mssh_complete_start_script" sh "$_mssh_complete_limit" @ENGINE@ "$@"
}

_mssh_complete_start() {
	# run "$@" (_mssh_complete_run_pick or _run_edit, which print the answer), between _mssh_complete_signals_off and _back:
	# sets _mssh_complete_resp to the answer and _mssh_complete_status to the exit status (_mssh_complete_started's). In a
	# command substitution, with no read in this shell: before bash 5.2 a read with a timeout (also the one a read on a pipe
	# takes from TMOUT) cancels the alarm of the line's TMOUT, and a menu or an editor left open stayed logged in
	_mssh_complete_resp=$("$@") && _mssh_complete_status=0 || _mssh_complete_status=$?
	return 0
}

_mssh_complete_signals_off() {
	# Ctrl-C makes no signal until _mssh_complete_signals_back: it is a key, which the picker and the editor read as theirs (a
	# Ctrl-C while they start is their first key), and readline after a TAB, as a key bound to nothing. A SIGINT while a binding
	# or a completion function works is what bash before 5.3 cannot take: ^C or nothing shown, the line kept, and Enter runs it
	# without its first letter (4.3 to 5.0 in a binding, 4.3 to 5.2 in a completion function); an INT trap set and put back in a
	# binding does the same to every later Ctrl-C on that line (4.3 to 5.0). So no trap and no signal. stty first and alone (the
	# mode read first took a process more): until it has run, a Ctrl-C is still a signal. Not under ble.sh, which reads Ctrl-C as
	# a key itself. stty in a command substitution, exec (one process start), on every bash: a plain foreground command of a
	# binding makes bash 4.2 to 5.1 save readline's mode after it and put it back after the next command that a signal ends
	# (Ctrl-C on a sleep, Ctrl-Z, a pipe's SIGPIPE), which left echo off and Enter as CR. Sets the caller's _mssh_complete_signals
	_mssh_complete_signals=
	[[ -z ${BLE_VERSION-} ]] || return 0
	_mssh_complete_signals=$(exec stty -isig 2>/dev/null) && _mssh_complete_signals=1 || _mssh_complete_signals=
	return 0
}

_mssh_complete_signals_back() {
	# ISIG on again after _mssh_complete_signals_off: readline's mode, which has it on whatever the terminal had before. In a
	# command substitution, as there
	[[ -z $_mssh_complete_signals ]] || : "$(exec stty isig 2>/dev/null)"
}

_mssh_complete_run_pick() {
	# the picker, for _mssh_complete_start, on _mssh_complete_pick's line; MSSH_COMPLETE_IDLE: it gives the terminal back after
	# TMOUT seconds without a key, as bash before 5.1 logs an idle shell out only once the binding is done
	MSSH_COMPLETE_IDLE=${TMOUT-} MSSH_COMPLETE_PROMPT=$_mssh_complete_ps1 _mssh_complete_started pick 2>/dev/null < <(
		_mssh_complete_request "pick=1 redraw=1" "$_mssh_complete_before" "$_mssh_complete_after")
}

_mssh_complete_pick() {
	# the picker for the mssh line in READLINE_LINE; fails when it is unavailable or too slow to start
	_mssh_complete_guard _mssh_complete_pick_now
}

_mssh_complete_pick_now() {
	local _mssh_complete_before _mssh_complete_after _mssh_complete_ps1 _mssh_complete_resp _mssh_complete_status
	local _mssh_complete_action _mssh_complete_keys _mssh_complete_signals
	_mssh_complete_signals_off
	_mssh_complete_cut
	_mssh_complete_prompt
	_mssh_complete_start _mssh_complete_run_pick
	_mssh_complete_signals_back
	(( _mssh_complete_status == 0 )) && _mssh_complete_apply "$_mssh_complete_resp"
	# cancelled (a Ctrl-C too, also one while it started): the line stays as it is
	(( _mssh_complete_status <= 1 ))
}

_mssh_complete_ctrl_r() {
	# Ctrl-R (a macro: the hook key of keymap $1, then "\C-x\C-y"): the picker on mssh lines, else
	# what Ctrl-R did before
	_mssh_complete_guard _mssh_complete_ctrl_r_key "$@"
}

_mssh_complete_ctrl_r_key() {
	# prefixed: the binding taken over runs inside
	local _mssh_complete_keymap=$1 _mssh_complete_binding
	bind -m "$_mssh_complete_keymap" '"\C-x\C-y": ""'
	_mssh_complete_is_mssh "$READLINE_LINE" && _mssh_complete_pick && return 0
	_mssh_complete_binding=_mssh_complete_previous_${_mssh_complete_keymap//-/_}
	_mssh_complete_binding=${!_mssh_complete_binding-}
	case $_mssh_complete_binding in
		x:*) _mssh_complete_operator eval "${_mssh_complete_binding#x:}" ;;
		?*)
			# put the previous binding back while it runs (a reverse search repeats with Ctrl-R
			# only when Ctrl-R is bound to it); the next prompt takes Ctrl-R back
			bind -m "$_mssh_complete_keymap" "$_mssh_complete_binding"
			bind -m "$_mssh_complete_keymap" '"\C-x\C-y": "\C-r"'
			_mssh_complete_unarmed="${_mssh_complete_unarmed-} $_mssh_complete_keymap"
			[[ ${PROMPT_COMMAND-} == *'${_mssh_complete_at_next-};'* ]] || PROMPT_COMMAND='${_mssh_complete_at_next-};'"${PROMPT_COMMAND-}"
			;;
	esac
	return 0
}

# the glue's entries in PROMPT_COMMAND name their functions through variables that are not exported: a shell started from this one
# inherits an exported PROMPT_COMMAND but no function, and an entry is nothing there
_mssh_complete_at_next=_mssh_complete_rearm

_mssh_complete_rearm() {
	# PROMPT_COMMAND, once after a Ctrl-R fallback: Ctrl-R opens the picker again
	_mssh_complete_guard _mssh_complete_rearm_now "$?"
}

_mssh_complete_rearm_now() {
	local _mssh_complete_status=$1 _mssh_complete_keymap
	local -a _mssh_complete_fields=()
	_mssh_complete_split "${_mssh_complete_unarmed-}" ' '
	for _mssh_complete_keymap in "${_mssh_complete_fields[@]}"; do
		[[ -n $_mssh_complete_keymap ]] && _mssh_complete_arm "$_mssh_complete_keymap"
	done
	_mssh_complete_unarmed=
	PROMPT_COMMAND=${PROMPT_COMMAND//'${_mssh_complete_at_next-};'/}
	return $_mssh_complete_status
}

_mssh_complete_arm() {
	# bind Ctrl-R in readline keymap $1 to its hook key, then "\C-x\C-y"; each keymap has its own
	# hook key: before bash 5.1 one table holds the bind -x commands of all keymaps
	if [[ $1 == emacs ]]; then
		bind -m emacs '"\C-r": "\C-x\C-o\C-x\C-y"' 2>/dev/null
	else
		bind -m vi-insert '"\C-r": "\C-x\C-q\C-x\C-y"' 2>/dev/null
	fi
}

_mssh_complete_previous() {
	# prints the Ctrl-R binding of readline keymap $1, as a bind argument or x:<shell command> (bind -x);
	# fails when it is unbound or cannot be told (bind -x before bash 4.3). Call it in $( ): bash sets $! to the PID of the <( )
	# below, and a here string in its place needs a temporary directory that takes a write (a full disk, a quota)
	# mapfile, no read: this runs at the first prompt, where a read on a pipe takes TMOUT for its timeout and, before bash 5.2,
	# cancels the alarm of that line: a login left at its first prompt stayed logged in
	# (macros, shell commands, functions, in this order: before bash 5.1 bind -X lists a macro too, whose text then ran as a command)
	local _mssh_complete_line _mssh_complete_kind
	local -a _mssh_complete_bound=()
	for _mssh_complete_kind in -s -X -p; do
		mapfile -t _mssh_complete_bound < <(bind -m "$1" "$_mssh_complete_kind" 2>/dev/null || :)
		for _mssh_complete_line in ${_mssh_complete_bound[@]+"${_mssh_complete_bound[@]}"}; do
			if [[ $_mssh_complete_kind != -X ]]; then
				[[ $_mssh_complete_line == '"\C-r": '* ]] || continue
				printf %s "$_mssh_complete_line"
				return 0
			fi
			# bind -X prints '"\C-r": "command"', from bash 5.3 on '"\C-r" "command"'
			[[ $_mssh_complete_line == '"\C-r": "'*'"' || $_mssh_complete_line == '"\C-r" "'*'"' ]] || continue
			_mssh_complete_line=${_mssh_complete_line#'"\C-r"'}
			_mssh_complete_line=${_mssh_complete_line#:}
			_mssh_complete_line=${_mssh_complete_line#' "'}
			_mssh_complete_line=${_mssh_complete_line%'"'}
			_mssh_complete_line=${_mssh_complete_line//'\"'/'"'}
			# (in an assignment of its own: bash 4.2 keeps the quotes of a replacement that stands in double quotes)
			_mssh_complete_line=${_mssh_complete_line//'\\'/'\'}
			printf 'x:%s' "$_mssh_complete_line"
			return 0
		done
	done
	return 1
}

_mssh_complete_run_edit() {
	# the editor, for _mssh_complete_start, on _mssh_complete_space's line, told the locale bash runs in, whether readline ignores the case and how
	# long its TAB may ask a remote host, as TAB is (MSSH_COMPLETE_IDLE: as for the picker). An engine before 6.49 fails on --claim: the space is
	# then a space
	local _mssh_complete_locale _mssh_complete_ignoring=0 _mssh_complete_dots=1 _mssh_complete_set=$(bind -v 2>/dev/null)
	_mssh_complete_read_locale
	[[ $_mssh_complete_set == *'completion-ignore-case on'* ]] && _mssh_complete_ignoring=1
	[[ $_mssh_complete_set == *'match-hidden-files off'* ]] && _mssh_complete_dots=0
	MSSH_COMPLETE_IDLE=${TMOUT-} MSSH_COMPLETE_PROMPT=$_mssh_complete_ps1 _mssh_complete_started edit --claim --flags "$_mssh_complete_locale icase=$_mssh_complete_ignoring dots=$_mssh_complete_dots ask=${MSSH_COMPLETE_REMOTE_TIMEOUT-}" -- "$READLINE_LINE " 2>/dev/null < <(
		builtin set +o history
		_mssh_complete_fetch_lines)
}

_mssh_complete_space() {
	# space ("\C-x\C-t\C-x\C-y"): after an mssh name alone, the mssh line editor; else a space
	_mssh_complete_guard _mssh_complete_space_key "$@"
}

_mssh_complete_space_key() {
	# prefixed: the prompt's expansions run inside (_mssh_complete_prompt)
	local _mssh_complete_ps1 _mssh_complete_action _mssh_complete_keys _mssh_complete_signals
	local _mssh_complete_before _mssh_complete_after _mssh_complete_resp _mssh_complete_status
	bind -m emacs '"\C-x\C-y": ""'
	case $READLINE_LINE in
		mssh|mssh3|multissh|multissh3|multiSSH3)
			if (( READLINE_POINT == ${#READLINE_LINE} )); then
				# (a Ctrl-C while the editor starts is its first key: the line and ^C stay on screen, as for one in it)
				_mssh_complete_signals_off
				_mssh_complete_prompt
				_mssh_complete_start _mssh_complete_run_edit
				_mssh_complete_signals_back
				if (( _mssh_complete_status == 0 )) && _mssh_complete_apply "$_mssh_complete_resp"; then
					case $_mssh_complete_action in
						# the editor left the line and ^C on screen: readline draws a fresh prompt below
						abandon) READLINE_LINE= READLINE_POINT=0 ;;
						pass) bind -m emacs "\"\\C-x\\C-y\": \"$_mssh_complete_keys\"" ;;
					esac
					return 0
				fi
			fi
			;;
	esac
	if [[ $_mssh_complete_space_previous == magic-space ]]; then
		bind -m emacs '"\C-x\C-y": magic-space'
		return 0
	fi
	_mssh_complete_cut
	READLINE_LINE="$_mssh_complete_before $_mssh_complete_after"
	(( READLINE_POINT += 1 ))
}

# a shell of 6.38 put _mssh_complete_heal; in PROMPT_COMMAND, and older glue _mssh_complete_rearm; or _mssh_complete_keys; as they stand: an
# exported one reaches this shell (a tmux pane), where they come out (this glue has no heal, and its own entries are written otherwise)
[[ ${PROMPT_COMMAND-} == *_mssh_complete_heal\;* ]] && PROMPT_COMMAND=${PROMPT_COMMAND//_mssh_complete_heal;/}
[[ ${PROMPT_COMMAND-} == *_mssh_complete_rearm\;* ]] && PROMPT_COMMAND=${PROMPT_COMMAND//_mssh_complete_rearm;/}
[[ ${PROMPT_COMMAND-} == *_mssh_complete_keys\;* ]] && PROMPT_COMMAND=${PROMPT_COMMAND//_mssh_complete_keys;/}

if [[ -n ${BLE_VERSION-} ]]; then
	_mssh_complete_bytes=0

	_mssh_complete_ble_call() {
		# run a binding the way ble-bind -P printed it: -m KEYMAP -f|-x|-c KEY COMMAND
		case $3 in
			-f) builtin eval -- "ble/widget/$5" ;;
			-x) ble/widget/.EDIT_COMMAND "$5" ;;
			-c) ble/widget/.SHELL_COMMAND "$5" ;;
		esac
	}

	function ble/widget/mssh-complete/ctrl-r {
		# Ctrl-R: the picker on mssh lines, else the widget Ctrl-R had
		_mssh_complete_guard _mssh_complete_ble_ctrl_r
	}

	_mssh_complete_ble_ctrl_r() {
		if _mssh_complete_is_mssh "$_ble_edit_str" && ble/widget/.EDIT_COMMAND _mssh_complete_pick; then
			return 0
		fi
		# prefixed: the widget taken over runs inside
		local _mssh_complete_binding=_mssh_complete_previous_$_ble_decode_keymap
		[[ -n ${!_mssh_complete_binding-} ]] && _mssh_complete_operator builtin eval -- "_mssh_complete_ble_call ${!_mssh_complete_binding}"
		return 0
	}

	_mssh_complete_ble_bind() {
		# take Ctrl-R in ble.sh keymap $1 when its binding is a widget or a command. The <( ) in $( ): see _mssh_complete_previous.
		# The key is the fourth word: a command bound with -x or -c is printed quoted after it, and may
		# hold " -f C-r " itself. The keymap is printed quoted ('emacs'), or not by other versions
		local _mssh_complete_line
		_mssh_complete_line=$(
			mapfile -t _mssh_complete_bound < <(ble-bind -m "$1" -P 2>/dev/null || :)
			for _mssh_complete_line in ${_mssh_complete_bound[@]+"${_mssh_complete_bound[@]}"}; do
				if [[ $_mssh_complete_line == "ble-bind -m '$1' -"[fxc]" C-r "* || $_mssh_complete_line == "ble-bind -m $1 -"[fxc]" C-r "* ]]; then
					printf %s "$_mssh_complete_line"
					break
				fi
			done
		)
		[[ -n $_mssh_complete_line && $_mssh_complete_line != *mssh-complete/ctrl-r* ]] || return 0
		printf -v "_mssh_complete_previous_$1" '%s' "${_mssh_complete_line#ble-bind }"
		ble-bind -m "$1" -f C-r mssh-complete/ctrl-r
	}
	blehook/eval-after-load keymap_emacs '_mssh_complete_guard _mssh_complete_ble_bind emacs'
	blehook/eval-after-load keymap_vi '_mssh_complete_guard _mssh_complete_ble_bind vi_imap'

	_mssh_complete_ble_query() {
		# ask the engine ($@: _mssh_complete_request's), its answer into _mssh_complete_answer: 0 answered, 148 typing interrupted, 142
		# past the limit, 1 no whole answer. In a subshell, so nothing of the question stays here: no descriptor, no job, and the
		# operator's $! as it was; and through pipes, so nothing of it (the typed line, the history) is written to a disk
		local ret _mssh_complete_until _mssh_complete_limit=${MSSH_COMPLETE_GHOST_TIMEOUT:-300}
		[[ $_mssh_complete_limit =~ ^[0-9]+$ ]] || _mssh_complete_limit=300
		ble/util/clock
		_mssh_complete_until=$((ret + 10#$_mssh_complete_limit))
		# (exec: the signal that stops a question, _mssh_complete_ble_wait's, then reaches the engine)
		_mssh_complete_answer=$(_mssh_complete_ble_wait 3< <(exec @ENGINE@ query 2>/dev/null < <(_mssh_complete_request "$@"))) || return
		[[ $_mssh_complete_answer == MSSHC1$'\n'* ]]
	}

	_mssh_complete_ble_wait() {
		# print the engine's answer, from descriptor 3, up to its last line E: 0, or 148, 142 or 1 as above, with the engine stopped.
		# Until there is something to read, it looks for a key and at the clock every 5 ms (a question took 49 ms so on bash 4.2, 51
		# at 10 ms and 56 at 20). It only looks: a read with so short a limit loses the byte it read when its alarm comes with the
		# answer, on bash 5.2 too. The engine writes its answer in one go, so the second a line gets is for one that stops in the middle
		local ret _mssh_complete_line _mssh_complete_status=1
		until builtin read -t 0 -u 3; do
			ble/decode/has-input && { _mssh_complete_status=148; break; }
			ble/util/clock
			((ret < _mssh_complete_until)) || { _mssh_complete_status=142; break; }
			ble/util/msleep 5
		done
		if ((_mssh_complete_status == 1)); then
			while IFS= builtin read -r -t 1 -u 3 _mssh_complete_line; do
				printf '%s\n' "$_mssh_complete_line"
				[[ $_mssh_complete_line == E ]] && return 0
			done
		fi
		builtin kill "$!" 2>/dev/null
		return "$_mssh_complete_status"
	}

	_mssh_complete_hides() {
		# whether ble.sh must not draw line $1 in grey: it names mssh and holds a word written like one of mssh's password options (the
		# engine's password_like, which says what the two patterns read), or a web address with a password (render_glue)
		local _mssh_complete_name=@MSSH_NAME@ _mssh_complete_word=@PASSWORD_WORD@
		[[ $1 =~ $_mssh_complete_name && $1 =~ $_mssh_complete_word ]]
	}

	_mssh_complete_ble_source() {
		# define ble.sh's mssh suggestion source, and list it first
		declare -F ble/complete/auto-complete/enter >/dev/null 2>&1 || return 0
		function ble/complete/auto-complete/source:mssh {
			# grey text for mssh lines: 0 ends ble.sh's sources (the engine's text is drawn), 1 lets the next source try, 148 when
			# typing interrupted the query
			_mssh_complete_guard _mssh_complete_ble_ghost
		}
		_mssh_complete_ble_ghost() {
			((_ble_edit_ind == ${#_ble_edit_str})) || return 1
			_mssh_complete_is_mssh "$_ble_edit_str" || return 1
			local _mssh_complete_answer _mssh_complete_text _mssh_complete_own=1
			_mssh_complete_ble_query 'ghost=1 ble=1 nul=0' "$_ble_edit_str" '' || return $(($? == 148 ? 148 : 1))
			[[ $_mssh_complete_answer == *$'\nG '* ]] || return 1
			_mssh_complete_text=${_mssh_complete_answer#*$'\nG '*$'\t'}
			_mssh_complete_text=${_mssh_complete_text%%$'\n'*}
			# no text: the shell's history holds a line that starts so and is not drawn, and nor is TAB's first candidate for this typed text
			# (_mssh_complete_ble_enter)
			[[ -n $_mssh_complete_text ]] || { _mssh_complete_held=$_ble_edit_str; return 1; }
			ble/complete/auto-complete/enter h 0 "$_mssh_complete_text" '' "$_ble_edit_str$_mssh_complete_text"
		}
		_mssh_complete_ble_enter() {
			# around ble.sh's auto-complete/enter, by which every source draws what it found (ADVICE_WORDS: enter, the type, h for a line
			# of a history, where the word starts, the grey text, the candidate, the whole line): a line _mssh_complete_hides names is
			# not drawn, whichever source found it (ble.sh's own, atuin's), but for mssh's own text (_mssh_complete_own). It ends ble.sh's
			# sources (0): the next would draw TAB's first candidate, which can be the hidden line's command with another program's password
			# in it, or a command's name, kept for the next keys over a line of the history. mssh's own text comes in its place where another
			# source was put ahead of mssh's later (atuin's). Nor is that candidate drawn (1: the next source is asked) for a text of which the
			# engine said that a hidden line starts so (_mssh_complete_held): ble.sh's history source does not find the line where one of the two
			# has a blank in front, where it is a later line of an entry, or where that source is off or listed last
			if [[ ${ADVICE_WORDS[1]-} != h && ${_mssh_complete_held-} == "$_ble_edit_str" ]]; then
				ADVICE_EXIT=1
			elif [[ ${ADVICE_WORDS[1]-} == h && ! ${_mssh_complete_own-} ]] && _mssh_complete_guard _mssh_complete_hides "${ADVICE_WORDS[5]-}"; then
				ADVICE_EXIT=0
				[[ ${_ble_complete_auto_source[0]-} == mssh ]] || _mssh_complete_guard _mssh_complete_ble_ghost || ADVICE_EXIT=$(($? == 148 ? 148 : 0))
			else
				ble/function#advice/do
			fi
		}
		ble/function#advice around ble/complete/auto-complete/enter _mssh_complete_ble_enter
		# (first, also where the operator's list names it later: ble.sh's syntax source ahead of it would draw before the engine is asked)
		local _mssh_complete_sources=" ${_ble_complete_auto_source[*]-} "
		_ble_complete_auto_source=(mssh ${_mssh_complete_sources// mssh / })
	}
	blehook/eval-after-load complete '_mssh_complete_guard _mssh_complete_ble_source'

	_mssh_complete_warn_ranges=()
	_mssh_complete_warn_key=
	_mssh_complete_warn_delays=()

	_mssh_complete_ble_warn_watch() {
		# the finished words of the line ($1) changed: ask for warnings when ble.sh is idle
		local _mssh_complete_line_before=${1::_ble_edit_ind} _mssh_complete_line_after=${1:_ble_edit_ind} _mssh_complete_key
		# the line without the word at the cursor, which is still being typed
		_mssh_complete_key=${_mssh_complete_line_before%"${_mssh_complete_line_before##*[[:space:]]}"}$'\1'${_mssh_complete_line_after#"${_mssh_complete_line_after%%[[:space:]]*}"}
		[[ $_mssh_complete_key == "$_mssh_complete_warn_key" ]] && return 0
		_mssh_complete_warn_key=$_mssh_complete_key
		# while the prober works, ask again 0.3, 1 and 3 seconds after this answer
		_mssh_complete_warn_delays=(300 700 2000)
		ble/util/idle.cancel _mssh_complete_ble_warn_ask
		ble/util/idle.push _mssh_complete_ble_warn_ask
	}

	_mssh_complete_ble_warn_ask() {
		# idle task: ask the engine about the line, mark the words and show the reason line
		_mssh_complete_guard _mssh_complete_ble_warn_asked
	}

	_mssh_complete_ble_warn_asked() {
		local _mssh_complete_answer _mssh_complete_line _mssh_complete_reason= _mssh_complete_pending=0 _mssh_complete_sync_status _mssh_complete_start
		local -a _mssh_complete_ranges=() _mssh_complete_starts=() _mssh_complete_lines=() _mssh_complete_fields=()
		if _mssh_complete_is_mssh "$_ble_edit_str"; then
			_mssh_complete_ble_query 'diag=1 nul=0' "${_ble_edit_str::_ble_edit_ind}" "${_ble_edit_str:_ble_edit_ind}"
			_mssh_complete_sync_status=$?
			if ((_mssh_complete_sync_status == 148)); then
				# typing interrupted: ask again at the next redraw
				_mssh_complete_warn_key=
				return 0
			fi
			if ((_mssh_complete_sync_status != 0)); then
				# no answer within the limit (a busy machine): ask again after the next of the delays, which run out
				if ((${#_mssh_complete_warn_delays[@]})); then
					ble/util/idle.push --sleep "${_mssh_complete_warn_delays[0]}" _mssh_complete_ble_warn_ask
					_mssh_complete_warn_delays=("${_mssh_complete_warn_delays[@]:1}")
				fi
				return 0
			fi
			_mssh_complete_split "$_mssh_complete_answer" $'\n'
			_mssh_complete_lines=("${_mssh_complete_fields[@]}")
			for _mssh_complete_line in "${_mssh_complete_lines[@]}"; do
				case $_mssh_complete_line in
					'W '*)
						_mssh_complete_split "${_mssh_complete_line:2}"
						# one mark per start, in order
						_mssh_complete_starts[_mssh_complete_fields[0]]=${_mssh_complete_fields[1]} ;;
					'R '*) _mssh_complete_reason=${_mssh_complete_line:2} ;;
					'D '*) [[ " ${_mssh_complete_line:2} " == *' pending '* ]] && _mssh_complete_pending=1 ;;
				esac
			done
			for _mssh_complete_start in "${!_mssh_complete_starts[@]}"; do
				_mssh_complete_ranges+=("$_mssh_complete_start" "${_mssh_complete_starts[_mssh_complete_start]}")
			done
		fi
		_mssh_complete_warn_ranges=(${_mssh_complete_ranges[@]+"${_mssh_complete_ranges[@]}"})
		ble/textarea#invalidate
		_mssh_complete_ble_warn_info "$_mssh_complete_reason"
		if ((_mssh_complete_pending && ${#_mssh_complete_warn_delays[@]})); then
			ble/util/idle.push --sleep "${_mssh_complete_warn_delays[0]}" _mssh_complete_ble_warn_ask
			_mssh_complete_warn_delays=("${_mssh_complete_warn_delays[@]:1}")
		fi
	}

	_mssh_complete_ble_warn_info() {
		# the reason line under the prompt, kept as ble.sh's default info and drawn now (as
		# ble/edit/info/immediate-show does), the cursor left where it was
		local ret _mssh_complete_position
		ble/edit/info/set-default text "$1"
		[[ $_ble_edit_info_scene == default ]] && ble/edit/info/.rendering-enabled || return 0
		ble/canvas/panel/save-position
		_mssh_complete_position=$ret
		ble/edit/info#panel::render "$_ble_edit_info_panel"
		ble/canvas/panel/load-position "$_mssh_complete_position"
		ble/util/buffer.flush
	}

	_mssh_complete_ble_warn_reset() {
		# a new prompt: no warnings left from the last line
		_mssh_complete_warn_ranges=()
		_mssh_complete_warn_key=
		ble/util/idle.cancel _mssh_complete_ble_warn_ask
		ble/edit/info/set-default text ''
	}

	_mssh_complete_ble_warnings() {
		# warnings for mssh lines: an mssh highlight layer marks the words, ble.sh's info line says why
		declare -F ble/highlight/layer:{selection}/declare ble/util/idle.push ble/util/idle.cancel \
			ble/edit/info/set-default ble/edit/info/.rendering-enabled ble/edit/info#panel::render \
			ble/canvas/panel/save-position ble/canvas/panel/load-position ble/util/buffer.flush \
			ble/array#insert-before ble/textarea#invalidate >/dev/null 2>&1 || return 0
		if [[ -n ${NO_COLOR-} ]]; then
			ble/color/defface mssh_warning underline
		else
			ble/color/defface mssh_warning underline,fg=red
		fi
		ble/highlight/layer:{selection}/declare mssh
		function ble/highlight/layer:mssh/update {
			_mssh_complete_guard _mssh_complete_ble_warn_watch "$1"
			local -a sel=(${_mssh_complete_warn_ranges[@]+"${_mssh_complete_warn_ranges[@]}"}) gflags=()
			local ret _mssh_complete_index
			ble/color/face2g mssh_warning
			for ((_mssh_complete_index = 0; _mssh_complete_index < ${#sel[@]} / 2; _mssh_complete_index++)); do
				gflags[_mssh_complete_index]=$ret
			done
			ble/highlight/layer:{selection}/update mssh "$@"
		}
		function ble/highlight/layer:mssh/getg {
			ble/highlight/layer:{selection}/getg mssh "$@"
		}
		local _mssh_complete_listed
		printf -v _mssh_complete_listed ' %s ' ${_ble_highlight_layer_list[@]+"${_ble_highlight_layer_list[@]}"}
		[[ $_mssh_complete_listed == *' mssh '* ]] || ble/array#insert-before _ble_highlight_layer_list region mssh
		blehook PRECMD+=_mssh_complete_ble_warn_reset
	}
	_mssh_complete_ble_warnings
elif [[ $- == *i* ]] && (( BASH_VERSINFO[0] >= 4 )); then
	# readline counts READLINE_POINT in bytes before bash 5
	_mssh_complete_bytes=0
	(( BASH_VERSINFO[0] < 5 )) && _mssh_complete_bytes=1

	_mssh_complete_keys() {
		# PROMPT_COMMAND, once, at the first prompt: take the keys. Not while the rc file loads: there
		# stderr is often /dev/null, and readline starting then would lose its terminal setup
		_mssh_complete_guard _mssh_complete_take_keys "$?"
	}

	_mssh_complete_take_keys() {
		local _mssh_complete_keys_status=$1 _mssh_complete_keymap _mssh_complete_line _mssh_complete_binding _mssh_complete_found
		PROMPT_COMMAND=${PROMPT_COMMAND//'${_mssh_complete_at_first-};'/}
		[[ -o emacs || -o vi ]] || return $_mssh_complete_keys_status
		for _mssh_complete_keymap in emacs vi-insert; do
			# take Ctrl-R only when its binding can be called back (and is not already ours)
			if _mssh_complete_found=$(_mssh_complete_previous "$_mssh_complete_keymap") && [[ $_mssh_complete_found != *'\C-x\C-y"' ]]; then
				printf -v "_mssh_complete_previous_${_mssh_complete_keymap//-/_}" '%s' "$_mssh_complete_found"
				# a Ctrl-R bound with bind -x (fzf, atuin) is unbound first: when a bind replaces a bind -x
				# key, bash 5.1 drops the command of another bind -x key (our hook key, or the operator's)
				[[ $_mssh_complete_found == x:* ]] && bind -m "$_mssh_complete_keymap" -r '\C-r'
				# "$_" last: bash sets $_ to a command's last argument, so it keeps the operator's $_
				if [[ $_mssh_complete_keymap == emacs ]]; then
					bind -m emacs -x '"\C-x\C-o": _mssh_complete_ctrl_r emacs "$_"'
				else
					bind -m vi-insert -x '"\C-x\C-q": _mssh_complete_ctrl_r vi-insert "$_"'
				fi
				_mssh_complete_arm "$_mssh_complete_keymap"
			fi
		done
		# the mssh line editor, entered with a space after an mssh name; only over a plain space key and
		# from bash 4.4 on (bash 4.2 redraws a wrapped line wrongly after every bind -x command)
		if [[ ${MSSH_COMPLETE_EDITOR-} == 1 ]] && (( BASH_VERSINFO[0] > 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] >= 4) )); then
			# what space does, read without grep: the operator's grep alias or function (colours, line
			# numbers) or GREP_OPTIONS would change what it prints. In $( ), as _mssh_complete_previous
			_mssh_complete_binding=$(
				mapfile -t _mssh_complete_bound < <(bind -m emacs -p 2>/dev/null || :)
				for _mssh_complete_line in ${_mssh_complete_bound[@]+"${_mssh_complete_bound[@]}"}; do
					[[ $_mssh_complete_line == '" ": '* ]] && printf %s "${_mssh_complete_line#'" ": '}"
				done
				:
			)
			# space is ours already when the rc file is sourced again: keep the binding it had before
			if [[ -z $_mssh_complete_binding && $(bind -m emacs -s 2>/dev/null) == *'" ": "\C-x\C-t\C-x\C-y"'* ]]; then
				_mssh_complete_binding=${_mssh_complete_space_previous:-self-insert}
			fi
			_mssh_complete_space_previous=$_mssh_complete_binding
			case $_mssh_complete_space_previous in
				self-insert|magic-space)
					bind -m emacs -x '"\C-x\C-t": _mssh_complete_space "$_"'
					bind -m emacs '" ": "\C-x\C-t\C-x\C-y"'
					;;
			esac
		fi
		return $_mssh_complete_keys_status
	}
	_mssh_complete_at_first=_mssh_complete_keys
	[[ ${PROMPT_COMMAND-} == *'${_mssh_complete_at_first-};'* ]] || PROMPT_COMMAND='${_mssh_complete_at_first-};'"${PROMPT_COMMAND-}"
fi
'''

ZSH_GLUE = r'''# MSSH_COMPLETE_GLUE @VERSION@ zsh: autocomplete for mssh (multiSSH3), protocol MSSHC1
# Generated by `mssh --completion zsh`. Sourcing it only defines a function and registers it.

_mssh() {
	# without the modules that read the engine's answer: what zsh offers for a command it has no
	# completion for (see the end). An if, not `|| { ...; return }`: ignore_braces and ignore_close_braces
	# read a } after a command on the same line as its argument, and the whole file would not parse
	if ! zmodload zsh/zselect zsh/system zsh/datetime 2>/dev/null; then
		_default "$@"
		return
	fi
	# the options the completion system runs completion functions in, the operator's own among them.
	# Every variable is prefixed: a command's completion function runs below (_normal), and sees and sets
	# the variables of the functions that call it
	local -A _mssh_complete_compsys_options
	_mssh_complete_compsys_options=("${(@kv)options}")
	emulate -L zsh
	# (zsh makes them exported where all_export was on as the completion started, and whatever sets one then puts it into the environment: what they
	# hold of the line typed is none for the programs that a command's completion starts)
	typeset -g +x PREFIX IPREFIX SUFFIX ISUFFIX QIPREFIX QISUFFIX
	# (with the completer _oldlist a later TAB leaves the quotes of the word: _mssh_complete_anew)
	compprefuncs+=(_mssh_complete_anew)
	# (in another command's double quotes that hold a $VAR or a backtick, zsh keeps no quote for those (all_quotes then ends in a \,
	# behind the inner command's) and at an insert writes the word again without them. Where the word also has a quote of the inner
	# command's, nothing is offered: with no match the line stays)
	[[ $compstate[all_quotes] == *?\\ && $QIPREFIX$words$QISUFFIX == *[\$\`]* && $QIPREFIX$words$QISUFFIX == *[\'\"]* ]] && return 0
	# (in a quote inside another command's quotes, with text of the word behind the cursor, zsh writes the line wrongly at an insert:
	# nothing is offered, so the line stays. Another command's quotes alone, \" in all_quotes, complete right there)
	[[ $compstate[all_quotes] == *[\'\"]*[\'\"]* && -n $SUFFIX ]] && return 0
	local _mssh_complete_before _mssh_complete_after _mssh_complete_flags _mssh_complete_resp _mssh_complete_chunk _mssh_complete_locale _mssh_complete_first=
	local _mssh_complete_line _mssh_complete_item _mssh_complete_name _mssh_complete_qfd _mssh_complete_kind _mssh_complete_rest _mssh_complete_read _mssh_complete_value _mssh_complete_inq
	local -F _mssh_complete_end
	local -i _mssh_complete_remaining _mssh_complete_files=0 _mssh_complete_nodefault=0 _mssh_complete_delegating=0 _mssh_complete_qcommand=0 _mssh_complete_inquote=0
	local -i _mssh_complete_dcword _mssh_complete_offset _mssh_complete_matches=$compstate[nmatches] _mssh_complete_remoting=0
	# (1 where the directories of the word at the cursor are the remote host's: a word of a remote command, or a copy's path there)
	local -i _mssh_complete_theirs=0 _mssh_complete_once=0
	local -a _mssh_complete_fields _mssh_complete_texts _mssh_complete_listed _mssh_complete_textopts _mssh_complete_dq_parts _mssh_complete_split
	# a double-quoted word holding an expansion: zsh keeps no quote for it (compstate[quote] empty, PREFIX the whole text with
	# its spaces backslashed), and what goes in replaces the word from its opening quote. The word is read from the line as
	# typed: the quote goes in IPREFIX, so it stays there, and every word goes in as in an open quote
	# (_mssh_complete_open, _mssh_complete_dq); with the cursor inside the word nothing is offered, or the quote would go
	# (after the = of an option too: mssh --file="$PWD/zz, the option its own part of the line)
	# (inside backticks zsh gives the backtick as the open quote, also for a word of no quote of its own: it is the command's, not the word's)
	local _mssh_complete_open=${compstate[quote]:#\`} _mssh_complete_lead= _mssh_complete_word=$words[CURRENT]
	local -i _mssh_complete_dq=0 _mssh_complete_dq_ipre=0 _mssh_complete_ticked=0 _mssh_complete_qkept=0
	# (1 where the engine says plain, and in an mssh that is the remote command of such a line: _mssh_complete_compadd)
	local -i _mssh_complete_plainly=${_mssh_complete_plainly:-0}
	local _mssh_complete_tilde= _mssh_complete_split_typed= _mssh_complete_typed_last=
	# (the text typed of the word as its quote and the backticks read it: each of mssh's own words starts with it. _mssh_complete_rests: what
	# each has behind it. _mssh_complete_stem: that text as it stands on the line, in front of each. _mssh_complete_led: 1 for each word that
	# a match of the command's stands for: the same name, or the directory it lies in. _mssh_complete_beside: not 0 while the command's calls go in
	# without the anchored parts of their matchers, also those of an mssh that is the remote command: _mssh_complete_compadd)
	local _mssh_complete_asked_read _mssh_complete_stem _mssh_complete_anew=
	(( ${+_mssh_complete_beside} )) || local -i _mssh_complete_beside=0 _mssh_complete_parted=0
	local -a _mssh_complete_rests _mssh_complete_led _mssh_complete_lefts
	local -i _mssh_complete_alone _mssh_complete_deep=0
	local _mssh_complete_dq_quote= _mssh_complete_dq_typed=
	# (a quote the command opened in the word at the cursor, in a double-quoted command holding an expansion: ' or ", _mssh_complete_in_word)
	local _mssh_complete_inner=
	# (a word of a quoted command that the command's completion splits itself, or that holds an escaped blank: 1 after the first pass, 2
	# in the second, which hands it to compset -q. See below, after _mssh_complete_in_word names)
	local -i _mssh_complete_resplit=0
	# (the word at the cursor in the spelling the second pass gives zsh, when it may take it: _mssh_complete_in_word)
	local _mssh_complete_pass2=
	# (inside backticks a line is read once more than in $( ): see _mssh_complete_tick)
	_mssh_complete_tick_open "${BUFFER[1,CURSOR]}" && _mssh_complete_ticked=1
	local _mssh_complete_was_ipre=$IPREFIX _mssh_complete_was_pre=$PREFIX
	# (a quote at the = of an option, --format="pid, or of a plain name, dd if="zz, make VAR="x)
	_mssh_complete_name=${_mssh_complete_word%%=*}
	if [[ $_mssh_complete_word == *=\"* && ( $_mssh_complete_name == -* || $_mssh_complete_name == [[:alpha:]_]* && $_mssh_complete_name != *[^[:alnum:]_]* ) ]]; then
		_mssh_complete_lead=$_mssh_complete_name=
		_mssh_complete_word=${_mssh_complete_word#*=}
	fi
	if [[ -z $_mssh_complete_open && $_mssh_complete_word == \"* && ${${_mssh_complete_word//\\?/}//[^\"]/} == \" ]]; then
		[[ -z $SUFFIX ]] || return 0
		_mssh_complete_dq=1
		_mssh_complete_open=\"
		IPREFIX=$_mssh_complete_lead\"
		PREFIX=${_mssh_complete_word#\"}
		_mssh_complete_textopts=(-Q -S '" ')
	else
		_mssh_complete_textopts=(-Q)
		_mssh_complete_lead=
	fi
	# (zsh 5.0.2 keeps the backslash of a \! typed in a double quote it keeps in PREFIX, where 5.5.1 and later read it as ! with bang_hist
	# on, as the line runs it: read so here, the glue meets what it meets there, and the engine finds the history names typed with it)
	(( ! _mssh_complete_dq )) && [[ $_mssh_complete_open == \" && $_mssh_complete_compsys_options[banghist] == on && $ZSH_VERSION == (4.*|5.0.*) ]] &&
		PREFIX=${PREFIX//\\\!/\!}
	# (inside $( ) with bang_hist on, a ! that goes in a double quote goes in outside it: _mssh_complete_banged. Not when the text typed
	# holds one: zsh writes such a word again from its quote on, as it reads it)
	local -i _mssh_complete_bang=0
	[[ $_mssh_complete_compsys_options[banghist] == on && $PREFIX != *\!* ]] && _mssh_complete_paren_open "${BUFFER[1,CURSOR]}" && _mssh_complete_bang=1
	# (a word typed so, its ! outside the double quote, "zz"\!"x, as a TAB before wrote it: zsh reads it zz!x, and wrote it again from its
	# quote on as zz\!x, whose backslash stays inside $( ). Its names are written so too, and zsh matches them with PREFIX as typed
	# (_mssh_complete_compadd). Not in a quoted command, nor in a word holding a /)
	local _mssh_complete_bang_typed=
	if (( ! _mssh_complete_bang && ! _mssh_complete_dq )) && [[ $_mssh_complete_compsys_options[banghist] == on && $_mssh_complete_open == \" &&
		-z $SUFFIX && $_mssh_complete_word == \"*\"\\\!\"* && $_mssh_complete_word != */* ]] && _mssh_complete_paren_open "${BUFFER[1,CURSOR]}"; then
		_mssh_complete_bang=1
		_mssh_complete_bang_typed=${_mssh_complete_word#\"}
	fi
	_mssh_complete_before="${(j: :)words[1,CURRENT-1]} $_mssh_complete_lead${_mssh_complete_open}$PREFIX"
	# (inside backticks the command gets the line read once more: the engine is asked with the word so read)
	local _mssh_complete_asked=$PREFIX
	if (( _mssh_complete_ticked )) && [[ $PREFIX == *\\* ]]; then
		_mssh_complete_tick_read "$PREFIX"
		_mssh_complete_asked=$_mssh_complete_read
		_mssh_complete_before="${(j: :)words[1,CURRENT-1]} $_mssh_complete_lead${_mssh_complete_open}$_mssh_complete_asked"
	fi
	# (less any \ at its end, which goes in again with what follows it. A $'...' word is closed by its ' alone)
	_mssh_complete_asked_read=${(M)_mssh_complete_asked##*[^\\]}
	_mssh_complete_asked_read=${(Q):-$_mssh_complete_open$_mssh_complete_asked_read${_mssh_complete_open#\$}}
	# (a $'...' word from the line: zsh gives each \ of it doubled, and a \n would go in as the \n of a name)
	[[ $_mssh_complete_open != \$\' ]] || (( _mssh_complete_ticked )) || _mssh_complete_asked_read=${(Q):-${(M)${_mssh_complete_word%"$SUFFIX$ISUFFIX$QISUFFIX"}##*[^\\]}\'}
	[[ ${_mssh_complete_asked_read##*[[:blank:]]} == */* ]] && _mssh_complete_deep=1
	# (nor any word there where zsh writes the command anew after its compset -q: with a \ typed in front, in a double quote with a !, or with a \
	# inside a quote of the command's own, and with any in $'...')
	[[ $PREFIX == *\\* || $_mssh_complete_open$SUFFIX$PREFIX == (\$\'*\\*|\"*\!*) ]] || { [[ $_mssh_complete_open == \" ]] && _mssh_complete_qfault "$PREFIX$SUFFIX" } && _mssh_complete_anew=\\
	# (with the cursor in front of a closing quote, that quote is in QISUFFIX: without it the engine read the options behind as words in the quote)
	_mssh_complete_after="$SUFFIX$QISUFFIX ${(j: :)words[CURRENT+1,-1]}"
	_mssh_complete_read_locale
	_mssh_complete_flags="nosort=1 icase=0 zas=$(( ${+functions[_zsh_autosuggest_start]} )) term=$TERM $_mssh_complete_locale"
	# a path on the remote host: the engine may ask that host for its names, as at a TAB of bash's own (_mssh_complete_tab there). Only at a
	# TAB that was pressed: not in a completion made while the operator types, by zsh-autosuggestions (in a process of its own, whose $$ is
	# another), predict-on (at a letter's key) or zsh-autocomplete (at none). A letter typed in zsh's interactive menu, which a TAB opened and
	# which completes anew at each letter, counts as one. Once a TAB: behind sudo zsh calls this again for each matcher and completer while
	# nothing goes in. And only where the word typed is the one zsh has read, but for its quoting, and is known up to the cursor (not
	# /srv/{a,b). _mssh_complete_put_in writes the word back from zsh's copy of it (words), which zsh can have changed: inside another
	# command's quotes, behind a \ and a line break in a $(...), at a TAB on expand-or-complete-prefix. So the copy, its quotes aside, stands on
	# the line. rc_quotes reads two ' as one, which quotes set aside do not show: no host is asked then for a word with a ' behind its opening
	# quote. In $'...' zsh can have the cursor one character off, and put a name or a blank in front of what was typed; and inside another
	# command's quotes ($QIPREFIX holds more than the quote that is open at the cursor) words leaves out quotes that stand behind the cursor,
	# which quotes set aside do not show either: in both a host is asked only with nothing at all behind the cursor on the line. Nor inside a
	# quoted word where the completer _prefix, in front of _complete, has put what stands behind the cursor into ISUFFIX: zsh then took what
	# stood in front of it off the line
	_mssh_complete_item=${words[CURRENT]#"$compstate[quote]"}
	_mssh_complete_value=$IPREFIX$PREFIX$SUFFIX$ISUFFIX$QISUFFIX
	if [[ $$ == $_mssh_complete_shell && -z $compstate[mssh_asked] &&
		( $KEYS == *$'\t' || $MENUMODE == interactive && $compstate[insert] == menu ) &&
		$_mssh_complete_item == *"$SUFFIX$ISUFFIX$QISUFFIX" && ${_mssh_complete_item//[\\\'\"]/} == "${_mssh_complete_value//[\\\'\"]/}" &&
		${BUFFER//[\'\"]/} == *"${${:-${QIPREFIX%"$compstate[quote]"}$_mssh_complete_item}//[\'\"]/}"* &&
		( $compstate[quote] != \$\' && $QIPREFIX == "$compstate[quote]" || -z $RBUFFER ) &&
		( -z $ISUFFIX || -z $compstate[quote] ) &&
		( $_mssh_complete_compsys_options[rcquotes] != on || $_mssh_complete_item != *\'* ) ]]; then
		compstate[mssh_asked]=1
		_mssh_complete_flags+=" ask=$MSSH_COMPLETE_REMOTE_TIMEOUT names=1"
		[[ $_mssh_complete_compsys_options[globdots] == on ]] || _mssh_complete_flags+=" dots=0"
	fi
	# (a quoted command of more than one line: the answer is lines of text, and no word with a line break comes in it. The word is asked for from
	# behind the last one on, and _mssh_complete_put_in puts the host's names in behind what is typed)
	# job control off while the query starts, before zsh 5.8, and Ctrl-C ignored in it (see _mssh_complete_setup);
	# in a function of its own: a command's completion runs below in the shell's options
	() {
		(( _mssh_complete_grabs )) && setopt local_options no_monitor
		exec {_mssh_complete_qfd}< <(
			trap '' INT
			{
				print -rn -- "MSSHC1"$'\0'"zsh"$'\0'"$ZSH_VERSION"$'\0'"$_mssh_complete_flags"$'\0'"$_mssh_complete_before"$'\0'"$_mssh_complete_after"$'\0'"${_mssh_complete_asked##*$'\n'}"$'\0'
				fc -ln -${MSSH_COMPLETE_SHELL_HISTORY:-1000} 2>/dev/null
			} | _mssh_complete_engine query 2>/dev/null
		)
	}
	(( _mssh_complete_end = EPOCHREALTIME + ${MSSH_COMPLETE_TIMEOUT:-0.3} ))
	_mssh_complete_resp=
	# the descriptor is closed however the wait ends. A Ctrl-C ends the whole completion in the loop: with it left open, an engine whose
	# second answer is more than a pipe holds waited on the write for as long as the shell ran
	{
		while true; do
			# whole hundredths for zselect, rounded up: truncated, a limit of 0.3 waited 0.29 s
			(( _mssh_complete_remaining = (_mssh_complete_end - EPOCHREALTIME) * 100 + 0.99 ))
			(( _mssh_complete_remaining > 0 )) || break
			zselect -t $_mssh_complete_remaining -r $_mssh_complete_qfd || break
			sysread -i $_mssh_complete_qfd _mssh_complete_chunk || break
			_mssh_complete_resp+=$_mssh_complete_chunk
			if [[ -z $_mssh_complete_first && $_mssh_complete_resp == *$'\0'* ]]; then
				# the first answer is whole. With more=SECONDS among its directives another one may follow for so long (in the same chunk too),
				# with the host's own names, which takes its place if it comes whole
				_mssh_complete_first=${_mssh_complete_resp%%$'\0'*}$'\0'
				_mssh_complete_resp=${_mssh_complete_resp#*$'\0'}
				_mssh_complete_line=${${(f)_mssh_complete_first}[2]}
				[[ $_mssh_complete_line == D\ *more=<->.<->* ]] || break
				(( _mssh_complete_end = EPOCHREALTIME + ${${_mssh_complete_line##*more=}%% *} ))
			fi
			[[ $_mssh_complete_resp == *$'\0' ]] && break
		done
	} always {
		exec {_mssh_complete_qfd}<&-
	}
	# (keys typed while the host was asked go on from the line as it was seen: where it gave no names ("vain") and none wait in the terminal,
	# the first answer stands; else nothing goes in, as where no name goes on)
	[[ $_mssh_complete_resp == MSSHC1$'\n'D\ vain$'\n'* ]] && (( ! PENDING && ! KEYS_QUEUED_COUNT )) && _mssh_complete_resp=
	if [[ $_mssh_complete_resp == MSSHC1$'\n'*$'\n'E$'\n'$'\0' ]]; then
		_mssh_complete_put_in
		return 0
	fi
	# (a \$ or a \` typed in a quote of the remote command's, inside double quotes: of this machine's nothing is offered, so the line
	# stays. The host's names above go in behind the word as typed)
	[[ $compstate[all_quotes] == [\'\$]*\" && $words[CURRENT] == *\\[\$\`]* ]] && return 0
	_mssh_complete_resp=$_mssh_complete_first
	# no answer (the engine failed, was too slow, or speaks another protocol) offers nothing, and what zsh offers below only where
	# file names are right (_mssh_complete_local_word)
	if [[ $_mssh_complete_resp != MSSHC1$'\n'*$'\n'E$'\n'$'\0' ]]; then
		_mssh_complete_resp=
		_mssh_complete_local_word || _mssh_complete_nodefault=1
		# (-f's value, -fs's too, is a path on the remote host with -G: the word behind the option or behind its =. Every other file option's
		# is this machine's)
		[[ $words[CURRENT-1] == (-f|-s|-fs|--file|--file_sync) || $words[CURRENT] == (-f|-s|-fs|--file|--file_sync)=* ]] &&
			(( ${words[(I)(-G|-gm|--gather_mode)]} )) && _mssh_complete_theirs=1
	fi
	for _mssh_complete_line in "${(@f)${_mssh_complete_resp%$'\0'}}"; do
		_mssh_complete_kind=${_mssh_complete_line[1]}
		_mssh_complete_rest=${_mssh_complete_line[3,-1]}
		case $_mssh_complete_kind in
			(D)
				# split on spaces, whatever IFS the shell has
				for _mssh_complete_item in ${(s: :)_mssh_complete_rest}; do
					[[ $_mssh_complete_item == files ]] && _mssh_complete_files=1
					[[ $_mssh_complete_item == nodefault ]] && _mssh_complete_nodefault=1
					[[ $_mssh_complete_item == quoted ]] && _mssh_complete_inquote=1
					[[ $_mssh_complete_item == whole ]] && _mssh_complete_qcommand=1
					[[ $_mssh_complete_item == plain ]] && _mssh_complete_plainly=1
					[[ $_mssh_complete_item == remote ]] && _mssh_complete_theirs=1
					[[ $_mssh_complete_item == spaced ]] && _mssh_complete_once=1
				done
				;;
			(C)
				_mssh_complete_fields=("${(@ps:\t:)_mssh_complete_rest}")
				# (one that does not start with the text typed as read here would go in behind it whole: left out)
				[[ $_mssh_complete_fields[1] == "$_mssh_complete_asked_read"* ]] || continue
				# (a word that is the directory typed adds nothing: as a match it kept the names below it from going in at this TAB)
				[[ $_mssh_complete_fields[1] == "$_mssh_complete_asked_read" && $_mssh_complete_asked_read == */ ]] && continue
				# (with complete_in_word more of a quoted command can stand behind the cursor. There a word goes in alone (_mssh_complete_add_texts), and
				# only what no shell reads: a quote or a blank of the history's would end up in a quote of the command's)
				(( _mssh_complete_qcommand )) && [[ -n $SUFFIX && $_mssh_complete_anew${_mssh_complete_fields[1]#"$_mssh_complete_asked_read"} == *[^[:alnum:]_.,:=+@%/-]* ]] && continue
				# (a byte that is no character, as a name in the history can hold: in ' or " zsh writes it $'\351', which there is other
				# text. In $'...' it is the byte)
				[[ $_mssh_complete_open == [\'\"] && ${(q)_mssh_complete_fields[1]} == *\$\'\\[0-3][0-7][0-7]\'* ]] && continue
				_mssh_complete_texts+=("$_mssh_complete_fields[1]")
				# (2: a #HOST# or one of its like, mssh's own word and no name of a file: it stays out beside a name of the command's, below)
				[[ ${_mssh_complete_fields[3]-} != magic ]] || _mssh_complete_led[$#_mssh_complete_texts]=2
				if [[ -n $_mssh_complete_fields[2] ]]; then
					_mssh_complete_listed+=("$_mssh_complete_fields[1]  -- $_mssh_complete_fields[2]")
				else
					_mssh_complete_listed+=("$_mssh_complete_fields[1]")
				fi
				;;
			(X)
				_mssh_complete_fields=("${(@ps:\t:)_mssh_complete_rest}")
				_mssh_complete_delegating=1
				_mssh_complete_theirs=1
				_mssh_complete_dcword=$_mssh_complete_fields[1]
				# a word of a remote command typed as words, a quoted argument too (D quoted alone, which mssh joins with the
				# command's other words, and zsh quotes for its quote alone): what its completion adds goes in as the remote
				# shell reads it (_mssh_complete_compadd). Not in a quoted command (D whole), which mssh hands on whole: there
				# zsh quotes what it inserts with backslashes inside the quote, as outside one, the remote shell's word
				# already (an engine before 6.41 says neither: text before the word, or a quote open, is one)
				if (( ! _mssh_complete_inquote )) && [[ -n $_mssh_complete_fields[2] || -n $_mssh_complete_open ]]; then
					_mssh_complete_qcommand=1
				fi
				(( _mssh_complete_qcommand )) || _mssh_complete_remoting=1
				;;
		esac
	done
	if (( _mssh_complete_qcommand )) && [[ -n $_mssh_complete_bang_typed ]]; then
		_mssh_complete_bang=0
		_mssh_complete_bang_typed=
	fi
	# the completion functions below run in those options again: under zsh's defaults _arguments misreads
	# its specs, and a glob in _files that matches nothing aborts the completion
	for _mssh_complete_name in ${(k)_mssh_complete_compsys_options}; do
		[[ $options[$_mssh_complete_name] == $_mssh_complete_compsys_options[$_mssh_complete_name] ]] ||
			options[$_mssh_complete_name]=$_mssh_complete_compsys_options[$_mssh_complete_name]
	done
	# a double-quoted command whose quote zsh keeps is split here too, as one holding an expansion is (_mssh_complete_in_word), not by
	# compset -q, which reads a double quote's backslashes wrong: after a \" the name went in after the word typed (zzfilezz), a \\&
	# split the word, and the directory of a \\\$ came back changed. zsh keeps its quote (_mssh_complete_qkept): it is not in IPREFIX,
	# the completion reads the word as written for it, and the quote stays open after a name, as compset -q left it. Not with the
	# cursor inside the word. Not when the command's own word at the cursor is inside a quote it opened (mssh h "cat 'zz, "cat \"zz,
	# "echo \`cat zz): that stays with compset -q, which reads that quote
	# (what the second pass puts back: see below)
	local -i _mssh_complete_was_bang=$_mssh_complete_bang
	if (( _mssh_complete_delegating && _mssh_complete_qcommand && ! _mssh_complete_dq )) && [[ $_mssh_complete_open == \" && -z $SUFFIX ]]; then
		_mssh_complete_read=$PREFIX
		(( _mssh_complete_ticked )) && _mssh_complete_tick_read "$PREFIX"
		_mssh_complete_dq_read "$_mssh_complete_read"
		if ! _mssh_complete_inner_quote "$_mssh_complete_read"; then
			_mssh_complete_dq=1
			_mssh_complete_qkept=1
			# (closed as it was opened: inside another command's double quote, mssh h "mssh h2 \"cat, by a \")
			_mssh_complete_textopts=(-Q -S "${${(M)QIPREFIX%\\\"}:-\"} ")
			# (with bang_hist on zsh gives PREFIX with each \! read as !, zsh 5.5.1 and later: the words before the one at the cursor go back
			# into the line from it, so they are taken from the line as typed. A \! typed stays; the bang fix inside $( ) does not wait for a
			# text with none)
			# (only where backslashes are the one difference: a word that closes and reopens the quote, "zz"\!"x, zsh writes again itself)
			# (the word up to the cursor: a closing quote behind it is left off)
			_mssh_complete_item=${_mssh_complete_word%"$QISUFFIX"}
			if [[ $_mssh_complete_compsys_options[banghist] == on && $_mssh_complete_item == \"* && ${${_mssh_complete_item#\"}//\\/} == "${PREFIX//\\/}" ]]; then
				PREFIX=${_mssh_complete_item#\"}
				(( _mssh_complete_bang )) || ! _mssh_complete_paren_open "${BUFFER[1,CURSOR]}" || _mssh_complete_bang=1
			fi
		fi
	fi
	# (mssh's own words: the text typed as it stands on the line in front of the cursor, a closing quote behind it left off, its $PWD this
	# shell's, and behind it what goes in, written for the quote open:
	# a history word's " or $HOME is the remote command's. Where more than backslashes differ from PREFIX, a word that closes and reopens the
	# quote or goes on behind the cursor, the text is PREFIX. With bang_hist on each ! of that, and one the text typed ends with, goes in as \!,
	# inside $( ) outside the double quote (_mssh_complete_banged): with a letter behind it a bare one is a history event at Enter)
	_mssh_complete_stem=${${_mssh_complete_word%"$SUFFIX$ISUFFIX$QISUFFIX"}#"$_mssh_complete_open"}
	if [[ ${_mssh_complete_stem//\\/} != "${PREFIX//\\/}" || $_mssh_complete_stem == (|*[^\\])\! ]]; then
		[[ ${_mssh_complete_stem//\\/} == "${PREFIX//\\/}" ]] || _mssh_complete_stem=$PREFIX
		if [[ $_mssh_complete_compsys_options[banghist] == on && $_mssh_complete_open != *\' ]]; then
			_mssh_complete_stem=${${_mssh_complete_stem//\\\!/\!}//\!/\\!}
			if [[ $_mssh_complete_open == \" && $_mssh_complete_stem == *\!* ]] && _mssh_complete_paren_open "${BUFFER[1,CURSOR]}"; then
				_mssh_complete_inq=$_mssh_complete_stem
				_mssh_complete_banged
				_mssh_complete_stem=$_mssh_complete_inq
			fi
		fi
	fi
	# (a * ? [ { and the like typed with no quote is the remote command's, as in the names behind it: this shell is not to read it)
	[[ -n $_mssh_complete_open ]] || _mssh_complete_unpattern
	local _mssh_complete_whole=$QIPREFIX$IPREFIX$_mssh_complete_stem
	_mssh_complete_stem=${(M)_mssh_complete_stem##*[^\\]}
	_mssh_complete_rests=("${(@)_mssh_complete_texts#"$_mssh_complete_asked_read"}")
	for (( _mssh_complete_offset = 1; _mssh_complete_offset <= $#_mssh_complete_rests; _mssh_complete_offset++ )); do
		_mssh_complete_item=$_mssh_complete_rests[_mssh_complete_offset]
		if [[ -z $_mssh_complete_open && -n $_mssh_complete_stem ]]; then
			# (as the middle of a word, where zsh writes a = as it is)
			_mssh_complete_inq=${${(q):-x$_mssh_complete_item}#x}
		else
			_mssh_complete_quote_in "$_mssh_complete_item"
		fi
		_mssh_complete_texts[_mssh_complete_offset]=$_mssh_complete_stem$_mssh_complete_inq
	done
	# (an option's value in a quote, mssh --file="$PWD/zz, is mssh's own word. The word of a remote command that starts with one,
	# sort --output="zz, is the command's, and its completion reads the option off PREFIX: back as it was. What it adds goes in that
	# quote (_mssh_complete_compadd), and is a word of a line, whose whitespace mssh would run as a command of its own, whatever the quote)
	if (( _mssh_complete_delegating )) && [[ -n $_mssh_complete_lead ]]; then
		_mssh_complete_value=$PREFIX
		_mssh_complete_split_typed=$PREFIX
		IPREFIX=$_mssh_complete_was_ipre
		PREFIX=$_mssh_complete_was_pre
		_mssh_complete_dq=0
		_mssh_complete_open=
		_mssh_complete_remoting=1
	fi
	# while the remote command's completion runs, the file names of a word in the double quote that zsh keeps no quote for
	# (_mssh_complete_dq), any names inside backticks (mssh's own file options' too: _mssh_complete_tick), and with bang_hist on
	# any in a double quote (_mssh_complete_banged), compadd is _mssh_complete_compadd, which hands on to the compadd there was
	# (fzf-tab's, the builtin). Left in place by a completion cut short, it hands on as it is outside _mssh
	local -i _mssh_complete_wrap=0
	(( _mssh_complete_theirs || _mssh_complete_dq || _mssh_complete_ticked || _mssh_complete_plainly || $#_mssh_complete_texts )) && _mssh_complete_wrap=1
	(( _mssh_complete_bang )) && [[ $_mssh_complete_open == \" ]] && _mssh_complete_wrap=1
	if (( _mssh_complete_wrap )) && [[ $functions[compadd] != $functions[_mssh_complete_compadd] ]]; then
		unfunction _mssh_complete_saved_compadd 2>/dev/null
		(( ${+functions[compadd]} )) && functions[_mssh_complete_saved_compadd]=$functions[compadd]
		functions[compadd]=$functions[_mssh_complete_compadd]
	else
		# (one in place already, of an mssh whose remote command this is, is that call's to take away: taken here, the compadd under it,
		# a plugin's, was gone with it at that call's end)
		_mssh_complete_wrap=0
	fi
	{
		# mssh's own words are listed first, and go in last: what the command has of them is known then
		(( $#_mssh_complete_texts )) && compgroups mssh
		local _mssh_complete_insert=$compstate[insert]
		_mssh_complete_in_word names
		# (a word of a quoted command whose quote zsh keeps, which the command's completion splits itself with its own compset -q (_gcc's for
		# make CFLAGS=, _cmdstring's for sh -c), or which holds an escaped blank: zsh then holds two quote levels, the command's and the double
		# quote, and the remote shell's, which the glue stands for, would lie between them. Where the second pass may take the word
		# (_mssh_complete_pass2) the first pass adds nothing there; with nothing else in, the word goes through compset -q in a second pass,
		# as in 6.46, the words before it as the glue split them, so zsh reads and writes every level itself (_mssh_complete_in_word))
		if (( _mssh_complete_resplit == 1 && compstate[nmatches] == _mssh_complete_matches )); then
			_mssh_complete_resplit=2
			_mssh_complete_dq_parts=()
			_mssh_complete_in_word names
		fi
		(( $#_mssh_complete_split )) && _mssh_complete_add_split
		# nothing offered: what zsh offers for a command it has no completion for, file names (bash's -o default), unless the engine said there is
		# nothing to offer here (nodefault: a password). Beside mssh's own words only in a word of a remote command that holds a /
		(( compstate[nmatches] > _mssh_complete_matches || _mssh_complete_nodefault || ${#_mssh_complete_texts} && ! ( _mssh_complete_delegating && _mssh_complete_deep ) )) ||
			_mssh_complete_in_word default "$@"
		# (names of the command's that went in with their matchers whole, _mssh_complete_compadd, stand alone. In a word with no / mssh's own stay
		# beside the ones of zsh's own _multi_parts, git's and module's, as up to 6.92: _mssh_complete_parted, set where those took the whole ones' place)
		(( ! _mssh_complete_beside && ( _mssh_complete_deep || ! _mssh_complete_parted ) && compstate[nmatches] > _mssh_complete_matches )) && _mssh_complete_texts=()
		if (( $#_mssh_complete_texts )); then
			# (a word that a match of the command's stands for is left to that match, which zsh writes in its own way: a name with its blank or its
			# quote left open, a directory with its /. In a word holding a / each such word, also one of an mssh that is the remote command, which the
			# match writes to the letter; with no /, where the last command stands first in the list, only where one match is there for all of them)
			(( _mssh_complete_alone = compstate[nmatches] == _mssh_complete_matches + 1 ))
			if (( _mssh_complete_deep || _mssh_complete_alone && ${#${(@M)_mssh_complete_led:#1}} == $#_mssh_complete_texts )); then
				for (( _mssh_complete_offset = $#_mssh_complete_texts; _mssh_complete_offset > 0; _mssh_complete_offset-- )); do
					[[ $_mssh_complete_led[_mssh_complete_offset] == 1 || $_mssh_complete_led[_mssh_complete_offset] == 2 && compstate[nmatches] -gt _mssh_complete_matches || $_mssh_complete_alone$QIPREFIX$IPREFIX$_mssh_complete_texts[_mssh_complete_offset]$QISUFFIX == 1${compstate[unambiguous]%"$QISUFFIX"}"$QISUFFIX" ]] &&
						_mssh_complete_texts[_mssh_complete_offset]=() && _mssh_complete_listed[_mssh_complete_offset]=()
				done
			fi
		fi
		if (( $#_mssh_complete_texts )); then
			# (beside words of mssh's own all of the text typed stays on the line: _mssh_complete_keep_head)
			unset _mssh_complete_kept_word
			typeset -g _mssh_complete_kept_head=$_mssh_complete_whole _mssh_complete_kept_line=$CURSOR:$BUFFER; comppostfuncs+=(_mssh_complete_keep_head)
			# (one picked beside the command's names leaves the quote of a quoted command open where those do: what is typed next is the command's)
			(( _mssh_complete_deep && _mssh_complete_qcommand && ( _mssh_complete_qkept || ! _mssh_complete_dq ) && compstate[nmatches] > _mssh_complete_matches )) &&
				[[ -z $SUFFIX ]] && _mssh_complete_textopts=(-Q -S '')
			# (in front of a closing quote nothing goes in behind any, as behind the host's own names, _mssh_complete_put_in, and the cursor stays there)
			[[ -z $QISUFFIX ]] || { _mssh_complete_textopts=(-Q -S ''); compstate[to_end]= }
			# (a completion with a hint and no name yet, tail -n's, has told zsh to write nothing)
			: ${compstate[insert]:=$_mssh_complete_insert}
			_mssh_complete_add_texts
		fi
	} always {
		if (( _mssh_complete_wrap )); then
			if (( ${+functions[_mssh_complete_saved_compadd]} )); then
				functions[compadd]=$functions[_mssh_complete_saved_compadd]
				unfunction _mssh_complete_saved_compadd
			else
				unfunction compadd 2>/dev/null
			fi
		fi
	}
	return 0
}

_mssh_complete_anew() {
	# compprefuncs, at the completion behind one of _mssh: where no menu goes on, there is no old list, so _oldlist and Ctrl-D complete
	# anew. zsh writes a word from its old list without the quotes typed
	[[ -n $compstate[old_insert] ]] || compstate[old_list]=
}

_mssh_complete_put_in() {
	# the host's own names, the second answer of _mssh: those in the folder typed that go on from the text typed, plain characters all. The
	# word stands in front of them as it was typed (zsh would write it again from what it read of it), and of each name goes in what is not
	# typed yet, so neither its quoting nor a matcher of the operator's has a say, but for names in another case, below. Where no name goes on, nothing goes in behind the word: a
	# match all the same, as with none zsh goes on to the matchers and completers behind, which put a name of this machine's in
	emulate -L zsh; setopt extended_glob
	# (with blanks behind the cursor in an open quote, several matches can take the quote off the line: _mssh_complete_keep_head)
	typeset -g _mssh_complete_kept_head= _mssh_complete_kept_line=$CURSOR:$BUFFER; comppostfuncs+=(_mssh_complete_keep_head)
	# (inside another command's quotes PREFIX has the backslashes and quotes that the word is typed with, \sy: the names, of plain characters, hold none)
	local _mssh_complete_typed=${${PREFIX##*/}//[\\\'\"]/} _mssh_complete_close=
	local -a _mssh_complete_names _mssh_complete_dirs _mssh_complete_suffix _mssh_complete_slash
	_mssh_complete_fields=("${(@f)_mssh_complete_resp}")
	_mssh_complete_names=("${(@M)_mssh_complete_fields:#C *}")
	_mssh_complete_names=("${(@)${(@)_mssh_complete_names#C }%%$'\t'*}")
	# (each starts with the text typed, as the engine read it, from the last line break up to its last /: it holds as many of them as PREFIX there)
	_mssh_complete_dirs=("${(@s:/:)_mssh_complete_names[1]}")
	_mssh_complete_dirs=("${(@)_mssh_complete_dirs[1,${#${PREFIX##*$'\n'}//[^\/]/}]}")
	_mssh_complete_names=("${(@)_mssh_complete_names#"${(j:/:)_mssh_complete_dirs}/"}")
	# the word as typed up to the cursor, its own quotes in it
	local _mssh_complete_word=${words[CURRENT]%"$SUFFIX$ISUFFIX$QISUFFIX"}
	IPREFIX=${_mssh_complete_word#"$compstate[quote]"}
	PREFIX=
	# (what was typed behind the cursor stays on the line, whole: SUFFIX goes into ISUFFIX, and nothing here takes from them. The end of a
	# name that stands there already, sy|slog, is left out of what goes in instead)
	local _mssh_complete_ending=${(M)SUFFIX##[[:alnum:]._+,@%=:-]#}
	# (all names are in another case than typed, as none goes on in the case typed. Those stay that the first of the operator's matchers takes that
	# takes any, as zsh tries them for its own files: in a subshell, as zsh can take letters off the line by a matcher that it has seen. Where they
	# have one spelling of the letters typed, it goes on the line in place of these, and what follows is as if it had been typed. None stays where they
	# have several, as zsh would write letters of both, nor where a quote or a backslash stands among the letters typed)
	if [[ -n $_mssh_complete_names[1] && $_mssh_complete_names[1] != "$_mssh_complete_typed"* ]]; then
		_mssh_complete_dirs=()
		[[ $IPREFIX == *"$_mssh_complete_typed" ]] && _mssh_complete_dirs=("${(@f)$(
			local _mssh_complete_matcher=
			PREFIX=$_mssh_complete_typed SUFFIX=
			for _mssh_complete_item in "${(@)_matchers}"; do
				[[ $_mssh_complete_item == +* ]] && _mssh_complete_matcher+=" ${_mssh_complete_item#+}" || _mssh_complete_matcher=$_mssh_complete_item
				builtin compadd -O _mssh_complete_dirs -Q -M "$_mssh_complete_matcher" -- "${_mssh_complete_names[@]}"
				(( $#_mssh_complete_dirs )) && break
			done
			print -rl -- "${_mssh_complete_dirs[@]}"
		)}")
		_mssh_complete_names=("${_mssh_complete_dirs[@]}")
		[[ -z ${_mssh_complete_names:#"${_mssh_complete_names[1][1,$#_mssh_complete_typed]}"*} ]] || _mssh_complete_names=()
		if [[ -n $_mssh_complete_names[1] ]]; then
			IPREFIX=${IPREFIX%"$_mssh_complete_typed"}
			_mssh_complete_typed=${_mssh_complete_names[1][1,$#_mssh_complete_typed]}
			IPREFIX+=$_mssh_complete_typed
			# (the host has looked for a link in the case typed alone: behind one name that is no directory no space and no end of a quote, which the next TAB brings)
			[[ $#_mssh_complete_names -gt 1 || $_mssh_complete_names[1] == */ ]] || _mssh_complete_fields[2]+=' unfinished'
		fi
	fi
	(( $#_mssh_complete_names )) || _mssh_complete_names=('')
	ISUFFIX=$SUFFIX$ISUFFIX
	SUFFIX=
	# behind a whole name goes the end of the quote that is open at the cursor, and a space where it is the one name (without -S zsh puts in
	# the space, and the quote that the word starts with, open there or not). No space in front of keys typed meanwhile: what they add stays
	# a part of the name. Nor behind one of several, which zsh's menu can choose: it may be a link to a directory
	if [[ -n $ISUFFIX$QISUFFIX$words[CURRENT+1,-1] || $_mssh_complete_fields[2] == *unfinished* || -z $_mssh_complete_names[1] ]]; then
		# (nor in front of anything that stands behind the cursor, where a closed quote leaves it to this shell; nor behind a name that is not
		# finished there, which of several the answer does not say, or none. And the cursor stays behind the name: zsh would take it to the word's
		# end, behind what stood behind the cursor, and keys typed meanwhile would go there. An operator's always_to_end keeps its way)
		_mssh_complete_suffix=(-S '')
		[[ $compstate[to_end] == single ]] && compstate[to_end]=
	else
		if _mssh_complete_inner_quote "$_mssh_complete_word"; then
			_mssh_complete_close=\"
			_mssh_complete_inner_quote "$_mssh_complete_word\"" && _mssh_complete_close=\'
		fi
		if (( PENDING + KEYS_QUEUED_COUNT || $#_mssh_complete_names > 1 )); then
			_mssh_complete_suffix=(-S "$_mssh_complete_close")
		elif [[ -n $_mssh_complete_close$compstate[quote] ]]; then
			_mssh_complete_suffix=(-S "$_mssh_complete_close ")
		fi
	fi
	_mssh_complete_dirs=("${(@M)_mssh_complete_names:#*/}")
	_mssh_complete_names=("${(@)_mssh_complete_names:#*/}")
	# (a directory's / is shown in the list, and goes in without it. Behind it comes a / that zsh takes back, as behind its own names, at Enter,
	# a blank or a ; : behind a link's name it names the folder that the link leads to, and rm -rf or rsync do another thing with it. None comes
	# where the rest of the word, its closing quote or more words stand behind the cursor, as no space and no quote do there: zsh takes such a
	# suffix back only with the cursor at the word's end, and in front of a closing quote it stayed)
	_mssh_complete_slash=(-S '')
	[[ -n $ISUFFIX$QISUFFIX$words[CURRENT+1,-1] ]] || _mssh_complete_slash=(-q -S /)
	(( $#_mssh_complete_dirs )) && compadd -J mssh -d _mssh_complete_dirs -Q "${_mssh_complete_slash[@]}" -- "${(@)${(@)${(@)_mssh_complete_dirs#"$_mssh_complete_typed"}%/}%"$_mssh_complete_ending"}"
	(( $#_mssh_complete_names )) && compadd -J mssh -d _mssh_complete_names -Q "${_mssh_complete_suffix[@]}" -- "${(@)${(@)_mssh_complete_names#"$_mssh_complete_typed"}%"$_mssh_complete_ending"}"
}

_mssh_complete_add_texts() {
	# mssh's own words of _mssh, whole, in the word they are for (zsh puts back the word as it was when this returns), behind the command's names.
	# zsh works out what all matches share from each one's whole line, cut at the anchors of the matchers so far: beside these words no call has any,
	# or mssh h "cat sub/zz became mssh h " (_mssh_complete_compadd).
	# Inside backticks what goes in behind the text typed gets the level they read (_mssh_complete_tick)
	(( _mssh_complete_delegating )) && [[ -n $_mssh_complete_lead ]] && IPREFIX=$_mssh_complete_lead\"
	if (( _mssh_complete_qcommand )) && [[ -n $SUFFIX ]]; then
		compset -q
		_mssh_complete_texts=("$PREFIX${(@)^_mssh_complete_texts#"$_mssh_complete_stem"}")
	else
		PREFIX=$_mssh_complete_stem
	fi
	local _mssh_complete_word
	local -i _mssh_complete_at
	if (( _mssh_complete_ticked )); then
		for (( _mssh_complete_at = 1; _mssh_complete_at <= $#_mssh_complete_texts; _mssh_complete_at++ )); do
			_mssh_complete_tick written "$_mssh_complete_texts[_mssh_complete_at]"
			_mssh_complete_texts[_mssh_complete_at]=$_mssh_complete_word
		done
	fi
	# (with complete_in_word the text behind the cursor of a word with no quote can be a middle of the name, sub/fst|ab: any end may follow it)
	[[ -z $SUFFIX || -n $_mssh_complete_open ]] || _mssh_complete_textopts+=(-M 'r:|=*')
	_mssh_complete_next_compadd -V mssh -l -d _mssh_complete_listed "${_mssh_complete_textopts[@]}" -- "${_mssh_complete_texts[@]}"
}

_mssh_complete_add_split() {
	# the names of a value the command split after a quote at an = (_mssh_complete_split, from _mssh_complete_compadd: for each call the
	# place of its descriptions among its options, its options, its names, written for the quote already, and its descriptions), in that
	# quote: the lead, the quote and the words typed before the one at the cursor as typed, then the names. The quote stays open after
	# them, as in a quoted command: the value may go on
	local -i _mssh_complete_at=1 _mssh_complete_shown_in _mssh_complete_count
	local -a _mssh_complete_given _mssh_complete_written _mssh_complete_shown
	local _mssh_complete_word
	local _mssh_complete_head=${(M)_mssh_complete_split_typed##*[[:blank:]]}
	IPREFIX=$_mssh_complete_lead\"$_mssh_complete_head
	PREFIX=${_mssh_complete_split_typed#"$_mssh_complete_head"}
	while (( _mssh_complete_at <= $#_mssh_complete_split )); do
		_mssh_complete_shown_in=$_mssh_complete_split[_mssh_complete_at]
		_mssh_complete_count=$_mssh_complete_split[_mssh_complete_at+1]
		_mssh_complete_given=("${(@)_mssh_complete_split[_mssh_complete_at+2,_mssh_complete_at+1+_mssh_complete_count]}")
		(( _mssh_complete_at += _mssh_complete_count + 2 ))
		_mssh_complete_count=$_mssh_complete_split[_mssh_complete_at]
		_mssh_complete_written=("${(@)_mssh_complete_split[_mssh_complete_at+1,_mssh_complete_at+_mssh_complete_count]}")
		(( _mssh_complete_at += _mssh_complete_count + 1 ))
		_mssh_complete_count=$_mssh_complete_split[_mssh_complete_at]
		_mssh_complete_shown=("${(@)_mssh_complete_split[_mssh_complete_at+1,_mssh_complete_at+_mssh_complete_count]}")
		(( _mssh_complete_at += _mssh_complete_count + 1 ))
		(( _mssh_complete_shown_in )) && _mssh_complete_given[_mssh_complete_shown_in]=_mssh_complete_shown
		# (inside backticks written once more, but the part typed, which zsh matches the names with)
		if (( _mssh_complete_ticked )); then
			for (( _mssh_complete_count = 1; _mssh_complete_count <= $#_mssh_complete_written; _mssh_complete_count++ )); do
				_mssh_complete_tick written "$_mssh_complete_written[_mssh_complete_count]"
				_mssh_complete_written[_mssh_complete_count]=$_mssh_complete_word
			done
		fi
		_mssh_complete_next_compadd "${_mssh_complete_given[@]}" -Q - "${_mssh_complete_written[@]}"
	done
}

_mssh_complete_in_word() {
	# in the word as the completions read it, of _mssh, which zsh puts back when this returns: $1 names, the file names of mssh's own
	# option and the remote command's completion; default, what zsh offers for a command it has no completion for
	local _mssh_complete_what=$1
	shift
	# (a file name after an option's =: the name alone is the word)
	(( _mssh_complete_delegating )) || [[ $PREFIX != -*=* ]] || compset -P 1 '*='
	# (a quoted command's words are the ones inside its quote; a quoted argument is a word of the line's)
	if (( _mssh_complete_delegating && _mssh_complete_qcommand && ! _mssh_complete_dq )) && [[ -n $_mssh_complete_open ]]; then
		# (zsh's own compset -q (5.0.2 to 5.9) writes outside its memory for a double-quoted word that holds a backslash inside a quote of
		# its own, "grep 'a\.b or "cat \"a\\b, with or without mssh, and the shell can end there (5.9: malloc(): invalid size). Nothing is
		# offered there: _mssh_complete_qfault)
		[[ $_mssh_complete_open == \" ]] && _mssh_complete_qfault "$PREFIX$SUFFIX" && return 0
		# (and for any backslash in a $'...' word, $'cat a\nb: the word as typed, zsh gives PREFIX with it read)
		[[ $_mssh_complete_open == \$\' && $_mssh_complete_word == *\\* ]] && return 0
		compset -q
		# (nor where the command's own completion will run it once more, sh -c's, for a " that the command opens with a backslash in a quote of its own)
		[[ $compstate[quote] == \" ]] && _mssh_complete_qfault "$PREFIX$SUFFIX" && return 0
		# (nor where the directories of the word hold a command for the remote shell, 'cat $(command)/x: only the remote host has its answer. A
		# ${(FLAGS)NAME} can read the text of NAME as one)
		[[ $PREFIX == */* && ${${PREFIX%/*}//\\?} == *(\$(|\{)\(*\)|\`*\`)* ]] && return 0
	fi
	# (inside backticks, a word whose directories hold a backslash is read once more first, as this shell will read the line:
	# zzd\\\&x/ is the zzd\\&x/ of $( ), where the completion finds the directory zzd&x. The directories as typed go back in front of
	# each name, as for a double-quoted word (_mssh_complete_dq_parts, _mssh_complete_compadd). Here, not in a function: zsh puts PREFIX
	# back when one returns). Not after a quote at an = (zsh holds that word written for no quote, not as typed)
	if (( _mssh_complete_ticked && ! _mssh_complete_dq )) && [[ -z $_mssh_complete_lead && $PREFIX == */* && ${PREFIX%/*} == *\\* ]]; then
		_mssh_complete_dq_parts=("${(@s:/:)PREFIX}")
		_mssh_complete_dq_ipre=$(( $#QIPREFIX + $#IPREFIX ))
		_mssh_complete_tick_read "$PREFIX"
		PREFIX=$_mssh_complete_read
	elif (( _mssh_complete_ticked )) && [[ -n $_mssh_complete_lead && $_mssh_complete_word == \"*/* && ${_mssh_complete_word%/*} == *\\* ]]; then
		# (after a quote at an =: a remote command's value zsh holds read by the double quote alone, written for no quote; mssh's own,
		# as typed. The text typed is read once more, for backticks, by both; a remote command's value then by the double quote, and
		# written for no quote again, as zsh holds it in $( ); mssh's own option's is left as read by the backticks, which the
		# completion of its file names takes. The directories typed go back in front, after the lead and the quote)
		_mssh_complete_dq_parts=("${(@s:/:)${_mssh_complete_word#\"}}")
		_mssh_complete_tick_read "${_mssh_complete_word#\"}"
		if (( _mssh_complete_delegating )); then
			_mssh_complete_dq_ipre=$(( $#QIPREFIX + $#IPREFIX + $#_mssh_complete_lead + 1 ))
			_mssh_complete_dq_read "$_mssh_complete_read"
			# (a ~/ typed at its start stays a ~ the command's completion expands, dd if="~/zzd, as zsh holds it in $( ): quoted, it named a
			# directory ~ here, and a second TAB in a directory there found nothing)
			_mssh_complete_value=${(q)_mssh_complete_read}
			[[ $_mssh_complete_read == \~* && $_mssh_complete_value == \\\~* ]] && _mssh_complete_value=${_mssh_complete_value#\\}
			PREFIX=$_mssh_complete_lead$_mssh_complete_value
		else
			_mssh_complete_dq_ipre=$(( $#QIPREFIX + $#IPREFIX ))
			PREFIX=$_mssh_complete_read
		fi
	fi
	# (the text behind the cursor, which a call has in SUFFIX, for _mssh_complete_compadd)
	local _mssh_complete_suffix=$SUFFIX
	# (the anchored parts of the matchers go beside mssh's own words, and with a / behind the cursor in a quoted command, which zsh holds in QISUFFIX
	# and counts to the line: cat sub/zz| /etc/x lost its blank. Else, with the cursor inside the word, they are what finds the names)
	[[ $QISUFFIX == */* || -z $SUFFIX && $_mssh_complete_beside$#_mssh_complete_texts != 00 ]] && _mssh_complete_beside=1 || _mssh_complete_beside=0
	[[ $_mssh_complete_what == names ]] && (( _mssh_complete_files )) && _files
	if (( _mssh_complete_delegating )); then
		if (( _mssh_complete_dq )); then
			# (what compset -q does, for the text as typed.) zsh keeps no quote here, so the completion below would read the text
			# as a word of no quote: it is read as the double quote reads it, the remote shell's text (zzd\\ x/in as zzd\ x/in, a
			# directory zzd x), and the directories keep the text typed (_mssh_complete_dq_parts, _mssh_complete_compadd)
			# (inside backticks read once more first, as this shell will: zzd\\\\&x is zzd\\&x there, one word)
			_mssh_complete_read=$PREFIX
			(( _mssh_complete_ticked )) && _mssh_complete_tick_read "$_mssh_complete_read"
			_mssh_complete_dq_read "$_mssh_complete_read"
			if (( _mssh_complete_qcommand )); then
				_mssh_complete_fields=("${(z)_mssh_complete_read}")
				# (a blank at the end starts a new word, unless it is escaped: then it ends the last word, which (z) keeps it in, CFLAGS=-Isub/zz\\\ ,
				# and the command's names for an empty word went in after it)
				[[ $PREFIX == *[[:space:]] && $_mssh_complete_fields[-1] != *[[:space:]] ]] && _mssh_complete_fields+=('')
				# (with interactive_comments on, a word before the one at the cursor that starts with a # begins a comment, as for compset -q, which
				# reads the line as the shell does: nothing to offer. (z) reads a # as an ordinary character)
				[[ $_mssh_complete_compsys_options[interactivecomments] == on && -n ${(M)_mssh_complete_fields[1,-2]:#\#*} ]] && return 0
				words=("${_mssh_complete_fields[@]}")
				CURRENT=$#words
				# (where it starts as typed: the end of the text that reads as this word, not after a backslash, which \\~zz needs whole)
				_mssh_complete_item=$words[CURRENT]
				for (( _mssh_complete_offset = $#_mssh_complete_item; _mssh_complete_offset < $#PREFIX; _mssh_complete_offset++ )); do
					[[ ${PREFIX[$#PREFIX-_mssh_complete_offset]} == \\ ]] && continue
					_mssh_complete_read=${PREFIX[$#PREFIX-_mssh_complete_offset+1,-1]}
					(( _mssh_complete_ticked )) && _mssh_complete_tick_read "$_mssh_complete_read"
					_mssh_complete_dq_read "$_mssh_complete_read"
					[[ $_mssh_complete_read == "$_mssh_complete_item" ]] && break
				done
				IPREFIX+=${PREFIX[1,$#PREFIX-_mssh_complete_offset]}
				PREFIX=${PREFIX[$#PREFIX-_mssh_complete_offset+1,-1]}
				# (whether the second pass may take the word, _mssh_complete_pass2 of _mssh: only a word that reads the same at every level but for
				# its escaped blanks, as zsh would write it back from its own reading. Where that is another spelling than the one typed, a \! or a
				# \\\$, the text went in twice; one the double quote reads as zsh's spelling, a blank escaped with one backslash, is given to zsh in
				# that spelling, which goes back on the line for it. A ~ as any letter: (q) quotes it anywhere, zsh's own writing only where a name
				# starts, -I~/zz. Inside backticks as zsh reads it, without their reading, which this shell gives the line after. A word holding an
				# escaped blank goes to the second pass also where the command does not split it itself)
				if (( _mssh_complete_qkept && _mssh_complete_resplit != 2 )) && [[ $_mssh_complete_what == names ]]; then
					_mssh_complete_pass2=
					_mssh_complete_read=$PREFIX
					(( _mssh_complete_ticked )) && _mssh_complete_tick_read "$PREFIX"
					_mssh_complete_dq_read "$_mssh_complete_read"
					_mssh_complete_item=${(Q)_mssh_complete_read}
					_mssh_complete_value=${${(q)_mssh_complete_item}//\\\~/\~}
					if [[ $PREFIX != *\!* && $_mssh_complete_value == "${_mssh_complete_item// /\\ }" ]]; then
						_mssh_complete_value=${${(qqq)_mssh_complete_value}[2,-2]}
						_mssh_complete_dq_read "$PREFIX"
						_mssh_complete_item=$_mssh_complete_read
						_mssh_complete_dq_read "$_mssh_complete_value"
						[[ $_mssh_complete_item == "$_mssh_complete_read" ]] && _mssh_complete_pass2=$_mssh_complete_value
					fi
					[[ -n $_mssh_complete_pass2 && $PREFIX == *\\[[:blank:]]* ]] && _mssh_complete_resplit=1
				fi
				if (( _mssh_complete_resplit == 2 )); then
					PREFIX=$_mssh_complete_pass2
					# (zsh's default file names stand in for nothing then only for a command with no completion of its own: one that splits the
					# word, su -c's, would read their word again, ./lzz\\ xy as ./lzz and xy. The command as typed, or its last path part, as
					# zsh's _dispatch looks it up: /bin/su is su)
					(( ${+_comps[$_mssh_complete_fields[1]]} || ${+_comps[${_mssh_complete_fields[1]:t}]} )) && _mssh_complete_nodefault=1
					compset -q
					words=("${(@)_mssh_complete_fields[1,-2]}" "${words[@]}")
					(( CURRENT += $#_mssh_complete_fields - 1 ))
					_mssh_complete_dq=0
					_mssh_complete_qkept=0
					_mssh_complete_bang=$_mssh_complete_was_bang
				fi
				# (a quote the command opens at the start of the word at the cursor, in a double-quoted command holding an expansion,
				# "echo $USER 'zz: into IPREFIX, and the completion reads the text after it as the remote shell does inside it. The names go in
				# written for it, and close it and the double quote (_mssh_complete_inner, _mssh_complete_compadd). Not where the remote shell
				# would expand inside it: a \" quote holding a $, a backtick or a backslash. Where zsh keeps the quote, compset -q reads it)
				if (( ! _mssh_complete_qkept && _mssh_complete_resplit != 2 )); then
					_mssh_complete_read=$PREFIX
					(( _mssh_complete_ticked )) && _mssh_complete_tick_read "$_mssh_complete_read"
					_mssh_complete_dq_read "$_mssh_complete_read"
					if [[ $_mssh_complete_read == \'[^\']# ]]; then
						_mssh_complete_inner=\'
						IPREFIX+=\'
						PREFIX=${PREFIX#\'}
					elif [[ $_mssh_complete_read == \"[^\"\$\`\\]# && $PREFIX == \\\"* ]]; then
						_mssh_complete_inner=\"
						IPREFIX+=\\\"
						PREFIX=${PREFIX#\\\"}
					fi
				fi
			fi
		fi
		if (( _mssh_complete_dq )); then
			# (as above, where the command for the remote shell stands behind a backslash, "cat $HOME \$(command)/x)
			[[ $PREFIX == */* && ${PREFIX%/*} == *\\(\$(|\{)\(*\)|\`*\\\`)* ]] && return 0
			_mssh_complete_dq_parts=("${(@s:/:)PREFIX}")
			_mssh_complete_dq_ipre=$(( $#QIPREFIX + $#IPREFIX ))
			_mssh_complete_typed_last=$PREFIX
			# (QIPREFIX at the split, and the text typed from the quote zsh keeps to the cursor, for _mssh_complete_compadd: QIPREFIX grows when
			# the command's completion splits the word itself)
			_mssh_complete_dq_quote=$QIPREFIX
			_mssh_complete_dq_typed=$IPREFIX$PREFIX
			# (inside backticks read once more first, as above)
			_mssh_complete_read=$PREFIX
			(( _mssh_complete_ticked )) && _mssh_complete_tick_read "$PREFIX"
			_mssh_complete_dq_read "$_mssh_complete_read"
			PREFIX=$_mssh_complete_read
			# (in a quote the command opened, the text read as the remote shell reads it there, as it is, written as a word of no quote)
			[[ -n $_mssh_complete_inner ]] && PREFIX=${(q)PREFIX}
			# (where zsh keeps the double quote, the completion reads the word as written for that quote: the remote shell's word, written as a
			# name. Two rules for what the remote shell would read in it otherwise)
			if (( _mssh_complete_qkept )); then
				# (1. what the remote shell expands and this machine cannot: a $, a backtick, a brace, a parenthesis, and a pattern character
				# unless the completion matches patterns itself (glob_complete), left in the directories typed once the escaped characters are
				# taken off. The names of another directory would go in, so nothing is offered, as for a directory typed bare (limitations,
				# "a directory the remote shell would read otherwise"). A < or > is no part of a word here: the split ends it there. Only * ?
				# and [ : a # ^ or ~ inside a directory's name is plain text to the remote shell, and such a directory is offered, as in 6.49)
				_mssh_complete_item=$PREFIX
				if [[ $PREFIX == */* ]]; then
					_mssh_complete_read=${${PREFIX%/*}//\\?}
					[[ $_mssh_complete_read == *[\$\`\{\(\)]* || -z $compstate[pattern_match] && $_mssh_complete_read == *[\*\?\[]* ]] && return 0
					# (and directories that leave a quote open, 'zzd/zz': the directories go back as typed, the name without the quote's end)
					_mssh_complete_inner_quote "${PREFIX%/*}" && return 0
				fi
				PREFIX=${${(qqq)${(Q)PREFIX}}[2,-2]}
				# (the command's own compset -q (gcc's, sh -c's) reads this word in the double quote, where the remote shell's \' and \" are
				# quotes of its own: the same fault as above for a backslash inside one, so the same test)
				_mssh_complete_qfault "$PREFIX" && return 0
				# (2. the ~ that zsh's completion expands where a file name starts, as it did in 6.46: at the word's start, after the = of an
				# option or a value, after a one-letter option. Whether the remote shell expands it there is its own (bash does after a name's =,
				# dd's if=~/, not after -I or an option's =; dash and zsh do not): it stays as typed. zsh's completion reads no ~ in a double
				# quote, so a ~/, ~name/, ~+/ or a named directory goes as a parameter holding its directory, which it does expand, and the
				# directories typed go back in front of each name (~alice/ stays as typed).
				# A name that is none stays: a user of the hosts, not of this machine, which zsh's nomatch makes an error that aborts the
				# completion. A ~ that the remote shell reads as written (\~, '~') is a name at the word's start, which zsh reads so there;
				# after an = nothing is offered: dd's completion (_tilde_files) expands a ~ in any quote, and would write this machine's home
				# into the remote command)
				local -a match mbegin mend
				if [[ $PREFIX == (#b)(|[^=/[:space:]]##=|-[[:alpha:]])(\~[^/]#)(|/*) ]]; then
					if [[ $_mssh_complete_item == "$match[1]$match[2]"* ]]; then
						if [[ -n $match[3] ]]; then
							() { setopt local_options no_nomatch; _mssh_complete_tilde=${~match[2]} }
							[[ $_mssh_complete_tilde == "$match[2]" ]] || PREFIX=$match[1]\$_mssh_complete_tilde${PREFIX#"$match[1]$match[2]"}
						fi
					elif [[ $match[1] == *= ]]; then
						return 0
					fi
				fi
			fi
		fi
		(( _mssh_complete_offset = CURRENT - _mssh_complete_dcword ))
		# (in a command typed as words, the first two are mssh and its hosts. A $(...) in the word at the cursor is a part of one word to zsh and
		# several to the engine: counted back by those, the command began at mssh itself, which completed itself anew up to zsh's limit)
		if (( _mssh_complete_offset >= (_mssh_complete_qcommand ? 1 : 3) )); then
			words=("${(@)words[_mssh_complete_offset,-1]}")
			(( CURRENT = CURRENT - _mssh_complete_offset + 1 ))
			if [[ $_mssh_complete_what == names ]]; then
				# (what goes in must keep the words typed before the word at the cursor, and its quote: _mssh_complete_keep_head, once the
				# completion system has decided. Beside mssh's own words the whole text typed is kept: _mssh)
				if [[ -n $QIPREFIX$IPREFIX ]]; then
					typeset -g _mssh_complete_kept_head=$QIPREFIX$IPREFIX _mssh_complete_kept_word=$PREFIX _mssh_complete_kept_line=$CURSOR:$BUFFER
					(( ${comppostfuncs[(Ie)_mssh_complete_keep_head]} )) || comppostfuncs+=(_mssh_complete_keep_head)
				fi
				# (the text the command is handed before its word: a call with -U that gives none of it back gets it, _mssh_complete_compadd)
				local _mssh_complete_handed=$IPREFIX
				# (a command typed as a path goes by its name alone, but for one in a system folder, and a word that holds a command for the remote
				# shell goes quoted, as plain text: as in the bash glue)
				(( CURRENT > 1 )) && [[ $words[1] != (/(bin|etc|opt|sbin|usr)/*|*/) ]] && words[1]=${words[1]##*/}
				for (( _mssh_complete_offset = 1; _mssh_complete_offset <= $#words; _mssh_complete_offset++ )); do
					[[ ${words[_mssh_complete_offset]//\\?/} == *(\`|[\$\<\>=]\()* ]] && words[_mssh_complete_offset]=${(q)words[_mssh_complete_offset]}
				done
				_normal
				# _normal has done what zsh does for the remote command: without this, _dispatch goes on to the
				# post-pattern completions (python-argcomplete's `#compdef -P *`), which add local file names
				_compskip=all
			fi
		fi
	fi
	[[ $_mssh_complete_what == default ]] && _default "$@"
	return 0
}

_mssh_complete_local_word() {
	# with no answer from the engine, whether file names are right for the word at the cursor: the first word, a word the engine would
	# read as hosts, and the value of one of mssh's file options (the word after it, or after its =, not after a --, which ends mssh's
	# options). Elsewhere, which the glue cannot tell without the engine, it may be a remote command's word or a password
	local -a _mssh_complete_named
	_mssh_complete_named=(@FILE_OPTIONS@)
	local _mssh_complete_word=$words[CURRENT-1]
	if [[ $words[CURRENT] == -*=* ]]; then
		_mssh_complete_word=${words[CURRENT]%%=*}
	elif (( CURRENT == 2 )); then
		[[ $words[2] != -* ]]
		return
	fi
	# (behind two words side by side that are no options: a name with a character that is not plain stays out)
	local MATCH MBEGIN MEND
	local -a match mbegin mend
	[[ " ${${(j: :)words[2,CURRENT-1]}//[\"\']/}" =~ '@TWO_WORDS@' ]] && _mssh_complete_plainly=1
	(( ${_mssh_complete_named[(Ie)$_mssh_complete_word]} && ! ${${(@)words[2,CURRENT-1]}[(Ie)--]} ))
}

_mssh_complete_blank() {
	# whether $1 holds whitespace as mssh splits its command words (Python's str.split): [[:space:]] leaves out the
	# separators \x1c to \x1f and, in glibc, the no-break spaces U+00A0, U+2007 and U+202F. The others as their UTF-8
	# bytes, each on its own (zsh's brackets miss a byte it stores escaped, as \xa0)
	local _mssh_complete_one
	[[ $1 == *[$'\t\n\v\f\r\x1c\x1d\x1e\x1f ']* ]] && return 0
	for _mssh_complete_one in $'\xc2\x85' $'\xc2\xa0' $'\xe1\x9a\x80' $'\xe2\x80\x80' $'\xe2\x80\x81' $'\xe2\x80\x82' \
		$'\xe2\x80\x83' $'\xe2\x80\x84' $'\xe2\x80\x85' $'\xe2\x80\x86' $'\xe2\x80\x87' $'\xe2\x80\x88' $'\xe2\x80\x89' \
		$'\xe2\x80\x8a' $'\xe2\x80\xa8' $'\xe2\x80\xa9' $'\xe2\x80\xaf' $'\xe2\x81\x9f' $'\xe3\x80\x80'; do
		[[ $1 == *$_mssh_complete_one* ]] && return 0
	done
	return 1
}

_mssh_complete_typed_dirs() {
	# whether $1, the directories (-p) of a call of _mssh_complete_compadd, are the ones PREFIX starts with, read as typed: the same
	# text, or inside backticks (PREFIX read once more there: _mssh_complete_in_word) the same names, each one written for this shell
	# or for the remote shell (zzd\&x/ for zzd\\\&x/), and not ones zsh completed (zzd&x/ for zzd/)
	[[ $PREFIX == "$1"* ]] && return 0
	(( ${_mssh_complete_ticked:-0} )) || return 1
	emulate -L zsh
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	setopt extended_glob
	local -a _mssh_complete_given _mssh_complete_typed
	local _mssh_complete_one _mssh_complete_remote
	local -i _mssh_complete_at
	_mssh_complete_given=("${(@s:/:)1}")
	_mssh_complete_typed=("${(@s:/:)PREFIX}")
	for (( _mssh_complete_at = 1; _mssh_complete_at < $#_mssh_complete_given; _mssh_complete_at++ )); do
		_mssh_complete_one=${(Q)_mssh_complete_given[_mssh_complete_at]}
		_mssh_complete_remote=${_mssh_complete_one//(#m)[][\"\'\\\$\`\|\&\;\<\>\(\)\!\*\?\{\}\#]/\\$MATCH}
		[[ ${(Q)_mssh_complete_typed[_mssh_complete_at]} == ("$_mssh_complete_one"|"$_mssh_complete_remote") ]] || return 1
	done
}

_mssh_complete_tick_read() {
	# $1 as this shell reads the text inside backticks before the command in them, into _mssh_complete_read of _mssh: a backslash before
	# \, ` or $ goes
	emulate -L zsh
	setopt extended_glob
	_mssh_complete_read=${1//(#b)\\([\\\`\$])/$match[1]}
}

_mssh_complete_inner_quote() {
	# whether $1, a quoted command's text as the remote shell reads it, ends inside a quote of its own: ', ", $'...' or a backtick. A
	# backslash takes the next character (outside single quotes); inside backticks only a backslash and the next backtick count
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	local _mssh_complete_quote= _mssh_complete_outer= _mssh_complete_nul=$'\0'
	local -a _mssh_complete_parts
	local -i _mssh_complete_at
	[[ $1 == *[\'\"\`]* ]] || return 1
	_mssh_complete_parts=("${(@ps:\0:)${1//(#m)[\\\"\'\`\$]/$_mssh_complete_nul$MATCH$_mssh_complete_nul}}")
	for (( _mssh_complete_at = 2; _mssh_complete_at <= $#_mssh_complete_parts; _mssh_complete_at += 2 )); do
		case $_mssh_complete_quote$_mssh_complete_parts[_mssh_complete_at] in
			(s\'|c\'|d\") _mssh_complete_quote= ;;
			(o\`) _mssh_complete_quote=$_mssh_complete_outer ;;
			(\\|[cdo]\\) [[ -z $_mssh_complete_parts[_mssh_complete_at+1] ]] && (( _mssh_complete_at += 2 )) ;;
			(\") _mssh_complete_quote=d ;;
			(\') _mssh_complete_quote=s ;;
			(\`|d\`) _mssh_complete_outer=$_mssh_complete_quote; _mssh_complete_quote=o ;;
			(\$) [[ -z $_mssh_complete_parts[_mssh_complete_at+1] && $_mssh_complete_parts[_mssh_complete_at+2] == \' ]] &&
				_mssh_complete_quote=c && (( _mssh_complete_at += 2 )) ;;
		esac
	done
	[[ -n $_mssh_complete_quote ]]
}

_mssh_complete_qfault() {
	# whether $1, text in a double quote, holds a backslash inside a quote of its own, ' or \", other than the one of \$ or \`, or of a \" that
	# closes the quote: zsh's own compset -q writes outside its memory for such a word, or the line wrong (ccat for cat), 5.0.2 to 5.9, with or
	# without mssh: limitations. One after such a quote, "cat 'a' b\\c 'zz, is none
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	local _mssh_complete_quote= _mssh_complete_nul=$'\0'
	local -a _mssh_complete_parts
	local -i _mssh_complete_at
	[[ $1 == *\\* ]] || return 1
	# (the runs between them at the odd places, maybe empty, and at the even ones a ' or a backslash with the character after it)
	_mssh_complete_parts=("${(@ps:\0:)${1//(#m)(\\?|\\|\')/$_mssh_complete_nul$MATCH$_mssh_complete_nul}}")
	for (( _mssh_complete_at = 2; _mssh_complete_at <= $#_mssh_complete_parts; _mssh_complete_at += 2 )); do
		case $_mssh_complete_quote$_mssh_complete_parts[_mssh_complete_at] in
			(s\'|d\\\") _mssh_complete_quote= ;;
			(\') _mssh_complete_quote=s ;;
			(\\\") _mssh_complete_quote=d ;;
			([sd]\\[\$\`]) ;;
			([sd]\\*) return 0 ;;
		esac
	done
	return 1
}

_mssh_complete_dq_read() {
	# $1, text typed in a double quote, as that quote reads it, into _mssh_complete_read of _mssh; a $ or a backtick stays
	emulate -L zsh
	setopt extended_glob
	_mssh_complete_read=${1//(#b)\\([\\\$\`\"])/$match[1]}
}

_mssh_complete_quote_in() {
	# $1 quoted as a word of -Q goes in, into _mssh_complete_inq of _mssh_complete_compadd: for the quote open in the word (a
	# quoted argument), else with backslashes. In a double quote with bang_hist on (_mssh_complete_banging of _mssh_complete_compadd,
	# _mssh_complete_bang of _mssh) each ! goes outside it: _mssh_complete_banged
	case $_mssh_complete_open in
		(\")
			_mssh_complete_inq=${${(qqq)1}[2,-2]}
			(( ${_mssh_complete_banging-${_mssh_complete_bang:-0}} )) && [[ $_mssh_complete_inq == *\!* ]] && _mssh_complete_banged
			;;
		(\') _mssh_complete_inq=${${(qq)1}[2,-2]} ;;
		(\$\') _mssh_complete_inq=${${(qqqq)1}[3,-2]} ;;
		(*) _mssh_complete_inq=${(q)1} ;;
	esac
}

_mssh_complete_split_keep() {
	# for _mssh_complete_compadd, one call's names of a value the command split after a quote at an =, for _mssh_complete_add_split: $1 the
	# suffix they get (- for the call's own), $2 and $3 the names of the arrays of its names and of their descriptions
	local -a _mssh_complete_kept_given _mssh_complete_kept_names _mssh_complete_kept_shown
	_mssh_complete_kept_names=("${(@P)2}")
	_mssh_complete_kept_shown=("${(@P)3}")
	(( $#_mssh_complete_kept_names )) || return 0
	_mssh_complete_kept_given=("${_mssh_complete_bare[@]}")
	(( _mssh_complete_hidden_bare )) && _mssh_complete_kept_given[_mssh_complete_hidden_bare]=
	[[ $1 == - ]] || _mssh_complete_kept_given+=(-S "$1")
	_mssh_complete_split+=("$_mssh_complete_shown_bare" "$#_mssh_complete_kept_given" "${_mssh_complete_kept_given[@]}" "$#_mssh_complete_kept_names"
		"${_mssh_complete_kept_names[@]}" "$#_mssh_complete_kept_shown" "${_mssh_complete_kept_shown[@]}")
}

_mssh_complete_compadd() {
	# compadd while the completion of a remote command runs (_mssh_complete_delegating of _mssh), and for a copy's path on the remote
	# host (_mssh_complete_theirs), whose names go in as they come but for the directories (below). A function of this shell's
	# own is left out, as in the bash glue (_mssh_complete_delegate): no command on the remote host (_normal's command names
	# gave the glue's _mssh_complete_take_ctrl_r): by name, a leading underscore (zsh's completion functions, the glue's and
	# the plugins') or what compinit and the glue autoload, unless a file here or a command on PATH has the name; the
	# operator's other functions and the aliases stay. Typed as words (_mssh_complete_remoting, a quoted argument's too) its
	# words also go in as mssh's remote command needs them, as in the bash glue (_mssh_complete_remote). A word holding whitespace is
	# left out (mssh would run each command word as a command of its own), unless the call only filters an array (-D,
	# which keeps it in step with the words), and one holding a character the remote shell reads is quoted for it first:
	# zza&b goes in as zza\\\&b (a word of -Q is quoted already: unquoted first). Such a word goes in without -f, whose
	# mark looks for the name as changed and finds no file (zsh then adds no space): a directory among them gets its / here.
	# The directories before the word (-p) that zsh wrote itself, not as typed, are quoted for the remote shell too
	# (zzd\\\&x/ for zzd&x/). Inside backticks (_mssh_complete_ticked) every word gets the level they read (_mssh_complete_tick),
	# mssh's own names too. The words of -a and -k are taken from their arrays. A call storing its matches (-O, -A)
	# goes on as it came, as every call does outside _mssh: what it stores reaches the line only through another call
	# (compadd -a), which comes here. Then the compadd there was: fzf-tab's, the builtin
	if (( ! ${#_mssh_complete_texts} && ! ${_mssh_complete_beside:-0} && ! ${_mssh_complete_theirs:-0} && ! ${_mssh_complete_plainly:-0} && ! ${_mssh_complete_dq:-0} && ! ${_mssh_complete_ticked:-0} )) &&
		[[ ${_mssh_complete_bang:-0} == 0 || ${_mssh_complete_open-} != \" ]]; then
		_mssh_complete_next_compadd "$@"
		return
	fi
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	local -i _mssh_complete_dq=${_mssh_complete_dq:-0} _mssh_complete_ticked=${_mssh_complete_ticked:-0}
	local _mssh_complete_open=${_mssh_complete_open-}
	# (zsh's own _multi_parts and _sep_parts, git's and tar's, filter their names by the builtin itself, whose anchors stay for the whole TAB: calls
	# without them then lost the line's last part)
	(( ${funcstack[(I)_(multi|sep)_parts]} && ${_mssh_complete_beside:-0} )) && _mssh_complete_beside=0 _mssh_complete_parted=1
	# (nor any in the file names of a value after a quote at an =, split by the command's completion, below: with a directory and a file that go on, the
	# start they share left the value typed off the line, make CFLAGS="-I)
	[[ -n ${_mssh_complete_lead-} && $IPREFIX != *"$_mssh_complete_lead"* ]] && (( ${funcstack[(I)_path_files]} )) && _mssh_complete_beside=1
	# (a compset -q of the command's own, _gcc's for make CFLAGS=, _cmdstring's for sh -c, where zsh keeps the quote of a quoted command
	# and the glue split it (_mssh_complete_qkept): QIPREFIX has grown since the split. zsh then holds two quote levels, the command's and
	# the double quote's, and the remote shell's, which the glue stands for, lies between them: only text that reads the same at every level
	# goes in here. The text the command moved to QIPREFIX, which zsh writes back as it is, must be the text typed (CFLAGS=-O2 for a typed
	# CFLAGS=-O2\\ is not), and every name must need no quoting (below). Otherwise nothing goes in from this call, zsh's default file names
	# do not stand in, which the command would read again, and _mssh takes the word through compset -q in a second pass, as in 6.46, where
	# zsh writes every level itself. In a word holding an expansion, where zsh keeps no quote, the command is given the double quote's reading,
	# a blank still escaped, which goes back as the same word, as in 6.46)
	local -i _mssh_complete_nested=0
	(( ${_mssh_complete_qkept:-0} && ${#_mssh_complete_dq_parts} )) && [[ $QIPREFIX != "${_mssh_complete_dq_quote-}" ]] && _mssh_complete_nested=1
	# (a word the second pass may take: every call of the first pass is left for it, filters too, whose matchers left the second pass's names
	# cut back to CFLAGS=)
	if (( _mssh_complete_nested )) && [[ -n ${_mssh_complete_pass2-} ]]; then
		(( _mssh_complete_resplit )) || _mssh_complete_resplit=1
		_mssh_complete_nodefault=1
		return 1
	fi
	if (( _mssh_complete_nested )) && [[ $_mssh_complete_dq_typed != "${QIPREFIX#"$_mssh_complete_dq_quote"}$IPREFIX"* ]]; then
		_mssh_complete_nodefault=1
		return 1
	fi
	local -a _mssh_complete_opts _mssh_complete_bare _mssh_complete_in _mssh_complete_out _mssh_complete_changed _mssh_complete_dirs
	local -a _mssh_complete_shown _mssh_complete_kept _mssh_complete_parts _mssh_complete_typed _mssh_complete_heads _mssh_complete_named _mssh_complete_had _mssh_complete_described
	local _mssh_complete_arg _mssh_complete_letter _mssh_complete_name _mssh_complete_value _mssh_complete_prefix= _mssh_complete_word
	local _mssh_complete_flags _mssh_complete_plainflags _mssh_complete_inq _mssh_complete_moved _mssh_complete_ends=
	local -i _mssh_complete_at=1 _mssh_complete_char _mssh_complete_quoted=0 _mssh_complete_arrays=0 _mssh_complete_filter=0
	local -i _mssh_complete_plain=0 _mssh_complete_file=0 _mssh_complete_shown_at=0 _mssh_complete_shown_bare=0 _mssh_complete_hidden_at=0 _mssh_complete_index
	local -i _mssh_complete_hidden_bare=0 _mssh_complete_rc=1 _mssh_complete_keys=0 _mssh_complete_suffixed=0 _mssh_complete_listing=0 _mssh_complete_atcommand=0
	local -i _mssh_complete_at_equals=0 _mssh_complete_unmatched=0 _mssh_complete_ipre_given=0
	[[ $curcontext == *:-command-:* ]] && _mssh_complete_atcommand=1
	# (how the words of this call reach the line: written for it already, with -Q, or raw, which zsh writes: _mssh_complete_tick)
	local _mssh_complete_tickas=raw
	# (a word of a double-quoted one holding an expansion, _mssh_complete_dq of _mssh, where zsh keeps no quote: words close it,
	# unless directories or a call with a suffix of its own, as zsh does where it keeps the quote; a changed word is written
	# for the quote here, zsh would backslash it)
	local -a _mssh_complete_closing _mssh_complete_closing_opts
	# its options, up to - or --, or the first word: a letter taking a value takes the rest of its word, or the next word.
	# They are written again without -a (the words are given as words) and, for the changed words, without -f
	while (( _mssh_complete_at <= $# )); do
		_mssh_complete_arg=${argv[_mssh_complete_at]}
		if [[ $_mssh_complete_arg == (-|--) ]]; then
			(( _mssh_complete_at++ ))
			break
		fi
		[[ $_mssh_complete_arg == -?* ]] || break
		_mssh_complete_flags=-
		_mssh_complete_plainflags=-
		for (( _mssh_complete_char = 2; _mssh_complete_char <= $#_mssh_complete_arg; _mssh_complete_char++ )); do
			_mssh_complete_letter=${_mssh_complete_arg[_mssh_complete_char]}
			# -o (zsh 5.9) takes a value only when one follows that names an order
			if [[ $_mssh_complete_letter == [FPSpsiIWdJXxVrRDOAEM] || ( $_mssh_complete_letter == o && ( $_mssh_complete_char -lt $#_mssh_complete_arg ||
				${argv[_mssh_complete_at+1]-} == (match|nosort|numeric|reverse)(,(match|nosort|numeric|reverse))# ) ) ]]; then
				# (written again with the value as a word of its own, also when it came in the same word)
				_mssh_complete_value=${_mssh_complete_arg[_mssh_complete_char+1,-1]}
				if [[ -z $_mssh_complete_value ]]; then
					(( _mssh_complete_at++ ))
					_mssh_complete_value=${argv[_mssh_complete_at]}
				fi
				# (_mssh_complete_beside: every call, one that filters too, goes in with the m: and M: parts of its matcher alone. At the anchors of the
				# others zsh cuts the lines it compares, and a name that starts with the text typed needs none of them)
				[[ $_mssh_complete_letter == M ]] && (( ${_mssh_complete_beside:-0} )) && _mssh_complete_value=${(j: :)${(M)${(s: :)_mssh_complete_value}:#[mM]:*}}
				_mssh_complete_opts+=("$_mssh_complete_flags$_mssh_complete_letter" "$_mssh_complete_value")
				_mssh_complete_bare+=("$_mssh_complete_plainflags$_mssh_complete_letter" "$_mssh_complete_value")
				_mssh_complete_flags=
				if [[ $_mssh_complete_letter == d ]]; then
					_mssh_complete_shown_at=$#_mssh_complete_opts
					_mssh_complete_shown_bare=$#_mssh_complete_bare
				fi
				if [[ $_mssh_complete_letter == p ]]; then
					_mssh_complete_hidden_at=$#_mssh_complete_opts
					_mssh_complete_hidden_bare=$#_mssh_complete_bare
				fi
				[[ $_mssh_complete_letter == [iI] ]] && _mssh_complete_ipre_given=1
				# (a -P or -p value that starts with the text handed to the command puts it back itself: _pids, kill's and top -p's
				# pids, zsh 5.1 and later, -P "$IPREFIX" -S "$ISUFFIX" -U)
				[[ $_mssh_complete_letter == [Pp] && -n ${_mssh_complete_handed-} && $_mssh_complete_value == "$_mssh_complete_handed"* ]] && _mssh_complete_ipre_given=1
				case $_mssh_complete_letter in
					(D) _mssh_complete_filter=1 ;;
					(S) _mssh_complete_suffixed=1; _mssh_complete_ends=$_mssh_complete_value ;;
					([OA]) _mssh_complete_plain=1 ;;
					(W) _mssh_complete_prefix=$_mssh_complete_value ;;
				esac
				break
			fi
			case $_mssh_complete_letter in
				(Q) _mssh_complete_quoted=1 ;;
				(U) _mssh_complete_unmatched=1 ;;
				(a) _mssh_complete_arrays=1; continue ;;
				(k) _mssh_complete_keys=1; continue ;;
				(f) _mssh_complete_file=1 ;;
			esac
			_mssh_complete_flags+=$_mssh_complete_letter
			[[ $_mssh_complete_letter == f ]] || _mssh_complete_plainflags+=$_mssh_complete_letter
		done
		# (a word of flags alone ends here; one with a value was written above, and its flags with it)
		if [[ -n $_mssh_complete_flags ]]; then
			[[ $_mssh_complete_flags == - ]] || _mssh_complete_opts+=("$_mssh_complete_flags")
			[[ $_mssh_complete_plainflags == - ]] || _mssh_complete_bare+=("$_mssh_complete_plainflags")
		fi
		(( _mssh_complete_at++ ))
	done
	# (a remote option's value in a double quote, sort --output="zz: read off the option, which the command's completion moved to
	# IPREFIX, it goes in that quote, as a word of the double quote that zsh keeps no quote for. A filter compares with the word as zsh
	# reads it, the remote shell's word quoted for no quote, as with none: the directory typed zzd\\&x/ was no zzd&x. The completion
	# may have moved part of the value too, ps --format="pid,us its pid,: the quote goes before that part, which is written for it
	# (zsh holds it written for no quote: the backslashes a double quote needs no more go, taken in pairs, so \\ stays and a\ b is a b;
	# an expansion stays as typed, $HOME this shell's, as without TAB),
	# or the history names beside, which have it, kept only --format= of the line. Not where the quote is there already, mssh's own
	# --file=")
	# (a ~/ typed at the start of a value after an =, quoted or not, that the command's completion expanded in front, dd if=~/zz: back as
	# typed, as without TAB; it went in as this machine's home, and in a quote the remote shell got that path)
	if (( ! ${_mssh_complete_dq:-0} )) && [[ ${_mssh_complete_was_ipre-}${_mssh_complete_was_pre-} == [^=]#=(\"|)\~/* && -n $HOME &&
		$IPREFIX == [^=]#="$HOME"/* ]]; then
		IPREFIX=${IPREFIX%%=*}=\~${IPREFIX#*=$HOME}
	fi
	if (( ! _mssh_complete_filter )) && [[ -n ${_mssh_complete_lead-} && $IPREFIX == *"$_mssh_complete_lead"* && $IPREFIX != *"$_mssh_complete_lead"\"* ]]; then
		_mssh_complete_moved=${IPREFIX##*"$_mssh_complete_lead"}
		IPREFIX=${IPREFIX%"$_mssh_complete_moved"}\"${_mssh_complete_moved//(#m)\\?/${${MATCH[2]:#[\\\$\`\"\!]}:-$MATCH}}
		_mssh_complete_dq=1
		_mssh_complete_open=\"
		_mssh_complete_at_equals=1
	fi
	# (what closes a word of the double quote: the quote and a space, or nothing where zsh keeps the quote of a quoted command; a quote the
	# command opened inside it first, _mssh_complete_inner of _mssh, as typed: ' or \")
	local _mssh_complete_close='" '
	(( ${_mssh_complete_qkept:-0} )) && _mssh_complete_close=
	[[ ${_mssh_complete_inner-} == \' ]] && _mssh_complete_close=\'$_mssh_complete_close
	[[ ${_mssh_complete_inner-} == \" ]] && _mssh_complete_close=\\\"$_mssh_complete_close
	(( _mssh_complete_dq )) && _mssh_complete_closing_opts=(-S "$_mssh_complete_close")
	# (in front of a closing quote nothing goes in behind a name, and the cursor stays there: with no -S zsh puts a blank in, inside the quote)
	(( _mssh_complete_dq )) && [[ -n $QISUFFIX ]] && { _mssh_complete_closing_opts=(-S ''); compstate[to_end]= }
	# (in a quoted command's double quote zsh writes a word of -Q for that quote still: a \ is doubled, and the word is raw)
	(( _mssh_complete_quoted || _mssh_complete_dq )) && _mssh_complete_tickas=written
	(( ${_mssh_complete_qcommand:-0} && ! _mssh_complete_dq )) && [[ $_mssh_complete_open == \" ]] && _mssh_complete_tickas=raw
	# (with bang_hist on, a word holding a ! that goes in a double quote goes in written here, the ! outside the quote:
	# _mssh_complete_banged. Not where zsh writes the words for a quote itself, a quoted command's after compset -q)
	local -i _mssh_complete_banging=0
	(( ${_mssh_complete_bang:-0} && ! ( ${_mssh_complete_qcommand:-0} && ! _mssh_complete_dq ) )) && [[ $_mssh_complete_open == \" ]] && _mssh_complete_banging=1
	if (( _mssh_complete_plain )); then
		(( _mssh_complete_arrays )) && _mssh_complete_opts+=(-a)
		(( _mssh_complete_keys )) && _mssh_complete_opts+=(-k)
		_mssh_complete_next_compadd "${_mssh_complete_opts[@]}" - "${(@)argv[_mssh_complete_at,-1]}"
		return
	fi
	if (( _mssh_complete_keys )); then
		for _mssh_complete_name in "${(@)argv[_mssh_complete_at,-1]}"; do
			_mssh_complete_in+=("${(@kP)_mssh_complete_name}")
			[[ $_mssh_complete_name == functions ]] && _mssh_complete_listing=1
		done
	elif (( _mssh_complete_arrays )); then
		for _mssh_complete_name in "${(@)argv[_mssh_complete_at,-1]}"; do
			_mssh_complete_in+=("${(@P)_mssh_complete_name}")
		done
	else
		_mssh_complete_in=("${(@)argv[_mssh_complete_at,-1]}")
	fi
	# only names that start with the directories typed: those are the remote host's, and zsh's completion of file names takes each one for
	# the start of a name of this machine, and wrote that name over it (mssh h rm sub/zz with subx/zzother here gave subx/zzother, and
	# /etc/cron.d/ with /etc/cron.daily here /etc/cron.daily/). _mssh_complete_under is what the names of the call must start with: the
	# directories typed before the cursor, less those the call puts in front of each itself (-p), all without their backslashes and quotes
	# ((Q) misreads the ' of zzd\\'x/ in a double quote). Where two names here fit a directory typed, zsh completes that one, with the rest
	# of the text typed in SUFFIX. A pattern among the directories, which glob_complete replaces by what it matches, is no directory typed
	local _mssh_complete_under=
	(( ${_mssh_complete_theirs:-0} && ! _mssh_complete_filter )) && _mssh_complete_under=${(M)${${:-$PREFIX$SUFFIX}%"${_mssh_complete_suffix-}"}##*/}
	[[ -n $compstate[pattern_match] && ${_mssh_complete_under#\~} == (|*[^\\])[][*?\#~^\|\<\>\(]* ]] && _mssh_complete_under=
	# (_approximate and _correct, which set _comp_correct: they change what was typed, the directories too, and are left to it, as in 6.78:
	# held to the rule, they lost names and took typed text back)
	[[ -n ${_comp_correct-} ]] && _mssh_complete_under=
	if [[ -n $_mssh_complete_under ]]; then
		_mssh_complete_under=${_mssh_complete_under//[\\\'\"]/}
		_mssh_complete_value=
		(( _mssh_complete_hidden_at )) && _mssh_complete_value=${_mssh_complete_opts[_mssh_complete_hidden_at]//[\\\'\"]/}
		if [[ $_mssh_complete_value == "$_mssh_complete_under"* ]]; then
			_mssh_complete_under=
		else
			# (file names, of which zsh gives only those that fit the word typed: this rule alone refuses them. Where sudo or xargs runs mssh,
			# their own completion, in _arguments, tells zsh that nothing matched, and zsh went on to the completers behind, where one that
			# corrects, or _files, changed the directory typed, or _prefix, which completes without what follows the cursor, cut it.
			# _comp_mesg ends them, as where zsh shows a message in place of names. Only where one of those is still to come: one behind
			# that does none of this, _complete with a matcher of its own, can have names to give)
			(( _mssh_complete_file && $#_mssh_complete_in && ${funcstack[(I)_arguments]} > ${funcstack[(I)_mssh]} )) &&
				[[ -n ${(M)${(@)_completers[_completer_num+1,-1]}:#_(correct|approximate|files|prefix)*} ]] && _comp_mesg=1
			[[ $_mssh_complete_under == "$_mssh_complete_value"* ]] || return 1
			_mssh_complete_under=${_mssh_complete_under#"$_mssh_complete_value"}
			# (none of them does, the user names of chown sub/zz: left out here, not one by one in the loop below, which took zsh 5.0.2 1.0 s
			# for 40,000 names. A call with no names has a message to show)
			[[ $#_mssh_complete_in -eq 0 || -n ${(M)${(@)_mssh_complete_in//[\\\'\"]/}:#"$_mssh_complete_under"*} ]] || return 1
		fi
	fi
	local -i _mssh_complete_splitting=0
	[[ -n ${_mssh_complete_lead-} && $IPREFIX != *"$_mssh_complete_lead"* ]] && (( ! _mssh_complete_filter && ${+_mssh_complete_split} )) && _mssh_complete_splitting=1
	# (mssh's own words that this call has too, or has the directory of, here: each such name goes in by a call of its own, and where that call says
	# that zsh took it (fignore and ignored-patterns hide names, the rules below leave some out), _mssh leaves the word to that match. A call with
	# descriptions, laid out together, stays whole. Only a word that means the name: the history's zz&x or zz* is another command than the file. In a
	# quote of the command's own that is the name as it is, and the word ends with that quote. Not in a call with a suffix of its own, --color=. Where
	# a call of no files, make's targets, has the directory's name, the word below stays. The calls made here look for no words themselves:
	# _mssh_complete_per_name is set, their options can be none, a plain compadd's. A function, as zsh 5.0.2 walks over all the memory a function
	# holds at each step of its loops: with copies of 40,000 names in it the loop below took three times as long at some counts)
	(( ${#_mssh_complete_rests} && ! ${+_mssh_complete_per_name} && ! _mssh_complete_filter )) && [[ $_mssh_complete_ends == (|*' ') ]] && () {
		_mssh_complete_item=${${(Q)PREFIX}#"${(Q)_mssh_complete_opts[_mssh_complete_hidden_at]}"}
		(( _mssh_complete_remoting )) && _mssh_complete_item=${(Q)_mssh_complete_item}
		_mssh_complete_typed=("${_mssh_complete_rests[@]}")
		_mssh_complete_inner_quote "$_mssh_complete_asked_read" && _mssh_complete_typed=("${(@q)${(@)_mssh_complete_rests%[\'\"]}}")
		local _mssh_complete_per_name=
		local -a _mssh_complete_own _mssh_complete_taken
		_mssh_complete_heads=("${_mssh_complete_typed[@]}")
		(( _mssh_complete_file )) && _mssh_complete_heads=("${(@)_mssh_complete_typed%%/*}")
		_mssh_complete_named=("$_mssh_complete_item${(@Q)^_mssh_complete_heads}")
		_mssh_complete_had=("${(@)_mssh_complete_named:*_mssh_complete_in}" "${(@Q)${(@)${(@q)_mssh_complete_named}:*_mssh_complete_in}}")
		for (( _mssh_complete_index = 1; _mssh_complete_index <= $#_mssh_complete_typed; _mssh_complete_index++ )); do
			_mssh_complete_value=$_mssh_complete_heads[_mssh_complete_index]
			_mssh_complete_name=$_mssh_complete_named[_mssh_complete_index]
			if (( ! ${_mssh_complete_had[(Ie)$_mssh_complete_name]} )) || [[ ${_mssh_complete_value//\\?/} == *[[:space:]\*\?\[\{\"\'\$\`\|\&\;\<\>\(\)\!]* ]]; then
				(( ! _mssh_complete_file && ${_mssh_complete_in[(Ie)$_mssh_complete_item${_mssh_complete_value%%/*}]} )) && _mssh_complete_led[_mssh_complete_index]=0
			elif [[ $_mssh_complete_typed[_mssh_complete_index] == "$_mssh_complete_value" || $_mssh_complete_led[_mssh_complete_index] != 0 && -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
				(( _mssh_complete_shown_at )) && _mssh_complete_described+=($_mssh_complete_index) && continue
				_mssh_complete_word=$_mssh_complete_name
				(( ${_mssh_complete_in[(Ie)$_mssh_complete_name]} )) || _mssh_complete_word=${(q)_mssh_complete_name}
				_mssh_complete_own=("${_mssh_complete_opts[@]}")
				# (a directory that is itself such a word goes in as that word, with nothing behind it: a / would stay where a quote is closed, and behind a
				# link's name it means the folder that the link leads to. A word below it stays beside it then. Where mssh's words stand first, with no /
				# typed, only as the one name of the call: else the / is on none of the two. One typed whole goes in as the command's, with zsh's /)
				if (( _mssh_complete_file && ${_mssh_complete_typed[(Ie)$_mssh_complete_value]} && ( _mssh_complete_deep || $#_mssh_complete_in == 1 ) )) &&
					[[ ( -n $_mssh_complete_value || -L $_mssh_complete_prefix$_mssh_complete_name ) && -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
					[[ $_mssh_complete_typed[_mssh_complete_index] == "$_mssh_complete_value"(|/) ]] || continue
					_mssh_complete_own=(-S '' "${_mssh_complete_own[@]}")
					[[ -z $QISUFFIX ]] || compstate[to_end]=
				fi
				# (with a / typed it is listed where mssh's own words are, in front of them, so the name used last stands first again: compadd takes the first
				# group that it is given. A call that names no group keeps it, as zsh lists the names of no group in front of every group)
				(( _mssh_complete_deep )) && [[ -n ${(M)_mssh_complete_own:#-*[JV]} ]] && _mssh_complete_own=(-V mssh "${_mssh_complete_own[@]}")
				# (once a name: 1,500 names of the history below one directory here took twice the time of a first TAB on 5.0.2)
				{ (( ${_mssh_complete_taken[(Ie)$_mssh_complete_name]} )) || _mssh_complete_compadd "${_mssh_complete_own[@]}" - "$_mssh_complete_word" } &&
					_mssh_complete_led[_mssh_complete_index]=1 && _mssh_complete_taken+=("$_mssh_complete_name" "$_mssh_complete_word")
			fi
		done
		(( $#_mssh_complete_taken )) && _mssh_complete_rc=0 && _mssh_complete_in=("${(@)_mssh_complete_in:|_mssh_complete_taken}")
	}
	(( _mssh_complete_rc || $#_mssh_complete_in )) || return 0
	# (a value after a quote at an = that the command's completion split into words of its own (compset -q, as _gcc does for make
	# CFLAGS="-O): its names reach here without the lead and the quote, and zsh would write them CFLAGS=-ggdb, the quote gone, and
	# quote them again for the double quote. Each call is kept for _mssh (_mssh_complete_add_split), which puts the names in the quote
	# typed, with its own options (its matcher: -M of _gcc makes -Wno-unused-par -Wunused-parameter; its suffix: -qS= of -march=): the
	# names written for the remote shell, as a word typed as words is (the blank and the quoting below), and for the quote)
	if (( _mssh_complete_splitting )); then
		# (beside mssh's own words file names alone: gcc's options, -O0 and the others for CFLAGS="-O, stopped TAB before the one used last time)
		(( $#_mssh_complete_texts && ! _mssh_complete_file )) && return 1
		# (a call whose IPREFIX and PREFIX are not the end of the value typed, _arguments': IPREFIX -march= for the typed -marc, gave names
		# that zsh does not match to the word, native: they stay out, as for zsh, and not as -march=native, which they would be here)
		[[ $_mssh_complete_split_typed == *"${(Q)IPREFIX}$PREFIX" ]] || return 1
		local _mssh_complete_dirpart= _mssh_complete_ipre=${(Q)IPREFIX} _mssh_complete_remote _mssh_complete_unwritten
		local -a _mssh_complete_written _mssh_complete_written_shown _mssh_complete_subdirs _mssh_complete_subdirs_shown
		(( _mssh_complete_hidden_at )) && _mssh_complete_dirpart=${(Q)_mssh_complete_opts[_mssh_complete_hidden_at]}
		(( _mssh_complete_shown_at )) && _mssh_complete_shown=("${(@P)_mssh_complete_opts[_mssh_complete_shown_at]}")
		_mssh_complete_open=\"
		_mssh_complete_banging=${_mssh_complete_bang:-0}
		for (( _mssh_complete_index = 1; _mssh_complete_index <= $#_mssh_complete_in; _mssh_complete_index++ )); do
			_mssh_complete_word=$_mssh_complete_in[_mssh_complete_index]
			(( _mssh_complete_quoted )) && _mssh_complete_word=${(Q)_mssh_complete_word}
			[[ ${_mssh_complete_word//[\\\'\"]/} == "$_mssh_complete_under"* ]] || continue
			_mssh_complete_unwritten=$_mssh_complete_word
			_mssh_complete_name=$_mssh_complete_ipre$_mssh_complete_dirpart$_mssh_complete_word
			_mssh_complete_blank "$_mssh_complete_name" && continue
			(( ${_mssh_complete_plainly:-0} )) && [[ $_mssh_complete_name == *[^[:alnum:]/._+,@%=:-]* ]] && _mssh_complete_nodefault=1 && continue
			_mssh_complete_remote=${_mssh_complete_name//(#m)[][\"\'\\\$\`\|\&\;\<\>\(\)\!\*\?\{\}\#]/\\$MATCH}
			[[ $_mssh_complete_remote == '~'* ]] && _mssh_complete_remote=\\$_mssh_complete_remote
			_mssh_complete_quote_in "$_mssh_complete_remote"
			_mssh_complete_word=${_mssh_complete_inq//\\\\\\!/\\!}
			# (a directory goes in with its own suffix, a /, as the others do: with it in the name, two directories had no common start)
			if (( _mssh_complete_file && ! _mssh_complete_suffixed )) && [[ -d $_mssh_complete_prefix$_mssh_complete_unwritten ]]; then
				_mssh_complete_subdirs+=("$_mssh_complete_word")
				(( _mssh_complete_shown_at )) && _mssh_complete_subdirs_shown+=("$_mssh_complete_shown[_mssh_complete_index]")
			else
				_mssh_complete_written+=("$_mssh_complete_word")
				(( _mssh_complete_shown_at )) && _mssh_complete_written_shown+=("$_mssh_complete_shown[_mssh_complete_index]")
			fi
		done
		(( _mssh_complete_suffixed )) && _mssh_complete_name=- || _mssh_complete_name=
		_mssh_complete_split_keep "$_mssh_complete_name" _mssh_complete_written _mssh_complete_written_shown
		_mssh_complete_split_keep / _mssh_complete_subdirs _mssh_complete_subdirs_shown
		return $(( _mssh_complete_rc && ! $#_mssh_complete_written && ! $#_mssh_complete_subdirs ))
	fi
	# directories read from the double quote (_mssh_complete_dq_parts of _mssh) and left as they are: their text as typed goes in front,
	# for this call (zsh puts both back when this function returns). -p must start the word, which holds them as read: written for the
	# quote, zsh matched no name (a $, a backtick, a ")
	if (( _mssh_complete_hidden_at && $#_mssh_complete_dq_parts )) && [[ -n $_mssh_complete_opts[_mssh_complete_hidden_at] ]] &&
		_mssh_complete_typed_dirs "$_mssh_complete_opts[_mssh_complete_hidden_at]"; then
		_mssh_complete_parts=("${(@s:/:)_mssh_complete_opts[_mssh_complete_hidden_at]}")
		# (less what the command's own compset has moved to IPREFIX since: dd's if=, ssh's -i. The directories of -p are the last ones typed:
		# the ones before are in IPREFIX, dd's if=~/ with them, which a ~ restored there made twice. Counted with QIPREFIX: a compset -q of the
		# command's own, _gcc's for make CFLAGS=, moves IPREFIX there)
		_mssh_complete_item=${(j:/:)_mssh_complete_dq_parts[-$#_mssh_complete_parts,-2]}
		_mssh_complete_moved=${${:-$QIPREFIX$IPREFIX}[_mssh_complete_dq_ipre+1,-1]}
		# (where the text moved is not the start of the word typed, the directories would go in after it, the text twice: inside backticks,
		# 'make CFLAGS=-Izzd\\\&x/zz, where _gcc's compset -q moves the whole word. Nothing goes in there. In a double-quoted word holding an
		# expansion the command is given the text as the double quote reads it, and moves that, which zsh writes back as it is: the text typed
		# whose reading it is comes off, "echo $USER; make CFLAGS=-O2\\ -Isub/ with CFLAGS=-O2\ -I moved, where the double quote reads the
		# two alike. Where it reads them otherwise, \$ written back for a typed \\\$, nothing goes in)
		if [[ ${(j:/:)_mssh_complete_dq_parts} == "$_mssh_complete_moved"* ]]; then
			_mssh_complete_item=${_mssh_complete_item#"$_mssh_complete_moved"}
		else
			_mssh_complete_index=-1
			if (( _mssh_complete_dq && ! ${_mssh_complete_qkept:-0} && ! _mssh_complete_ticked )); then
				_mssh_complete_dq_read "$_mssh_complete_moved"
				if [[ $_mssh_complete_read == "$_mssh_complete_moved" ]]; then
					for (( _mssh_complete_index = $#_mssh_complete_item; _mssh_complete_index >= 0; _mssh_complete_index-- )); do
						_mssh_complete_dq_read "${_mssh_complete_item[1,_mssh_complete_index]}"
						[[ $_mssh_complete_read == "$_mssh_complete_moved" ]] && break
					done
				fi
			fi
			if (( _mssh_complete_index < 1 )); then
				_mssh_complete_nodefault=1
				return 1
			fi
			_mssh_complete_item=${_mssh_complete_item[_mssh_complete_index+1,-1]}
		fi
		IPREFIX+=$_mssh_complete_item/
		repeat $(( $#_mssh_complete_parts - 1 )); do PREFIX=${PREFIX#*/}; done
		_mssh_complete_opts[_mssh_complete_hidden_at]=
		_mssh_complete_bare[_mssh_complete_hidden_bare]=
	elif (( _mssh_complete_hidden_at && ( _mssh_complete_remoting && _mssh_complete_quoted || _mssh_complete_dq && ! _mssh_complete_remoting ) )); then
		# each directory of -p that is not the one typed in its place (zsh completed or quoted it) as the remote shell reads it; in a
		# double quote with an expansion, mssh's own names too: -p is written for no quote there, and the next TAB went in as
		# "$PWD/zzd\ x/in1", a literal backslash, for a directory "zzd x"
		_mssh_complete_parts=("${(@s:/:)_mssh_complete_opts[_mssh_complete_hidden_at]}")
		_mssh_complete_typed=("${(@s:/:)PREFIX}")
		for (( _mssh_complete_index = 1; _mssh_complete_index < $#_mssh_complete_parts; _mssh_complete_index++ )); do
			[[ $_mssh_complete_parts[_mssh_complete_index] == "$_mssh_complete_typed[_mssh_complete_index]" ]] && continue
			_mssh_complete_name=${(Q)_mssh_complete_parts[_mssh_complete_index]}
			if (( _mssh_complete_remoting )); then
				_mssh_complete_value=${_mssh_complete_name//(#m)[][\"\'\\\$\`\|\&\;\<\>\(\)\!\*\?\{\}\#]/\\$MATCH}
				[[ $_mssh_complete_value == '~'* ]] && _mssh_complete_value=\\$_mssh_complete_value
			else
				_mssh_complete_value=$_mssh_complete_name
			fi
			if (( ! _mssh_complete_remoting )) || [[ $_mssh_complete_value != "$_mssh_complete_name" ]]; then
				_mssh_complete_quote_in "$_mssh_complete_value"
				_mssh_complete_parts[_mssh_complete_index]=$_mssh_complete_inq
			fi
		done
		_mssh_complete_opts[_mssh_complete_hidden_at]=${(j:/:)_mssh_complete_parts}
		_mssh_complete_bare[_mssh_complete_hidden_bare]=${(j:/:)_mssh_complete_parts}
		# (after a quote at a remote option's =, zsh matches -p with the word as it reads it, quoted for no quote, and found no name: the
		# directories go in front as written for the quote, as the ones read from the double quote above)
		if (( _mssh_complete_at_equals )); then
			IPREFIX+=${(j:/:)_mssh_complete_parts}
			PREFIX=${(j:/:)_mssh_complete_typed[$#_mssh_complete_parts,-1]}
			_mssh_complete_opts[_mssh_complete_hidden_at]=
			_mssh_complete_bare[_mssh_complete_hidden_bare]=
		fi
	fi
	# (where zsh keeps the double quote of a quoted command, it matches a word of -Q with PREFIX as it stands: PREFIX is written as the
	# words are, so that a name typed otherwise, \~zz for ~zzt, is found)
	if (( ${_mssh_complete_qkept:-0} && ! _mssh_complete_filter )) && [[ -n $PREFIX && $PREFIX != */* ]]; then
		_mssh_complete_quote_in "${(q)${(Q)PREFIX}}"
		PREFIX=$_mssh_complete_inq
		# (inside backticks, a word typed written for them already, as the names go in, is that: a later TAB on zzs\\\\\\\$v, which read
		# zzs\$v, matched no name, and the \\ of its names stood alone. One typed otherwise, \~zz, is read as the double quote has it)
		if (( _mssh_complete_ticked )); then
			_mssh_complete_value=$PREFIX
			PREFIX=
			_mssh_complete_tick written "$_mssh_complete_value"
			PREFIX=$_mssh_complete_value
			[[ ${_mssh_complete_typed_last##*/} == "$_mssh_complete_word" ]] && PREFIX=$_mssh_complete_word
		fi
	fi
	(( _mssh_complete_shown_at )) && _mssh_complete_shown=("${(@P)_mssh_complete_opts[_mssh_complete_shown_at]}")
	# (a call with -U, whose words replace the word on the line unmatched, gets the text typed before that word back in front: zsh puts
	# IPREFIX before a match only where it matched (compcore.c), and in a quoted command IPREFIX holds the words typed before the cursor,
	# and the quote where zsh keeps none: df's last call (_canonical_paths, compadd -Q -U) wrote mssh h "/" for mssh h "df /etc /. Not
	# where the call gives -i or -I itself, nor for a filter; a call that stores (-O, -A) went on above. Nor where its -P or -p value starts
	# with the text handed to the command: stock functions that put it back themselves (_pids: kill zzsl wrote kill kill 4242). Words that
	# start with that text (_urls' bookmarks: wget bookmark:foo wrote wget bookmark:http://... as words, and in a double quote wget
	# bookmark:wget\\ http://..., wget twice) go in less it, the text with -i as for every other call: in a double quote the words were one
	# word of the quote, wget\\ http://.... The text handed, not IPREFIX as it is now: a call's compset -P has grown that, and _urls takes
	# IPREFIX once, before its compset)
	if (( _mssh_complete_unmatched && ! _mssh_complete_ipre_given && ! _mssh_complete_filter )); then
		if [[ -n ${_mssh_complete_handed-} ]]; then
			[[ ${_mssh_complete_in[1]-} == "$_mssh_complete_handed"* ]] && _mssh_complete_in=("${(@)_mssh_complete_in#"$_mssh_complete_handed"}")
			_mssh_complete_opts+=(-i "$_mssh_complete_handed")
			_mssh_complete_bare+=(-i "$_mssh_complete_handed")
		fi
		if [[ -n $ISUFFIX ]]; then
			_mssh_complete_opts+=(-I "$ISUFFIX")
			_mssh_complete_bare+=(-I "$ISUFFIX")
		fi
	fi
	# (where no rule below reads anything of the names, they go on as they came, with no loop: zsh 5.0.2 appends to an array in time that
	# grows with its length, about 15 s for 40,000 names; 5.5.1 and later take under a second. Such are the calls for a command typed as
	# words or after compset -q, outside backticks, where no name holds a character any rule reads, those for a copy's path on the
	# remote host, where no rule but the directories' reads a name, whatever it holds, and those that filter in a double quote's word, which
	# compare with the text read from that quote, the names as they are)
	local -i _mssh_complete_count=$#_mssh_complete_in
	if (( _mssh_complete_dq ? _mssh_complete_filter : ! _mssh_complete_ticked && ! _mssh_complete_banging && ! _mssh_complete_nested && ! _mssh_complete_listing && ! _mssh_complete_atcommand )) &&
		[[ ( ${_mssh_complete_delegating:-0}${_mssh_complete_plainly:-0} == 00 || _mssh_complete_dq -eq 1 || -z ${(M)_mssh_complete_in:#(\~*|*[^[:alnum:]_.,:=+@%/-]*)} ) && -z ${_mssh_complete_in:#"$_mssh_complete_under"*} ]]; then
		_mssh_complete_out=("${_mssh_complete_in[@]}")
		(( _mssh_complete_shown_at )) && _mssh_complete_kept=("${(@)_mssh_complete_shown[1,$#_mssh_complete_in]}")
		_mssh_complete_count=0
	fi
	# (each array of the loop gets its names through a chunk, appended whole every 200 names and once after the loop: zsh 5.0.2 appends
	# to an array in time that grows with its length, and 40,000 names took 15 s one by one, 1.15 s through chunks of 200, 1.23 and 1.34 s
	# through chunks of 50 and 1000. 200 is the square root of 40,000, the size measured)
	local -a _mssh_complete_out_chunk _mssh_complete_kept_chunk _mssh_complete_changed_chunk _mssh_complete_dirs_chunk _mssh_complete_closing_chunk
	local _mssh_complete_wrote=
	(( _mssh_complete_quoted && _mssh_complete_remoting && ! _mssh_complete_dq )) && _mssh_complete_wrote=$compstate[quote]
	# (a word with a blank in it, my\ dir/in, mssh quotes for the hosts by itself since 6.92: a backslash written for them would be read as a part of the name)
	local -i _mssh_complete_spaced=0
	(( _mssh_complete_remoting && ! _mssh_complete_filter )) && _mssh_complete_blank "$PREFIX" && _mssh_complete_spaced=1
	# (D spaced: behind an option of the command mssh quotes any word with a blank in it so, which then goes in as zsh writes it)
	local -i _mssh_complete_once=${_mssh_complete_once:-0} _mssh_complete_single
	local _mssh_complete_ahead=
	(( _mssh_complete_once )) && _mssh_complete_ahead=$PREFIX
	for (( _mssh_complete_index = 1; _mssh_complete_index <= _mssh_complete_count; _mssh_complete_index++ )); do
		_mssh_complete_word=$_mssh_complete_in[_mssh_complete_index]
		_mssh_complete_name=$_mssh_complete_word
		(( _mssh_complete_quoted )) && _mssh_complete_name=${(Q)_mssh_complete_word}
		# (in a quote that zsh keeps _files writes the word for that quote, zz'\''q in ' for zz'q, and zz\g as it is: read as in it, not as in none)
		[[ $_mssh_complete_wrote == \' ]] && _mssh_complete_name=${(Q):-\'$_mssh_complete_word\'}
		# (and in a $'...', where \n is a line break)
		[[ $_mssh_complete_wrote == \$\' ]] && _mssh_complete_name=${(Q):-\$\'$_mssh_complete_word\'}
		# (where zsh keeps the double quote the word is written for it, \!, \", \$ and \` read as the quote reads them: (Q) stops at a ' that
		# is not closed, and zz'\!x went in as zz'\\\!x)
		{ (( _mssh_complete_quoted && ${_mssh_complete_qkept:-0} )) || [[ $_mssh_complete_wrote == \" ]] } && _mssh_complete_name=${_mssh_complete_word//(#m)\\[\\\!\$\`\"]/${MATCH[2]}}
		[[ ${_mssh_complete_name//[\\\'\"]/} == "$_mssh_complete_under"* ]] || continue
		# (plain, where the line may be read otherwise or once more: a name with a character that a shell may read stays out. zsh's default names come
		# behind it, through here too: the names of commands, where "[" is one, are no files)
		(( ${_mssh_complete_plainly:-0} && ! _mssh_complete_filter )) && [[ $_mssh_complete_name == *[^[:alnum:]/._+,@%=:-]* ]] && continue
		# (in a word the command split itself, above, that the second pass does not take: a name that (q) changes has a spelling for each
		# level, and went in written twice, sub/zz\\\\\\\\\\\\ x for a directory "zz x": it is left out)
		if (( _mssh_complete_nested && ! _mssh_complete_filter )) && [[ ${(q)_mssh_complete_name} != "$_mssh_complete_name" ]]; then
			_mssh_complete_nodefault=1
			continue
		fi
		# (with bang_hist on, a name holding a ! in a double quote the remote command opens in a quoted command, which zsh writes after
		# compset -q for its own double quote, \!: the remote shell's double quote keeps the backslash, and got zz\!x for zz!x. Left out)
		if (( ${_mssh_complete_qcommand:-0} && ! _mssh_complete_dq && ! _mssh_complete_filter )) && [[ $compstate[quote] == \" &&
			${_mssh_complete_compsys_options[banghist]-} == on && $_mssh_complete_name == *\!* ]]; then
			continue
		fi
		# (a word of -Q for the double quote zsh keeps, as _files writes them: its ! outside the quote)
		if (( _mssh_complete_banging && _mssh_complete_quoted && ! _mssh_complete_dq )) && [[ $_mssh_complete_word == *\!* ]]; then
			_mssh_complete_inq=$_mssh_complete_word
			_mssh_complete_banged
			_mssh_complete_word=$_mssh_complete_inq
		fi
		# (only the words of a command's name: _normal's list of the functions, or whatever a call at a command's place gives. A
		# remote command's own words stay, a file here too)
		if (( ! _mssh_complete_filter && ( _mssh_complete_listing || _mssh_complete_atcommand ) && ${+functions[$_mssh_complete_name]} && ! ${+commands[$_mssh_complete_name]} )) &&
			[[ $_mssh_complete_name == (_*|compaudit|compdef|compdump|compinit|compinstall|bashcompinit|add-zsh-hook|add-zle-hook-widget|is-at-least) && ! -e $_mssh_complete_prefix$_mssh_complete_name ]]; then
			continue
		fi
		# (and _normal's parameters at a command's place, offered for an assignment: the glue's own, _comps, with an underscore)
		if (( ! _mssh_complete_filter && _mssh_complete_atcommand && ${+parameters[$_mssh_complete_name]} )) && [[ $_mssh_complete_name == _* && ! -e $_mssh_complete_prefix$_mssh_complete_name ]]; then
			continue
		fi
		if (( _mssh_complete_dq && ! _mssh_complete_remoting && ! _mssh_complete_filter )); then
			# (in a quoted command the remote shell's word, which zsh wrote for no quote: as typed, and quoted for the remote shell as
			# zsh would for any word that is no name; for mssh's own file names, the name. Then for the double quote)
			_mssh_complete_value=$_mssh_complete_name
			if (( _mssh_complete_delegating )); then
				# (where zsh keeps the quote, a word of -Q is written for it, not for the remote shell)
				(( _mssh_complete_quoted && ! ${_mssh_complete_qkept:-0} )) && _mssh_complete_value=$_mssh_complete_word || _mssh_complete_value=${(q)_mssh_complete_name}
				# (in a quote the command opened, the name as the remote shell reads it there: ' as '\'', and in a \" quote, which holds no
				# expansion, a \\ and a " escaped, $ and ` too)
				[[ ${_mssh_complete_inner-} == \' ]] && _mssh_complete_value=${_mssh_complete_name//\'/\'\\\'\'}
				if [[ ${_mssh_complete_inner-} == \" ]]; then
					_mssh_complete_value=${${(qqq)_mssh_complete_name}[2,-2]}
					# (with bang_hist on (qqq) writes each ! as \!, for zsh's history: here the remote shell reads it in its quote, where the
					# backslash would stay, so a ! goes in bare, and goes outside the double quote below, as in a ' quote)
					[[ ${_mssh_complete_compsys_options[banghist]-} == on ]] && _mssh_complete_value=${_mssh_complete_value//\\\!/\!}
				fi
			fi
			_mssh_complete_quote_in "$_mssh_complete_value"
			_mssh_complete_word=$_mssh_complete_inq
			# (a command's word, written \! by zsh for the remote shell, is \! here once; mssh's own names keep the \! zsh's history takes off)
			(( _mssh_complete_delegating && ! _mssh_complete_banging )) && _mssh_complete_word=${_mssh_complete_inq//\\\!/\!}
			# (in a quote the command opened the remote shell reads a ! as it is: with bang_hist on it goes outside the double quote, "\!", which
			# keeps zsh's history off it and reads as ! on the line, in $( ) and inside backticks alike (_mssh_complete_banged; in $( ) done above))
			if [[ -n ${_mssh_complete_inner-} && ${_mssh_complete_compsys_options[banghist]-} == on && $_mssh_complete_word == *\!* ]] && (( ! _mssh_complete_banging )); then
				_mssh_complete_inq=$_mssh_complete_word
				_mssh_complete_banged
				_mssh_complete_word=$_mssh_complete_inq
			fi
			# (a directory whose word changed: zsh's mark looks for the word as written and finds no directory: its / here, quote open)
			if (( _mssh_complete_file && ! _mssh_complete_shown_at )) && [[ $_mssh_complete_word != "$_mssh_complete_name" && -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
				(( _mssh_complete_ticked )) && _mssh_complete_tick $_mssh_complete_tickas "$_mssh_complete_word"
				{ _mssh_complete_dirs_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_dirs_chunk == 200 )) && { _mssh_complete_dirs+=("${_mssh_complete_dirs_chunk[@]}"); _mssh_complete_dirs_chunk=() } }
				continue
			fi
		fi
		if (( _mssh_complete_remoting )); then
			_mssh_complete_single=0
			if (( _mssh_complete_once || ! _mssh_complete_filter )) && _mssh_complete_blank "$_mssh_complete_ahead$_mssh_complete_name"; then
				# (a call that filters keeps every name, in step with the array it filters: left out there, a name took another one with it)
				# (the word that mssh gets: the folders typed, their quoting off, and the name. A blank in front of it, typed as \ too, keeps it out)
				if (( _mssh_complete_once )) && [[ ${(M)${(Q)_mssh_complete_ahead}##*/}$_mssh_complete_name == [^[:space:]]*[^[:space:]] ]]; then
					_mssh_complete_single=1
				else
					(( _mssh_complete_filter )) || continue
				fi
			fi
			_mssh_complete_value=${_mssh_complete_name//(#m)[][\"\'\\\$\`\|\&\;\<\>\(\)\!\*\?\{\}\#]/\\$MATCH}
			# (and a ~ a local name starts with, which the remote shell would expand)
			[[ $_mssh_complete_value == '~'* ]] && _mssh_complete_value=\\$_mssh_complete_value
			if (( ! _mssh_complete_single )) && [[ $_mssh_complete_value != "$_mssh_complete_name" ]]; then
				(( _mssh_complete_spaced )) && _mssh_complete_plainly=1 && continue
				# (behind a folder of a variable that holds a blank mssh quotes the whole word for the hosts: such a name is left out)
				(( ! _mssh_complete_filter && ! ${_mssh_complete_qcommand:-0} )) && _mssh_complete_blank "$_mssh_complete_prefix" && _mssh_complete_plainly=1 && continue
				_mssh_complete_word=$_mssh_complete_value
				if (( _mssh_complete_quoted || _mssh_complete_dq )); then
					_mssh_complete_quote_in "$_mssh_complete_value"
					_mssh_complete_word=$_mssh_complete_inq
					# (in the double quote of a word with an expansion a ! is this shell's history escape \!, which it takes off:
					# the remote shell's \! written again would reach it as \\! and a literal backslash; a plain ! it reads as it is)
					(( _mssh_complete_dq )) && _mssh_complete_word=${_mssh_complete_word//\\\\\\!/\\!}
				fi
				# (a call filtering, or with descriptions to keep in step, keeps its words in one call)
				if (( ! _mssh_complete_filter && ! _mssh_complete_shown_at )); then
					(( _mssh_complete_ticked )) && _mssh_complete_tick $_mssh_complete_tickas "$_mssh_complete_word"
					if (( _mssh_complete_file )) && [[ -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
						{ _mssh_complete_dirs_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_dirs_chunk == 200 )) && { _mssh_complete_dirs+=("${_mssh_complete_dirs_chunk[@]}"); _mssh_complete_dirs_chunk=() } }
					else
						{ _mssh_complete_changed_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_changed_chunk == 200 )) && { _mssh_complete_changed+=("${_mssh_complete_changed_chunk[@]}"); _mssh_complete_changed_chunk=() } }
					fi
					continue
				fi
			fi
		fi
		if (( _mssh_complete_dq && ! _mssh_complete_suffixed && ! _mssh_complete_filter && ! _mssh_complete_shown_at )) && [[ ! -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
			(( _mssh_complete_ticked )) && _mssh_complete_tick $_mssh_complete_tickas "$_mssh_complete_word"
			{ _mssh_complete_closing_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_closing_chunk == 200 )) && { _mssh_complete_closing+=("${_mssh_complete_closing_chunk[@]}"); _mssh_complete_closing_chunk=() } }
			continue
		fi
		# (inside backticks, a word the second reading would change goes in written for it, without -f, as a changed word above)
		if (( _mssh_complete_ticked && ! _mssh_complete_filter )) && [[ $_mssh_complete_word == *[\\\`\$]* ]]; then
			_mssh_complete_value=$_mssh_complete_word
			_mssh_complete_tick $_mssh_complete_tickas "$_mssh_complete_word"
			if (( ! _mssh_complete_shown_at )) && [[ $_mssh_complete_word != "$_mssh_complete_value" ]]; then
				if (( _mssh_complete_file )) && [[ -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
					{ _mssh_complete_dirs_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_dirs_chunk == 200 )) && { _mssh_complete_dirs+=("${_mssh_complete_dirs_chunk[@]}"); _mssh_complete_dirs_chunk=() } }
				else
					{ _mssh_complete_changed_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_changed_chunk == 200 )) && { _mssh_complete_changed+=("${_mssh_complete_changed_chunk[@]}"); _mssh_complete_changed_chunk=() } }
				fi
				continue
			fi
		fi
		# (with bang_hist, a word holding a ! goes in written here, the ! outside the double quote, without -f, as a changed word above)
		if (( _mssh_complete_banging && ! _mssh_complete_filter && ! _mssh_complete_shown_at )) && [[ $_mssh_complete_word == *\!* ]]; then
			if (( _mssh_complete_file )) && [[ -d $_mssh_complete_prefix$_mssh_complete_name ]]; then
				{ _mssh_complete_dirs_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_dirs_chunk == 200 )) && { _mssh_complete_dirs+=("${_mssh_complete_dirs_chunk[@]}"); _mssh_complete_dirs_chunk=() } }
			else
				{ _mssh_complete_changed_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_changed_chunk == 200 )) && { _mssh_complete_changed+=("${_mssh_complete_changed_chunk[@]}"); _mssh_complete_changed_chunk=() } }
			fi
			continue
		fi
		{ _mssh_complete_out_chunk+=("$_mssh_complete_word"); (( $#_mssh_complete_out_chunk == 200 )) && { _mssh_complete_out+=("${_mssh_complete_out_chunk[@]}"); _mssh_complete_out_chunk=() } }
		(( _mssh_complete_shown_at )) && { _mssh_complete_kept_chunk+=("$_mssh_complete_shown[_mssh_complete_index]"); (( $#_mssh_complete_kept_chunk == 200 )) && { _mssh_complete_kept+=("${_mssh_complete_kept_chunk[@]}"); _mssh_complete_kept_chunk=() } }
	done
	_mssh_complete_out+=("${_mssh_complete_out_chunk[@]}")
	_mssh_complete_kept+=("${_mssh_complete_kept_chunk[@]}")
	_mssh_complete_changed+=("${_mssh_complete_changed_chunk[@]}")
	_mssh_complete_dirs+=("${_mssh_complete_dirs_chunk[@]}")
	_mssh_complete_closing+=("${_mssh_complete_closing_chunk[@]}")
	if (( _mssh_complete_banging )); then
		# (words zsh would write for the double quote are written here, with a ! outside it)
		if (( ! _mssh_complete_quoted && ! _mssh_complete_dq )); then
			for (( _mssh_complete_index = 1; _mssh_complete_index <= $#_mssh_complete_changed; _mssh_complete_index++ )); do
				_mssh_complete_quote_in "$_mssh_complete_changed[_mssh_complete_index]"
				_mssh_complete_changed[_mssh_complete_index]=$_mssh_complete_inq
			done
			for (( _mssh_complete_index = 1; _mssh_complete_index <= $#_mssh_complete_dirs; _mssh_complete_index++ )); do
				_mssh_complete_quote_in "$_mssh_complete_dirs[_mssh_complete_index]"
				_mssh_complete_dirs[_mssh_complete_index]=$_mssh_complete_inq
			done
			_mssh_complete_bare+=(-Q)
		fi
	fi
	(( _mssh_complete_shown_at )) && _mssh_complete_opts[_mssh_complete_shown_at]=_mssh_complete_kept
	# (every word of the double quote goes in as written here)
	(( _mssh_complete_dq && ! _mssh_complete_quoted && ! _mssh_complete_filter )) && _mssh_complete_opts=(-Q "${_mssh_complete_opts[@]}")
	# (a call with descriptions keeps its words in one call, which closes the quote as the others: its words left open the quote,
	# with a space after it. Not with a suffix of its own, nor file names, some of which are directories)
	(( _mssh_complete_dq && _mssh_complete_shown_at && ! _mssh_complete_suffixed && ! _mssh_complete_file && ! _mssh_complete_filter )) && _mssh_complete_opts=("${_mssh_complete_opts[@]}" "${_mssh_complete_closing_opts[@]}")
	# a filter's call runs even for no words (it empties the array); the others add only what they have
	if (( _mssh_complete_dq )); then
		_mssh_complete_bare+=(-Q)
		(( _mssh_complete_suffixed )) && _mssh_complete_closing_opts=()
	fi
	# (a word typed with its ! outside the double quote, _mssh_complete_bang_typed of _mssh: its words, written so, start with it as typed)
	[[ -n ${_mssh_complete_bang_typed-} ]] && (( ! _mssh_complete_filter )) && PREFIX=$_mssh_complete_bang_typed
	(( $#_mssh_complete_closing )) && _mssh_complete_next_compadd "${_mssh_complete_bare[@]}" "${_mssh_complete_closing_opts[@]}" - "${_mssh_complete_closing[@]}" && _mssh_complete_rc=0
	if (( $#_mssh_complete_out || _mssh_complete_filter || ! $#_mssh_complete_closing && ! $#_mssh_complete_changed && ! $#_mssh_complete_dirs )); then
		_mssh_complete_next_compadd "${_mssh_complete_opts[@]}" - "${_mssh_complete_out[@]}" && _mssh_complete_rc=0
	fi
	(( $#_mssh_complete_changed )) && _mssh_complete_next_compadd "${_mssh_complete_bare[@]}" "${_mssh_complete_closing_opts[@]}" - "${_mssh_complete_changed[@]}" && _mssh_complete_rc=0
	# (-q takes the / back at a blank whatever auto_remove_slash says: only with that option on. In front of a closing quote nothing goes in behind the
	# name, and the cursor stays there: a / took the cursor behind the quote, and the quote with it when it went)
	_mssh_complete_closing_opts=(-${${(M)_mssh_complete_compsys_options[autoremoveslash]:#on}:+q}S /)
	if (( $#_mssh_complete_dirs )) && [[ -n $QISUFFIX ]]; then
		_mssh_complete_closing_opts=(-S '')
		compstate[to_end]=
		# (but for one typed whole, so that TAB goes into it: its / is a part of the name, as zsh cannot mark a word written so. Not a link's, where the /
		# would stay and rm -rf would take the files of the folder behind. The word typed is matched with its \! as the words have it, and the name of the
		# match read back as the double quote and the remote shell read it)
		_mssh_complete_value=${PREFIX#"$_mssh_complete_bare[_mssh_complete_hidden_bare]"}$SUFFIX
		_mssh_complete_index=${_mssh_complete_dirs[(Ie)${_mssh_complete_value//\\\!/!}]}
		_mssh_complete_dq_read "$_mssh_complete_dirs[_mssh_complete_index]"
		_mssh_complete_name=$_mssh_complete_prefix${(Q)_mssh_complete_read}
		(( _mssh_complete_index )) && [[ -d $_mssh_complete_name && ! -L $_mssh_complete_name ]] && _mssh_complete_dirs[_mssh_complete_index]+=/
	fi
	(( $#_mssh_complete_dirs )) && _mssh_complete_next_compadd "${_mssh_complete_bare[@]}" "${_mssh_complete_closing_opts[@]}" - "${_mssh_complete_dirs[@]}" && _mssh_complete_rc=0
	(( ${_mssh_complete_plainly:-0} && ! _mssh_complete_filter )) && _mssh_complete_share
	(( _mssh_complete_rc )) || for _mssh_complete_index in $_mssh_complete_described; do _mssh_complete_led[_mssh_complete_index]=1; done
	return $_mssh_complete_rc
}

_mssh_complete_share() {
	# the names that the call of _mssh_complete_compadd this runs in left out count all the same for what TAB puts in: beside other matches goes one more, in
	# a group behind theirs and not listed, which holds what those of them that go on from the text typed share up to their first character that is not plain.
	# So a name beside them does not go in as the only one. One match for them all: with one each zsh 5.0.2 took 30 s for 20,000
	# (and a function of its own: in that call zsh 5.0.2 took 5 s for them in place of 2)
	# (a menu of several is the operator's choice among them, and would come to that start as well)
	(( compstate[nmatches] > 1 )) && [[ $compstate[insert] == (auto|)menu ]] && return
	# (but for a name with a blank where the command is typed as words: none goes in there, and bash does not count it)
	(( _mssh_complete_remoting )) && _mssh_complete_in=("${(@)_mssh_complete_in:#*[[:space:]]*}")
	_mssh_complete_in=("${(@)${(@M)_mssh_complete_in:#*[^[:alnum:]/._+,@%=:-]*}%%[^[:alnum:]/._+,@%=:-]*}")
	# (without the words that the command's completion leaves out as they stand on the line, as rm's does: rm data da)
	builtin compadd -F '()' "${_mssh_complete_bare[@]}" -O _mssh_complete_in -a _mssh_complete_in
	# (those of every call of this TAB: _files gives the files of a pattern and the folders in two)
	_mssh_complete_lefts+=("${_mssh_complete_in[@]}")
	(( $#_mssh_complete_lefts && compstate[nmatches] + ${#_mssh_complete_texts} )) || return
	_mssh_complete_name=$_mssh_complete_lefts[1]
	# (never less than what is typed: under a matcher that ignores case My Data and my notes share none of it)
	while [[ $#_mssh_complete_name -gt ${#PREFIX##*/} && -n ${_mssh_complete_lefts:#"$_mssh_complete_name"*} ]]; do _mssh_complete_name=${_mssh_complete_name%?}; done
	# (zsh would not list one name, and the menu of a second TAB would put it in)
	[[ -z $compstate[list] ]] || compstate[list]+=' force'
	(( compstate[nmatches] > 1 )) || compstate[insert]=${compstate[insert]/#automenu*/unambiguous}
	# (zsh writes what several names share without a quote that is closed in the word, "pp"/M as "pp/M: nothing goes in there)
	[[ -n $QISUFFIX || ${words[CURRENT]//\\?/} != *[\"\']*[\"\']* ]] || compstate[insert]=
	# (and no heading of its own: the names' stands over nothing there. In front of a closing quote one more, that goes on: where all matches are the same,
	# logs beside logs old, zsh takes the cursor behind the quote. Not beside several, nor in a menu, which would put it in)
	_mssh_complete_in=("$_mssh_complete_name")
	[[ -n $QISUFFIX && $compstate[insert] != menu ]] && (( compstate[nmatches] < 2 )) && _mssh_complete_in+=("$_mssh_complete_name.")
	_mssh_complete_next_compadd -J mssh-left -n -S '' -X '' -F '()' "${_mssh_complete_bare[@]}" - "${_mssh_complete_in[@]}"
}

_mssh_complete_keep_head() {
	# comppostfuncs, after the completion system has decided what goes in and applied the menu styles (_mssh registers it with the
	# line it is for, which the completion alone knows): nothing goes in where the start all the matches share would take text typed off
	# the line. zsh works that start out from each match's whole line, its quote and IPREFIX in, cut at the anchors of its call's
	# matcher, and drops what calls with other matchers or prefixes do not pair: the words typed before the word at the cursor (mssh h
	# "df /etc - became mssh h "df ), or the opening quote (a call with a matcher, then one without: mssh h "zzc /etc --col became mssh h
	# zzc /etc --col). Stock zsh does both, with no mssh. Where a menu is to come (automenu) and zsh shows no list, the list is shown (else
	# zsh drops its track of the TAB, and the next one started nothing, for good); never for a typed pattern that glob_complete replaces
	# (compstate[pattern_match]). Only for its own line: a Ctrl-C can leave it registered (zsh 5.5.1 to 5.9)
	# (the characters that start a pattern, ^ and # where the operator has extended_glob: the completion system turns it on in here itself)
	local _mssh_complete_globs='*?[(<'
	[[ ${_comp_caller_options[extendedglob]-} != on ]] || _mssh_complete_globs+='^#'
	emulate -L zsh
	# (in a quote left open, with blanks alone behind the cursor, zsh puts the old word back without its quotes where the new text is shorter
	# than that word with the blanks, after compset -q and without mssh too. So it does with a \ and a line break in the word, which it leaves out
	# of its copy of it (words). $compstate does not say how long that word is, so where several names go on, nothing goes in there, and they
	# are listed)
	[[ $compstate[insert] == *unambiguous* && $compstate[all_quotes] == *[\'\"\$]* && -z $QISUFFIX && $CURSOR:$BUFFER == ${_mssh_complete_kept_line-} &&
		( $BUFFER[CURSOR+1,-1] == [[:blank:]]* && $BUFFER[CURSOR+1,-1] != *[^[:blank:]]* ||
		${BUFFER[1,CURSOR]} == *\\$'\n'* && ${BUFFER[1,CURSOR]} != *"${words[CURRENT]#[\"\']}" ) ]] && (( compstate[nmatches] > 1 )) && compstate[insert]=
	# (beside mssh's own words, where no _mssh_complete_kept_word is set, the head is the whole text typed: a name of the command's that writes a
	# character of it otherwise, zz\\~x for a typed zz~ in a quote, left zz of it. Before 5.3 the next TAB starts no menu there: the names are listed,
	# and the operator types on)
	if [[ $compstate[insert] == *unambiguous* && -n ${_mssh_complete_kept_head-} && $CURSOR:$BUFFER == ${_mssh_complete_kept_line-} ]] &&
		[[ -z $compstate[pattern_match] || ${words[CURRENT]//\\?/} != *[$_mssh_complete_globs]* ]] && (( compstate[nmatches] > 1 )) &&
		[[ $compstate[unambiguous] != "$_mssh_complete_kept_head"*"$QISUFFIX" || $_mssh_complete_kept_head${_mssh_complete_kept_word-} == "$compstate[unambiguous]"?* ]]; then
		[[ $compstate[insert] != automenu* || $compstate[list] == (list|autolist|ambiguous)* ]] || compstate[list]='list force'
		compstate[insert]=
	fi
	unset _mssh_complete_kept_head _mssh_complete_kept_word _mssh_complete_kept_line
}

_mssh_complete_unpattern() {
	# _mssh_complete_stem of _mssh, the text typed of a word with no quote, which stays on the line in front of a name: each character this
	# shell would read there as a pattern (* ? [ ( ) | < >, with extended_glob ^ and # too), as braces ({ }) or, at the word's start, as a
	# command's path (=) gets a backslash, so that the word means what the history's does. What expands in the word stays as typed: $name[1],
	# ${...}, $(...), <(...), `...` (a quoted part is none: zsh gives such a word with its quotes read, its characters escaped)
	local _mssh_complete_more=
	# (the operator's extended_glob: the completion system turns it on in here itself)
	[[ ${_comp_caller_options[extendedglob]-} != on ]] || _mssh_complete_more='^#'
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	_mssh_complete_stem=${_mssh_complete_stem//(#m)(\\?|[\$\<\>=]\(([^\(\)]|\(([^\(\)]|\([^\(\)]#\))#\))#\)|\`[^\`]#\`|\$\{([^\{\}]|\{[^\{\}]#\})#\}|\$[[:alnum:]_]##\[[^\]]#\]|\$?|[\*\?\[\(\)\|\<\>\{\}$_mssh_complete_more]|(#s)=)/${${(M)MATCH:#?}:+\\}$MATCH}
}

_mssh_complete_banged() {
	# _mssh_complete_inq of _mssh_complete_quote_in, written for a double quote, with each ! outside it: "zz"\!"x". zsh writes it \!
	# (bang_hist), whose backslash stays inside $( ) (zsh reads the text in it again later, with no history), and a plain one is a
	# history event there; "\!" reads as ! on the line, inside $( ) and inside backticks alike
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	_mssh_complete_inq=${_mssh_complete_inq//(#m)(\\?|\!)/${${MATCH:#(\\\!|\!)}:-\"\\!\"}}
}

_mssh_complete_tick() {
	# $2 written for the text inside backticks (_mssh_complete_ticked of _mssh), into _mssh_complete_word of the caller. This shell reads
	# that text once more than in $( ), taking a backslash before \, ` and $ (in a quote too, a single one also), so each ` and $ gets one,
	# and so does each \: $1 raw, a word zsh writes for the line after this (it doubles every \); written, a word that goes in as it is
	# (-Q): there only a \ before \, ` or $, which the reading would take (zzc\d stays). The part typed (PREFIX) stays, as zsh matches
	# the word with it (\~zz, for ~zzt)
	emulate -L zsh
	local _mssh_complete_text=$2
	local -i _mssh_complete_at
	_mssh_complete_word=
	if [[ -n $PREFIX && $_mssh_complete_text == "$PREFIX"* ]]; then
		_mssh_complete_word=$PREFIX
		_mssh_complete_text=${_mssh_complete_text[$#PREFIX+1,-1]}
	fi
	for (( _mssh_complete_at = 1; _mssh_complete_at <= $#_mssh_complete_text; _mssh_complete_at++ )); do
		if [[ $_mssh_complete_text[_mssh_complete_at] == [\`\$] || $_mssh_complete_text[_mssh_complete_at] == \\ &&
			( $1 == raw || $_mssh_complete_text[_mssh_complete_at+1] == [\\\`\$] ) ]]; then
			_mssh_complete_word+=\\
		fi
		_mssh_complete_word+=$_mssh_complete_text[_mssh_complete_at]
	done
}

_mssh_complete_next_compadd() {
	# the compadd there was before _mssh_complete_compadd: fzf-tab's (or any function), else the builtin
	if (( ${+functions[_mssh_complete_saved_compadd]} )); then
		_mssh_complete_saved_compadd "$@"
	else
		builtin compadd "$@"
	fi
}

_mssh_complete_register() {
	# precmd: TAB for the mssh names without a completion, once compinit has run (it defines compdef
	# and _comps; a stand-in compdef that queues calls for later is left alone). compinit can run
	# after this file, later in the rc file or after the first prompt (zinit turbo, zsh-defer), and
	# one loading its dump file forgets what was registered before it. A completion set for an mssh
	# name by hand stays.
	emulate -L zsh
	(( $+functions[compdef] )) && [[ ${(t)_comps} == association* ]] || return 0
	local _mssh_complete_name
	for _mssh_complete_name in mssh mssh3 multissh multissh3 multiSSH3; do
		(( $+_comps[$_mssh_complete_name] )) || compdef _mssh $_mssh_complete_name
	done
	# TAB too (_mssh_complete_tab_key), once: every key and widget calling expand-or-complete (a user's own widget around it
	# too) gets it; compinit defines the widget anew, so again after a compinit run later. Whatever wrapped it already stays
	# inside (zsh-syntax-highlighting, zsh-autosuggestions)
	zmodload zsh/zleparameter 2>/dev/null || return 0
	if [[ -z ${_mssh_complete_tab_taken-} || $widgets[expand-or-complete] == completion:* ]]; then
		typeset -g _mssh_complete_tab_taken=1
		zle -A expand-or-complete _mssh_complete_orig_expand-or-complete
		zle -N expand-or-complete _mssh_complete_tab_key
	fi
}

_mssh_complete_tab_key() {
	# expand-or-complete on an mssh line holding a double quote and an expansion: it completes instead. Before any completion
	# function runs, zsh expands a word holding a $ or a backtick when the result differs from the word's plain substitution,
	# as it always does with a double quote in the word, whose quote marks the comparison keeps: mssh h "ls $PWD/zzd became
	# mssh h ls\ /the/directory/zzd, and "echo $USER; cat zz lost the command's quote and meaning. Elsewhere as it was: zsh
	# completes $PWD/zzd typed bare. No emulate here: the completion runs in the operator's options
	if [[ $BUFFER == *\"* && $BUFFER == *[\$\`]* ]] && _mssh_complete_in_mssh; then
		zle complete-word -- "$@"
	else
		local _mssh_complete_tab_status
		# (the line typed in an array: under set -a zsh exports to every program whatever is assigned here but an array)
		local -a _mssh_complete_tab_was
		_mssh_complete_tab_was=("$BUFFER" $CURSOR)
		zle _mssh_complete_orig_expand-or-complete -- "$@"
		_mssh_complete_tab_status=$?
		() {
			emulate -L zsh
			# zsh expands another command's double-quoted string so too, watch "mssh h 'cd $DIR; du x'", and writes it anew without the quotes in it,
			# mssh\ h\ cd... Where it did and a quote stood in the string, the line goes back to what was typed. It did where the line has fewer double
			# quotes that are not escaped than were typed, and more words with a \ or a $ right behind an mssh name (a completion alone takes no quote off)
			local _mssh_complete_word='*(mssh|mssh3|multissh|multissh3|multiSSH3)[\\$]*'
			local _mssh_complete_now=${${BUFFER//\\?/}//[^\"]/} _mssh_complete_then=${${_mssh_complete_tab_was[1]//\\?/}//[^\"]/}
			if [[ $_mssh_complete_tab_was[1] == *(\'|\\\")* ]] && (( $#_mssh_complete_now < $#_mssh_complete_then &&
				${#${(@M)${(@s: :)BUFFER}:#${~_mssh_complete_word}}} > ${#${(@M)${(@s: :)_mssh_complete_tab_was[1]}:#${~_mssh_complete_word}}} )); then
				BUFFER=$_mssh_complete_tab_was[1] CURSOR=$_mssh_complete_tab_was[2]
			fi
		}
		return $_mssh_complete_tab_status
	fi
}

_mssh_complete_tick_open() {
	# whether $1 leaves a backtick open, and the text after it into _mssh_complete_line of the caller, read as zsh reads the line: a
	# backslash takes the next character (\` opens nothing), a backtick in single quotes ('`', $'`') is no backtick, and one in a double
	# quote is. Inside backticks only a backslash and the next backtick count: zsh closes them there in any quote. The walk goes over the
	# characters that count only, split out at once: a character at a time it took 1.8 s on a 10000-character line on 5.0.2, now 1 ms,
	# and 0.1 s for one of 5000 quotes
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	local _mssh_complete_quote= _mssh_complete_outer= _mssh_complete_nul=$'\0'
	local -a _mssh_complete_parts
	local -i _mssh_complete_at _mssh_complete_open=0
	[[ $1 == *\`* ]] || return 1
	# (the runs between them at the odd places, maybe empty, and the characters that count at the even ones)
	_mssh_complete_parts=("${(@ps:\0:)${1//(#m)[\\\"\'\`\$]/$_mssh_complete_nul$MATCH$_mssh_complete_nul}}")
	for (( _mssh_complete_at = 2; _mssh_complete_at <= $#_mssh_complete_parts; _mssh_complete_at += 2 )); do
		# (the quote open: s single, c $'...', which a backslash escapes in, d double, o inside backticks. A backslash takes the
		# character after it, which counts only with no run between)
		case $_mssh_complete_quote$_mssh_complete_parts[_mssh_complete_at] in
			(s\'|c\'|d\") _mssh_complete_quote= ;;
			(\\|[cdo]\\) [[ -z $_mssh_complete_parts[_mssh_complete_at+1] ]] && (( _mssh_complete_at += 2 )) ;;
			(\") _mssh_complete_quote=d ;;
			(\') _mssh_complete_quote=s ;;
			(\$) [[ -z $_mssh_complete_parts[_mssh_complete_at+1] && $_mssh_complete_parts[_mssh_complete_at+2] == \' ]] &&
				_mssh_complete_quote=c && (( _mssh_complete_at += 2 )) ;;
			(o\`) _mssh_complete_open=0; _mssh_complete_quote=$_mssh_complete_outer ;;
			(\`|d\`) _mssh_complete_open=$_mssh_complete_at; _mssh_complete_outer=$_mssh_complete_quote; _mssh_complete_quote=o ;;
		esac
	done
	(( _mssh_complete_open )) || return 1
	_mssh_complete_line=${(j::)_mssh_complete_parts[_mssh_complete_open+1,-1]}
}

_mssh_complete_paren_open() {
	# whether the outermost substitution still open at the end of $1 is a $( ), <( ) or >( ), read as zsh reads the line
	# (_mssh_complete_tick_open): zsh reads the text in it again when it runs, with no history then, and a double quote's \! keeps its
	# backslash there. Backticks around it are read with the line, \! and all. A ( ) inside counts only to find the close (a case
	# pattern's ) closes it too: the line is then read as one with none open)
	emulate -L zsh; setopt extended_glob
	# (the names (#m) sets stay this function's: stock zsh leaves none in the shell)
	local MATCH MBEGIN MEND
	local _mssh_complete_quote= _mssh_complete_nul=$'\0' _mssh_complete_one
	local -a _mssh_complete_parts _mssh_complete_stack
	local -i _mssh_complete_at
	[[ $1 == *[\$\<\>]\(* ]] || return 1
	# (the runs between them at the odd places, maybe empty, and the characters that count at the even ones)
	_mssh_complete_parts=("${(@ps:\0:)${1//(#m)[\\\"\'\`\$\<\>\(\)]/$_mssh_complete_nul$MATCH$_mssh_complete_nul}}")
	for (( _mssh_complete_at = 2; _mssh_complete_at <= $#_mssh_complete_parts; _mssh_complete_at += 2 )); do
		_mssh_complete_one=$_mssh_complete_parts[_mssh_complete_at]
		# (the quote open as in _mssh_complete_tick_open; each opener on the stack keeps the quote it was opened in)
		case $_mssh_complete_quote$_mssh_complete_one in
			(s\'|c\'|d\") _mssh_complete_quote= ;;
			(\\|[cdo]\\) [[ -z $_mssh_complete_parts[_mssh_complete_at+1] ]] && (( _mssh_complete_at += 2 )) ;;
			(\") _mssh_complete_quote=d ;;
			(\') _mssh_complete_quote=s ;;
			(\`|d\`) _mssh_complete_stack+=(\`$_mssh_complete_quote); _mssh_complete_quote=o ;;
			(o\`) _mssh_complete_quote=${_mssh_complete_stack[-1][2,-1]}; _mssh_complete_stack[-1]=() ;;
			([\$\<\>]|d\$)
				[[ -z $_mssh_complete_parts[_mssh_complete_at+1] ]] || continue
				if [[ $_mssh_complete_parts[_mssh_complete_at+2] == \( ]]; then
					_mssh_complete_stack+=(p$_mssh_complete_quote)
					_mssh_complete_quote=
					(( _mssh_complete_at += 2 ))
				elif [[ $_mssh_complete_quote$_mssh_complete_one == \$ && $_mssh_complete_parts[_mssh_complete_at+2] == \' ]]; then
					_mssh_complete_quote=c
					(( _mssh_complete_at += 2 ))
				fi
				;;
			(\() _mssh_complete_stack+=('(') ;;
			(\)) (( $#_mssh_complete_stack )) && _mssh_complete_quote=${_mssh_complete_stack[-1][2,-1]} && _mssh_complete_stack[-1]=() ;;
		esac
	done
	[[ $_mssh_complete_stack[1] == p* ]]
}

_mssh_complete_in_mssh() {
	# whether the cursor is in the arguments of an mssh command, wherever that starts on the line, read as zsh reads it: from the
	# last separator on, every word before the one at the cursor (a word before the cursor and a blank, the word touching it), with
	# an alias read in place of its name (a name that is mssh's already stays: alias mssh='noglob mssh'). Any of those words may be
	# the command, whatever runs it (sudo -u root, nice -n 5, timeout 5, xargs, env -u X, repeat 2, a redirection, FOO=(a b)),
	# so echo mssh "$PWD/zz is read as mssh's too: the cost of not keeping a list of what can run a command
	emulate -L zsh
	local _mssh_complete_line=$LBUFFER _mssh_complete_word
	local -a _mssh_complete_words
	local -i _mssh_complete_at _mssh_complete_rounds=0 _mssh_complete_tail=0
	[[ $LBUFFER == *[[:space:]] ]] && _mssh_complete_tail=1
	while true; do
		_mssh_complete_words=("${(@z)_mssh_complete_line}")
		_mssh_complete_at=$#_mssh_complete_words
		# (zsh's lexer gives &! as &|)
		while (( _mssh_complete_at > 0 )); do
			[[ $_mssh_complete_words[_mssh_complete_at] == (';'|'&'|'&&'|'||'|'|'|'|&'|'&|'|';;'|';&'|';|') ]] && break
			(( _mssh_complete_at-- ))
		done
		while (( ++_mssh_complete_at < $#_mssh_complete_words + _mssh_complete_tail )); do
			_mssh_complete_word=${(Q)_mssh_complete_words[_mssh_complete_at]}
			[[ ${_mssh_complete_word:t} == (mssh|mssh3|multissh|multissh3|multiSSH3) ]] && return 0
			if (( ${+aliases[$_mssh_complete_word]} && ++_mssh_complete_rounds < 10 )); then
				# (not forever: an alias of a word of its own, or of each other)
				_mssh_complete_words[_mssh_complete_at]=("${(@z)aliases[$_mssh_complete_word]}")
				(( _mssh_complete_at-- ))
			fi
		done
		# (a $( still open, or a <( or >( : zsh reads the rest of the line as one word, and the cursor's command starts inside it. A
		# closed one is a word of the command it is in)
		# and a backtick still open: the command after the last one
		_mssh_complete_tick_open "$_mssh_complete_words[-1]" && continue
		[[ $_mssh_complete_words[-1] == *[\$\<\>]\(* ]] || return 1
		_mssh_complete_line=${_mssh_complete_words[-1]#*[\$\<\>]\(}
	done
}

(( $+functions[compdef] )) && compdef _mssh mssh mssh3 multissh multissh3 multiSSH3

# ---- grey suggestions and the Ctrl-R picker (SP2) ----

_mssh_complete_engine() {
	@ENGINE@ "$@"
}

typeset -g _mssh_complete_start_script=@START@
# (the shell itself, for TAB: see _mssh)
typeset -g _mssh_complete_shell=$$

_mssh_complete_start_pick() {
	# the picker, reading the request on stdin: MSSH_COMPLETE_START_TIMEOUT seconds (2) at most to take
	# the terminal, then as long as the operator takes. 124 when too slow, 130 on Ctrl-C while it
	# starts: see START_SCRIPT in mssh_complete.py
	emulate -L zsh
	local _mssh_complete_limit=${MSSH_COMPLETE_START_TIMEOUT:-2}
	[[ $_mssh_complete_limit == (<->|<->.<->|.<->) ]] || _mssh_complete_limit=2
	command sh -c "$_mssh_complete_start_script" sh "$_mssh_complete_limit" @ENGINE@ pick
}

_mssh_complete_is_mssh() {
	# whether $1 is an mssh command line: an mssh name, then a space. No "=" in front of the first "/": a setting that ends in one (A=/x/mssh) is none
	emulate -L zsh
	local MATCH MBEGIN MEND
	local -a match mbegin mend
	[[ $1 =~ '^[[:space:]]*([^[:space:]=]*/([^[:space:]]*/)?)?(mssh|mssh3|multissh|multissh3|multiSSH3)[[:space:]]' ]]
}

_mssh_complete_read_locale() {
	# how zsh takes characters in the locale it runs in, as request flags measured as bash's glue measures
	# them: utf8=1 when it counts a two-byte UTF-8 character as one and two bytes that are none as two
	# (GB18030, GBK, EUC-KR, EUC-JP and Big5 count both as one), turkic=1 when it lowers I to another
	# letter than i (Turkish: a dotless i). This is the locale zsh took, which zle shows text in: zsh also
	# follows an LC_ALL, LC_CTYPE or LANG set in the shell and not exported, which the engine never sees
	emulate -L zsh
	local _mssh_complete_two_bytes=$'\xc3\xa9' _mssh_complete_gb_pair=$'\xa1\xa1' _mssh_complete_capital=I _mssh_complete_turkic=1
	[[ ${(L)_mssh_complete_capital} == i ]] && _mssh_complete_turkic=0
	_mssh_complete_locale="utf8=$(( ${#_mssh_complete_two_bytes} == 1 && ${#_mssh_complete_gb_pair} == 2 )) turkic=$_mssh_complete_turkic"
}

_mssh_complete_request() {
	# print a request with flags $1 (and the locale zsh runs in) for the line $2 (before the cursor) $3
	# (after it), then the history tail
	local _mssh_complete_locale
	_mssh_complete_read_locale
	print -rn -- "MSSHC1"$'\0'"zsh"$'\0'"$ZSH_VERSION"$'\0'"$1 term=$TERM $_mssh_complete_locale"$'\0'"$2"$'\0'"$3"$'\0'$'\0'
	fc -ln -${MSSH_COMPLETE_SHELL_HISTORY:-1000} 2>/dev/null
}

_mssh_complete_ctrl_r() {
	# Ctrl-R: the picker on mssh lines, else the widget Ctrl-R had
	emulate -L zsh
	# prefixed: the widget taken over runs inside
	local _mssh_complete_resp _mssh_complete_cursor _mssh_complete_st
	if _mssh_complete_is_mssh "$BUFFER"; then
		# Ctrl-C while the picker starts stops it (130), and keeps the line: without a trap of its own
		# (local: emulate -L), zsh would end the widget and drop the line
		trap : INT
		_mssh_complete_resp=$(_mssh_complete_request 'pick=1 nul=0' "$LBUFFER" "$RBUFFER" | _mssh_complete_start_pick 2>/dev/null)
		_mssh_complete_st=$?
		if (( _mssh_complete_st == 0 )) && [[ $_mssh_complete_resp == MSSHC1$'\n''L '<->$'\t'*$'\n'E ]]; then
			# (the cursor, and the line up to the last record, E: it may hold line breaks)
			_mssh_complete_resp=${${_mssh_complete_resp#*'L '}%$'\n'E}
			_mssh_complete_cursor=${_mssh_complete_resp%%$'\t'*}
			BUFFER=${_mssh_complete_resp#*$'\t'}
			CURSOR=$_mssh_complete_cursor
		fi
		zle reset-prompt
		if (( _mssh_complete_st <= 1 )); then
			# the menu was drawn over the reason line, which zsh does not draw again: show it (the
			# redraw hook asks anew only when a finished word changed; that answer replaces it)
			[[ -n ${_mssh_complete_warn_reason-} ]] && zle -M -- "$_mssh_complete_warn_reason"
			return 0
		fi
		# Ctrl-C while it started: the line stays as it is. Too slow (124): what Ctrl-R did before
		(( _mssh_complete_st == 130 )) && return 0
	fi
	[[ -n $_mssh_complete_previous ]] && zle $_mssh_complete_previous
	return 0
}

_mssh_complete_take_ctrl_r() {
	# bind Ctrl-R to the picker, keeping the widget it had for other lines
	emulate -L zsh
	local -a _mssh_complete_binding
	_mssh_complete_binding=(${(z)"$(bindkey '^R')"})
	[[ $_mssh_complete_binding[2] == _mssh_complete_ctrl_r ]] && return 0
	[[ -n $_mssh_complete_binding[2] && $_mssh_complete_binding[2] != undefined-key ]] || return 0
	typeset -g _mssh_complete_previous=$_mssh_complete_binding[2]
	zle -N _mssh_complete_ctrl_r
	bindkey '^R' _mssh_complete_ctrl_r
	# an incremental search repeats on Ctrl-R only when Ctrl-R is bound to it
	if [[ $_mssh_complete_previous == history-incremental-*search-backward ]] && [[ $(bindkey -M isearch '^R' 2>/dev/null) != *search* ]]; then
		bindkey -M isearch '^R' $_mssh_complete_previous 2>/dev/null
	fi
}

_zsh_autosuggest_strategy_mssh() {
	# zsh-autosuggestions strategy: the engine's grey text for mssh lines
	emulate -L zsh
	_mssh_complete_is_mssh "$1" && zmodload zsh/zselect zsh/system zsh/datetime 2>/dev/null || return 0
	local _mssh_complete_qfd _mssh_complete_resp= _mssh_complete_chunk _mssh_complete_line _mssh_complete_limit=${MSSH_COMPLETE_TIMEOUT:-0.3}
	local -F _mssh_complete_end
	local -i _mssh_complete_remaining
	# synchronous zsh-autosuggestions waits for the strategy while the operator types: 80 ms, as the slowest key measured with
	# bytecode (EL7's Python 3.6, 10,000 hosts and 20,000 history lines, a fast CPU) took 57 to 67 ms at the median, and a key that
	# answers within 100 ms reads as instant
	(( ${+ZSH_AUTOSUGGEST_USE_ASYNC} )) || _mssh_complete_limit=0.08
	# job control off while the query starts, before zsh 5.8, and Ctrl-C ignored in it (see _mssh_complete_setup)
	(( _mssh_complete_grabs )) && setopt local_options no_monitor
	exec {_mssh_complete_qfd}< <(trap '' INT; _mssh_complete_request 'ghost=1 zas=1 nul=0' "$1" '' | _mssh_complete_engine query 2>/dev/null)
	(( _mssh_complete_end = EPOCHREALTIME + _mssh_complete_limit ))
	while true; do
		# whole hundredths for zselect, rounded up: truncated, a limit of 0.05 waited 40 ms
		(( _mssh_complete_remaining = (_mssh_complete_end - EPOCHREALTIME) * 100 + 0.99 ))
		(( _mssh_complete_remaining > 0 )) || break
		zselect -t $_mssh_complete_remaining -r $_mssh_complete_qfd || break
		sysread -i $_mssh_complete_qfd _mssh_complete_chunk || break
		_mssh_complete_resp+=$_mssh_complete_chunk
	done
	exec {_mssh_complete_qfd}<&-
	[[ $_mssh_complete_resp == MSSHC1$'\n'*$'\n'E$'\n' ]] || return 0
	for _mssh_complete_line in "${(@f)_mssh_complete_resp}"; do
		[[ $_mssh_complete_line == 'G '*$'\t'?* ]] && typeset -g suggestion="$1${_mssh_complete_line#*$'\t'}" && typeset -ga _mssh_complete_own && _mssh_complete_own=("$suggestion")
		# no text: the shell's history holds a line that starts so and is not drawn. The plugin's completion strategy, where the history strategy does not
		# find that line first, would draw TAB's first match, as said in _mssh_complete_zas_fetch: the plugin's own setting (that function's local)
		# stops it. Where the list names that strategy and it reads no such setting (0.6.0 to 0.6.3) the typed text alone ends the plugin's asking
		[[ $_mssh_complete_line == 'G '*$'\t' && -n ${_mssh_complete_fetched-} ]] && ZSH_AUTOSUGGEST_COMPLETION_IGNORE='*' &&
			[[ "$ZSH_AUTOSUGGEST_STRATEGY" == *completion* && ${functions[_zsh_autosuggest_strategy_completion]-} != *_COMPLETION_IGNORE* ]] && typeset -g suggestion=$1
	done
	return 0
}

_mssh_complete_hides() {
	# whether zsh-autosuggestions must not draw line $1: it names mssh and holds a word written like one of mssh's password options
	# (the engine's password_like, which says what the two patterns read), or a web address with a password (render_glue)
	emulate -L zsh
	local MATCH MBEGIN MEND _mssh_complete_name=@MSSH_NAME@ _mssh_complete_word=@PASSWORD_WORD@
	local -a match mbegin mend
	[[ $1 =~ $_mssh_complete_name && $1 =~ $_mssh_complete_word ]]
}

_mssh_complete_zas_fetch() {
	# what zsh-autosuggestions' _zsh_autosuggest_fetch_suggestion runs (_mssh_complete_zas_wrap sees to it): the function it had, kept as
	# $1, with the operator's whole list. A line _mssh_complete_hides names is not drawn, whichever strategy found it, and no later one is
	# asked: completion would draw TAB's first match, which can be the hidden line's command with another program's password in it. mssh's own
	# text (_mssh_complete_own) is drawn, also in such a line's place where the list has another strategy first. In the operator's options, as the
	# plugin's own runs, but for two that the key autosuggest-fetch, which runs outside the plugin's emulate, brings along: nounset (the plugin's
	# loop and that key read a suggestion that is not set where no line was found or the line found is hidden) and ksh_arrays (the plugin's loop
	# would ask its first strategy alone)
	setopt local_options unset no_ksh_arrays
	local _mssh_complete_fetched=$1 ZSH_AUTOSUGGEST_COMPLETION_IGNORE="${ZSH_AUTOSUGGEST_COMPLETION_IGNORE-}"
	# (unset, not emptied: the strategy makes it anew as an array, as it holds the line typed: _mssh_complete_tab_key. An assignment here,
	# in the operator's options, warns under warn_nested_var)
	unset _mssh_complete_own
	shift
	$_mssh_complete_fetched "$@"
	if [[ ${suggestion-} != "$_mssh_complete_own" ]] && _mssh_complete_hides "$suggestion"; then
		unset suggestion
		[[ "${(j: :)ZSH_AUTOSUGGEST_STRATEGY} " == 'mssh '* ]] || _zsh_autosuggest_strategy_mssh "$1"
	fi
	typeset -g suggestion="${suggestion-}"
}

_mssh_complete_ghost_unmark() {
	# drop the grey text's highlights, found by their style: zsh moves a highlight along with the text
	# typed before it, so it is no longer where it was put
	[[ -n $_mssh_complete_drawn ]] && region_highlight=("${(@)region_highlight:#<-> <-> ${(b)_mssh_complete_drawn}}")
}

_mssh_complete_ghost_clear() {
	# drop the grey text (inside a widget)
	[[ -n $_mssh_complete_shown ]] || return 0
	POSTDISPLAY=
	_mssh_complete_ghost_unmark
	_mssh_complete_shown=
}

_mssh_complete_ghost_show() {
	# show $1 as grey text after the buffer (inside a widget)
	_mssh_complete_ghost_clear
	[[ -n $1 ]] || return 0
	POSTDISPLAY=$1
	_mssh_complete_shown=$1
	region_highlight+=("$#BUFFER $(( $#BUFFER + $#POSTDISPLAY )) $_mssh_complete_style")
	# the style as zsh reports it, to find the highlight again
	_mssh_complete_drawn=${region_highlight[-1]#<-> <-> }
}

_mssh_complete_ghost_cancel() {
	# forget the pending query
	[[ -n $_mssh_complete_fd ]] || return 0
	zle -F $_mssh_complete_fd 2>/dev/null
	{ exec {_mssh_complete_fd}<&-; } 2>/dev/null   # (behind the exec itself, 2>/dev/null would hold for the shell from then on)
	_mssh_complete_fd=
}

_mssh_complete_ghost_ready() {
	# zle -F handler: the engine answered the query for the buffer in _mssh_complete_asked
	emulate -L zsh
	local _mssh_complete_qfd=$1 _mssh_complete_resp= _mssh_complete_chunk _mssh_complete_line _mssh_complete_text=
	while sysread -i $_mssh_complete_qfd _mssh_complete_chunk 2>/dev/null; do
		_mssh_complete_resp+=$_mssh_complete_chunk
	done
	zle -F $_mssh_complete_qfd
	exec {_mssh_complete_qfd}<&-
	_mssh_complete_fd=
	[[ $_mssh_complete_resp == MSSHC1$'\n'*$'\n'E$'\n' ]] || return 0
	for _mssh_complete_line in "${(@f)_mssh_complete_resp}"; do
		[[ $_mssh_complete_line == 'G '* ]] && _mssh_complete_text=${_mssh_complete_line#*$'\t'}
	done
	[[ -n $_mssh_complete_text ]] && zle _mssh_complete_ghost_answer -- "$_mssh_complete_text"
	return 0
}

_mssh_complete_ghost_answer() {
	# widget: show the answer if the buffer is still the one asked about
	emulate -L zsh
	[[ $BUFFER == "$_mssh_complete_asked" ]] && (( CURSOR == $#BUFFER )) || return 0
	_mssh_complete_ghost_show "$1"
	zle -R
}

_mssh_complete_ghost_redraw() {
	# line-pre-redraw hook: keep the grey text in step with the buffer
	emulate -L zsh
	local _mssh_complete_prior=$_mssh_complete_last _mssh_complete_full
	if (( ${+functions[_zsh_autosuggest_start]} )); then
		# zsh-autosuggestions loaded after the first prompt (zinit turbo, zsh-defer): mssh becomes
		# its first strategy, and once it has wrapped the widgets its grey text replaces ours
		_mssh_complete_zas_strategy
		if [[ $widgets[forward-char] != user:_mssh_complete_accept_forward-char ]]; then
			_mssh_complete_ghost_handover
			return 0
		fi
	fi
	if [[ $BUFFER == "$_mssh_complete_prior" ]]; then
		if (( CURSOR != $#BUFFER )); then
			_mssh_complete_ghost_clear
		elif [[ -n $_mssh_complete_shown && -z ${(M)region_highlight:#<-> <-> ${(b)_mssh_complete_drawn}} ]]; then
			# zsh-syntax-highlighting emptied region_highlight after the key (see _mssh_complete_warn_redraw)
			region_highlight+=("$#BUFFER $(( $#BUFFER + $#POSTDISPLAY )) $_mssh_complete_style")
		fi
		return 0
	fi
	# more keys are waiting (a paste, typing ahead): the last one's redraw asks, one engine and not one per key. The grey text
	# is gone until then (it was the answer for a line that is no more: a Right key taking it would put its text on this one)
	if (( PENDING )); then
		_mssh_complete_ghost_clear
		_mssh_complete_last=
		return 0
	fi
	_mssh_complete_last=$BUFFER
	if [[ -n $_mssh_complete_shown ]] && (( CURSOR == $#BUFFER )); then
		_mssh_complete_full=$_mssh_complete_prior$_mssh_complete_shown
		if [[ $BUFFER == "$_mssh_complete_prior"?* && $_mssh_complete_full == "$BUFFER"?* ]]; then
			# typed (or took) the next characters of the grey text: show the rest without a new query
			_mssh_complete_ghost_show "${_mssh_complete_full#"$BUFFER"}"
			return 0
		fi
	fi
	_mssh_complete_ghost_clear
	_mssh_complete_ghost_cancel
	(( CURSOR == $#BUFFER )) && _mssh_complete_is_mssh "$BUFFER" || return 0
	_mssh_complete_asked=$BUFFER
	# job control off while the query starts, before zsh 5.8, and Ctrl-C ignored in it (see _mssh_complete_setup)
	(( _mssh_complete_grabs )) && setopt local_options no_monitor
	exec {_mssh_complete_fd}< <(trap '' INT; _mssh_complete_request 'ghost=1 nul=0' "$BUFFER" '' | _mssh_complete_engine query 2>/dev/null)
	zle -F $_mssh_complete_fd _mssh_complete_ghost_ready
}

_mssh_complete_ghost_handover() {
	# stop drawing grey text: drop ours (not what zsh-autosuggestions shows) and the hooks
	add-zle-hook-widget -d line-pre-redraw _mssh_complete_ghost_redraw
	add-zle-hook-widget -d line-finish _mssh_complete_ghost_finish
	_mssh_complete_ghost_cancel
	[[ -n $_mssh_complete_shown && $POSTDISPLAY == "$_mssh_complete_shown" ]] && POSTDISPLAY=
	_mssh_complete_ghost_unmark
	_mssh_complete_shown= _mssh_complete_last=
}

_mssh_complete_ghost_finish() {
	# line-finish hook: no grey text on a line that was accepted
	emulate -L zsh
	_mssh_complete_ghost_cancel
	_mssh_complete_ghost_clear
	_mssh_complete_last=
}

_mssh_complete_accept_for() {
	# forward-char, end-of-line, forward-word and their vi forms, $1 the one: with grey text showing at the end of the line, take all of it
	# (one word for the word widgets); else do the usual, $2: the builtin, or the operator's widget under its alias. Each widget has a
	# function of its own that says which it is: $WIDGET stays the caller's when one of the operator's widgets calls it (zle end-of-line)
	emulate -L zsh
	setopt extended_glob
	# prefixed: the widget it falls back to runs inside
	local _mssh_complete_widget=$1 _mssh_complete_usual=$2 _mssh_complete_take
	local -a _mssh_complete_words
	shift 2
	# (called again by what it calls: at a second setup, the rc file read again, the glue took a plugin's wrapper around its own widget for
	# the usual one. The builtin ends that)
	[[ " ${_mssh_complete_accepting-} " == *" $_mssh_complete_widget "* ]] && _mssh_complete_usual=.$_mssh_complete_widget
	local _mssh_complete_accepting="${_mssh_complete_accepting-} $_mssh_complete_widget"
	# (what is drawn is what is taken: a Ctrl-C empties POSTDISPLAY and leaves _mssh_complete_shown, and one widget calling two
	# accept widgets runs no redraw hook between the calls, so the second would take the same text again)
	if [[ -n $_mssh_complete_shown && $POSTDISPLAY == "$_mssh_complete_shown" ]] && (( CURSOR == $#BUFFER )); then
		_mssh_complete_take=$_mssh_complete_shown
		if [[ $_mssh_complete_widget == *forward-word ]]; then
			# the first shell word, escapes and quotes kept with it
			_mssh_complete_words=(${(z)_mssh_complete_take})
			_mssh_complete_take=${_mssh_complete_words[1]:+${(M)_mssh_complete_take##[[:space:]]#}${_mssh_complete_words[1]}}
		fi
		BUFFER+=${_mssh_complete_take:-$_mssh_complete_shown}
		POSTDISPLAY=
		CURSOR=$#BUFFER
		return 0
	fi
	zle $_mssh_complete_usual -- "$@"
}

_mssh_complete_ghost_setup() {
	# grey text with own widgets (zsh 5.3 and later, a terminal with colours). Not under the operator's
	# sh_glob: zsh's add-zle-hook-widget runs the hooks in the operator's options, and there finds none
	# of them ("No such widget" at every key; a zle-line-init or -finish widget set before stops too)
	[[ -o sh_glob ]] && return 0
	emulate -L zsh
	autoload -Uz is-at-least add-zle-hook-widget
	is-at-least 5.3 || return 0
	[[ -n $TERM && $TERM != dumb ]] || return 0
	zmodload zsh/zleparameter zsh/system 2>/dev/null || return 0
	local _mssh_complete_widget _mssh_complete_usual _mssh_complete_key _mssh_complete_under
	typeset -g _mssh_complete_fd= _mssh_complete_asked= _mssh_complete_last= _mssh_complete_shown= _mssh_complete_drawn=
	typeset -g _mssh_complete_style=fg=8
	[[ $TERM == *256col* ]] && _mssh_complete_style=fg=244
	(( _mssh_complete_memo )) && _mssh_complete_style+=' memo=mssh-ghost'
	zle -N _mssh_complete_ghost_answer
	zle -N _mssh_complete_ghost_redraw
	zle -N _mssh_complete_ghost_finish
	add-zle-hook-widget line-pre-redraw _mssh_complete_ghost_redraw
	add-zle-hook-widget line-finish _mssh_complete_ghost_finish
	for _mssh_complete_widget in forward-char vi-forward-char end-of-line vi-end-of-line forward-word emacs-forward-word vi-forward-word; do
		# taken again where what is there is not the glue's own: an rc file read again may define the widget anew (_mssh_complete_accept_for
		# ends a plugin's wrapper around the glue's own). Not where an older glue took it (its alias, and no accept function of this one):
		# its one function ends nothing, and the two would call each other
		[[ -n ${widgets[$_mssh_complete_widget]} && ${widgets[$_mssh_complete_widget]} != user:_mssh_complete_accept* ]] &&
			(( ! ${+widgets[_mssh_complete_orig_$_mssh_complete_widget]} || ${+functions[_mssh_complete_accept_$_mssh_complete_widget]} )) || continue
		# nor where zsh-syntax-highlighting's wrappers stand over the glue's own, the rc file read again (0.5 and later, on zsh 5.9 only
		# before 0.8; fast-syntax-highlighting's too). Each wraps the widget that has its function's name, and a reading adds one: taken
		# for what the key did before, they would take the place of the operator's widget under its alias. A step goes on only to
		# PREFIX-NAME, longer than NAME, so the walk ends (releases before 0.5 name a key's wrapper as the key, which two keys swapped by
		# zle -A turn into a ring)
		_mssh_complete_under=$_mssh_complete_widget
		while [[ $widgets[$_mssh_complete_under] == user:_zsh_highlight_widget_*-$_mssh_complete_under ]]; do
			_mssh_complete_under=${widgets[$_mssh_complete_under]#user:_zsh_highlight_widget_}
		done
		[[ $widgets[$_mssh_complete_under] == user:_mssh_complete_accept* ]] && continue
		# a builtin is called by its own name, .NAME, with no alias: a plugin loaded later wraps an alias of a builtin as one, and calls
		# the ".NAME" of the alias, which is none
		_mssh_complete_usual=.$_mssh_complete_widget
		if [[ $widgets[$_mssh_complete_widget] != builtin ]]; then
			_mssh_complete_usual=_mssh_complete_orig_$_mssh_complete_widget
			zle -A $_mssh_complete_widget $_mssh_complete_usual
		fi
		functions[_mssh_complete_accept_$_mssh_complete_widget]="_mssh_complete_accept_for $_mssh_complete_widget $_mssh_complete_usual \"\$@\""
		zle -N $_mssh_complete_widget _mssh_complete_accept_$_mssh_complete_widget
	done
	# Ctrl-Right and Alt-Right take a word, unless they are bound already
	for _mssh_complete_key in '^[[1;5C' '^[[1;3C'; do
		[[ $(bindkey "$_mssh_complete_key" 2>/dev/null) == *undefined-key* ]] && bindkey "$_mssh_complete_key" forward-word
	done
}

_mssh_complete_warn_unmark() {
	# drop our marks, found by their style: zsh moves a mark along with the text edited before it, so
	# it is no longer where it was put (from zsh 5.9 the style holds memo=mssh-warn; before, another
	# plugin's highlight in just that style goes too)
	[[ -n $_mssh_complete_warn_drawn ]] && region_highlight=("${(@)region_highlight:#<-> <-> ${(b)_mssh_complete_warn_drawn}}")
	_mssh_complete_warn_drawn=
	_mssh_complete_warn_marks=()
}

_mssh_complete_warn_mark() {
	# draw the last answer's marks: only the word at the cursor changed since, so the marks after it
	# move with the end of the line
	local _mssh_complete_span
	local -i _mssh_complete_from _mssh_complete_to
	for _mssh_complete_span in "${_mssh_complete_warn_marks[@]}"; do
		_mssh_complete_from=${_mssh_complete_span% *} _mssh_complete_to=${_mssh_complete_span#* }
		if (( _mssh_complete_from >= _mssh_complete_warn_cursor )); then
			(( _mssh_complete_from += $#BUFFER - _mssh_complete_warn_length, _mssh_complete_to += $#BUFFER - _mssh_complete_warn_length ))
		fi
		region_highlight+=("$_mssh_complete_from $_mssh_complete_to $_mssh_complete_warn_style")
	done
	# the style as zsh reports it (fg=red,underline), to find the marks again
	(( $#_mssh_complete_warn_marks )) && _mssh_complete_warn_drawn=${region_highlight[-1]#<-> <-> }
}

_mssh_complete_warn_clear() {
	# drop our marks and the reason line (inside a widget)
	_mssh_complete_warn_unmark
	if [[ -n $_mssh_complete_warn_reason ]]; then
		_mssh_complete_warn_reason=
		zle -M ''
	fi
}

_mssh_complete_warn_cancel() {
	# forget the pending query for warnings
	[[ -n $_mssh_complete_warn_fd ]] || return 0
	zle -F $_mssh_complete_warn_fd 2>/dev/null
	{ exec {_mssh_complete_warn_fd}<&-; } 2>/dev/null   # (as in _mssh_complete_ghost_cancel)
	_mssh_complete_warn_fd=
}

_mssh_complete_warn_ask() {
	# ask for warnings about the line, after $1 hundredths of a second
	_mssh_complete_warn_asked=$BUFFER$'\0'$CURSOR
	# job control off while the query starts, before zsh 5.8, and Ctrl-C ignored in it (see _mssh_complete_setup)
	(( _mssh_complete_grabs )) && setopt local_options no_monitor
	exec {_mssh_complete_warn_fd}< <(
		trap '' INT
		(( $1 > 0 )) && zselect -t $1
		_mssh_complete_request 'diag=1 nul=0' "$LBUFFER" "$RBUFFER" | _mssh_complete_engine query 2>/dev/null)
	zle -F $_mssh_complete_warn_fd _mssh_complete_warn_ready
}

_mssh_complete_warn_redraw() {
	# line-pre-redraw hook: ask for warnings when a finished word changed (zsh keeps the reason line
	# shown by itself: drawing it again here would cover zsh's completion listings)
	emulate -L zsh
	setopt extended_glob
	# more keys are waiting, on a line with an mssh command: the grey text is for the line before them (zsh-autosuggestions'
	# _zsh_autosuggest_modify gives the old text back while keys are waiting, in its synchronous mode too, before it checks it
	# against what was typed), and a Right among them would take it for this one: x, Right, Enter at mssh gp ran gpxu[01-16] nvidia-smi. (Without the plugin it is the glue's own, which clears itself when keys are waiting)
	(( PENDING )) && _mssh_complete_in_mssh && POSTDISPLAY=
	# the line without the word at the cursor, which is still being typed
	local _mssh_complete_key=${LBUFFER%%[^[:space:]]#}$'\0'${RBUFFER##[^[:space:]]#}
	if [[ $_mssh_complete_key == "$_mssh_complete_warn_key" ]]; then
		# zsh-syntax-highlighting empties region_highlight after each key before zsh 5.9 (and before its
		# 0.8, on any zsh): mark again
		[[ -n $_mssh_complete_warn_drawn && -z ${(M)region_highlight:#<-> <-> ${(b)_mssh_complete_warn_drawn}} ]] && _mssh_complete_warn_mark
		return 0
	fi
	# more keys are waiting: the last one's redraw asks
	(( PENDING )) && return 0
	_mssh_complete_warn_key=$_mssh_complete_key
	_mssh_complete_warn_cancel
	# the marks shown stay until the answer, but no longer redrawn: they were placed for other words
	_mssh_complete_warn_marks=()
	if ! _mssh_complete_is_mssh "$BUFFER"; then
		_mssh_complete_warn_clear
		return 0
	fi
	# while the prober works, ask again 0.3, 1 and 3 seconds after this answer
	_mssh_complete_warn_delays=(30 70 200)
	_mssh_complete_warn_ask 0
}

_mssh_complete_warn_ready() {
	# zle -F handler: the engine answered the query for warnings
	emulate -L zsh
	local _mssh_complete_qfd=$1 _mssh_complete_resp= _mssh_complete_chunk _mssh_complete_line _mssh_complete_reason= _mssh_complete_pending=0
	local -a _mssh_complete_marks _mssh_complete_fields
	while sysread -i $_mssh_complete_qfd _mssh_complete_chunk 2>/dev/null; do
		_mssh_complete_resp+=$_mssh_complete_chunk
	done
	zle -F $_mssh_complete_qfd
	exec {_mssh_complete_qfd}<&-
	_mssh_complete_warn_fd=
	[[ $_mssh_complete_resp == MSSHC1$'\n'*$'\n'E$'\n' ]] || return 0
	for _mssh_complete_line in "${(@f)_mssh_complete_resp}"; do
		case $_mssh_complete_line in
			('W '*)
				_mssh_complete_fields=("${(@ps:\t:)${_mssh_complete_line#W }}")
				_mssh_complete_marks+=("${_mssh_complete_fields[1]} ${_mssh_complete_fields[2]}") ;;
			('R '*) _mssh_complete_reason=${_mssh_complete_line#R } ;;
			('D '*) [[ " ${_mssh_complete_line#D } " == *' pending '* ]] && _mssh_complete_pending=1 ;;
		esac
	done
	zle _mssh_complete_warn_answer -- "$_mssh_complete_pending" "$_mssh_complete_reason" "${_mssh_complete_marks[@]}"
	return 0
}

_mssh_complete_warn_answer() {
	# widget: show the warnings if the line is still the one asked about
	emulate -L zsh
	if [[ $BUFFER$'\0'$CURSOR != "$_mssh_complete_warn_asked" ]]; then
		# keys since the question only changed the word being typed (else the redraw hook asked
		# anew): ask about the line as it is now
		_mssh_complete_warn_ask 0
		return 0
	fi
	local _mssh_complete_pending=$1 _mssh_complete_reason=$2 _mssh_complete_face=underline,fg=red
	shift 2
	[[ -n ${NO_COLOR-} ]] && _mssh_complete_face=underline
	(( _mssh_complete_memo )) && _mssh_complete_face+=' memo=mssh-warn'
	_mssh_complete_warn_unmark
	_mssh_complete_warn_marks=("$@")
	_mssh_complete_warn_style=$_mssh_complete_face
	_mssh_complete_warn_length=$#BUFFER _mssh_complete_warn_cursor=$CURSOR
	_mssh_complete_warn_mark
	# one zle -M in a widget: after a second one zsh draws the line a row too high
	if [[ -n $_mssh_complete_reason ]]; then
		_mssh_complete_warn_reason=$_mssh_complete_reason
		zle -M -- "$_mssh_complete_reason"
	elif [[ -n $_mssh_complete_warn_reason ]]; then
		_mssh_complete_warn_reason=
		zle -M ''
	fi
	if (( _mssh_complete_pending && $#_mssh_complete_warn_delays )); then
		_mssh_complete_warn_ask $_mssh_complete_warn_delays[1]
		shift _mssh_complete_warn_delays
	fi
	zle -R
}

_mssh_complete_warn_finish() {
	# line-finish hook: no warnings left on a line that was accepted
	emulate -L zsh
	_mssh_complete_warn_cancel
	_mssh_complete_warn_clear
	_mssh_complete_warn_key=
}

_mssh_complete_warn_setup() {
	# warnings under the line (zsh 5.3 and later), with grey text from either source; not under the
	# operator's sh_glob (see _mssh_complete_ghost_setup)
	[[ -o sh_glob ]] && return 0
	emulate -L zsh
	autoload -Uz is-at-least add-zle-hook-widget
	is-at-least 5.3 || return 0
	zmodload zsh/zleparameter zsh/system zsh/zselect 2>/dev/null || return 0
	typeset -g _mssh_complete_warn_fd= _mssh_complete_warn_asked= _mssh_complete_warn_key= _mssh_complete_warn_reason= _mssh_complete_warn_drawn=
	typeset -g _mssh_complete_warn_style=
	typeset -gi _mssh_complete_warn_length=0 _mssh_complete_warn_cursor=0
	typeset -ga _mssh_complete_warn_marks _mssh_complete_warn_delays
	zle -N _mssh_complete_warn_answer
	zle -N _mssh_complete_warn_redraw
	zle -N _mssh_complete_warn_finish
	add-zle-hook-widget line-pre-redraw _mssh_complete_warn_redraw
	add-zle-hook-widget line-finish _mssh_complete_warn_finish
}

_mssh_complete_setup() {
	# precmd, once, at the first prompt (plugins loaded after the mssh block are there by then):
	# Ctrl-R, warnings, and grey text through zsh-autosuggestions when it is loaded, else with own widgets
	add-zsh-hook -d precmd _mssh_complete_setup
	autoload -Uz is-at-least
	# before zsh 5.8 (its change 44214) the process of an `exec {fd}< <(...)` makes itself the terminal's
	# foreground process group when the shell does job control: Ctrl-C went to the query and left the line,
	# and the shell's next read failed until zsh took the terminal back. The queries start with job control
	# off there (local_options: setting monitor again would make zsh take its process group anew): the
	# process stays in the shell's group, which keeps the terminal. A Ctrl-C then reaches the query too,
	# which ignores it (`trap '' INT`; from zsh 5.8 it has a process group of its own, which Ctrl-C does not
	# reach): a query ended by it made zsh 5.5 now and then drop the line only at the next key, and that
	# key with it
	typeset -gi _mssh_complete_grabs=0 _mssh_complete_memo=0
	is-at-least 5.8 || _mssh_complete_grabs=1
	# from zsh 5.9 a highlight can carry a memo: the glue's own are then told apart from other plugins'
	is-at-least 5.9 && _mssh_complete_memo=1
	_mssh_complete_take_ctrl_r
	_mssh_complete_warn_setup
	if (( ${+functions[_zsh_autosuggest_start]} )); then
		_mssh_complete_zas_strategy
	else
		_mssh_complete_ghost_setup
	fi
}

_mssh_complete_zas_strategy() {
	# zsh-autosuggestions asks mssh first, also where the operator's list names it later (completion ahead of it would draw before the engine
	# is asked), and asks through _mssh_complete_zas_fetch. (In zsh's options: ksh_arrays would keep only its first strategy)
	emulate -L zsh
	# its strategies as words (also a list written as one string): joined and split on spaces, whatever
	# IFS the shell has ((s) alone joins an array with IFS first). Held in an array, so that the
	# count and the pattern below read words, also of a list of one word
	local -a _mssh_complete_strategies
	_mssh_complete_strategies=(${(j: :s: :)ZSH_AUTOSUGGEST_STRATEGY})
	(( $#_mssh_complete_strategies )) || _mssh_complete_strategies=(history)
	ZSH_AUTOSUGGEST_STRATEGY=(mssh ${_mssh_complete_strategies:#mssh})
	_mssh_complete_zas_wrap
}

_mssh_complete_zas_wrap() {
	# precmd, at every prompt: zsh-autosuggestions asks through _mssh_complete_zas_fetch, also once the plugin was read again, which gives it
	# its own function back, or another tool put its wrapper there. What is wrapped is kept under a name of its own each time: a tool's
	# wrapper may stand on top of an earlier one of ours, which goes on finding what it wrapped (under one name the two would call each
	# other without end)
	emulate -L zsh
	(( ${+functions[_zsh_autosuggest_fetch_suggestion]} )) && [[ $functions[_zsh_autosuggest_fetch_suggestion] != *'_mssh_complete_zas_fetch '* ]] || return 0
	typeset -gi _mssh_complete_zas_wraps
	(( ++_mssh_complete_zas_wraps ))
	functions[_mssh_complete_zas_fetched_$_mssh_complete_zas_wraps]=$functions[_zsh_autosuggest_fetch_suggestion]
	functions[_zsh_autosuggest_fetch_suggestion]="_mssh_complete_zas_fetch _mssh_complete_zas_fetched_$_mssh_complete_zas_wraps \"\$@\""
}

if [[ -o interactive ]]; then
	autoload -Uz add-zsh-hook
	add-zsh-hook precmd _mssh_complete_register
	add-zsh-hook precmd _mssh_complete_setup
	add-zsh-hook precmd _mssh_complete_zas_wrap
	# (the rc file read again: TAB is taken here, where its compinit has just defined the widget anew. At the prompt a plugin loaded in
	# front of this file, as zsh-autosuggestions, has wrapped it, and it would not be taken then)
	[[ -z ${_mssh_complete_tab_taken-} ]] || _mssh_complete_register
fi
'''

# Both fish glue files ask the engine through these (a file defines them again when it loads: the same text)
_FISH_QUERY = r'''function __mssh_complete_locale
	# the locale fish runs in, as request flags: the LC_ALL, LC_CTYPE and LANG it exports (fish follows no
	# others), escaped as in URLs, empty when not exported. Named, not measured: in a single-byte locale,
	# C included, fish reads text as UTF-8 (unless fish_allow_singlebyte_locale is set), whatever the
	# terminal shows
	set -l flags
	for name in LC_ALL LC_CTYPE LANG
		set -l value
		set -qx $name; and set value (string escape --style=url -- "$$name")
		set -a flags (string lower -- $name)="$value"
	end
	echo $flags
end
function __mssh_complete_request --argument-names flags before after word
	# print a request with flags (and the locale fish runs in) for the line before and after the cursor,
	# then the history tail
	set -l keep 1000
	set -q MSSH_COMPLETE_SHELL_HISTORY; and set keep $MSSH_COMPLETE_SHELL_HISTORY
	set -l locale (__mssh_complete_locale)
	# (a builtin: the line typed is no program's argument, which ps shows)
	string join0 -- MSSHC1 fish $FISH_VERSION "$flags term=$TERM $locale" "$before" "$after" "$word"
	# the history builtin: the operator's history function or alias (one showing times) would change the lines
	builtin history search -n $keep 2>/dev/null
end
function __mssh_complete_query --argument-names flags before after word
	# print the records of the engine's answer, one per line; status 1, and nothing printed anywhere,
	# when there is no answer within MSSH_COMPLETE_TIMEOUT seconds. With "ask" in flags a second one may
	# follow, by the host's own limit: the engine then goes on for that, past the signal sent below
	set -l limit 0.3
	set -q MSSH_COMPLETE_TIMEOUT; and set limit $MSSH_COMPLETE_TIMEOUT
	set -l lines
	if command -sq timeout
		set lines (__mssh_complete_request "$flags" "$before" "$after" "$word" | command timeout $limit @ENGINE@ query 2>/dev/null)
	else
		# no coreutils timeout (macOS): sh keeps the time limit. It runs the engine in the background on
		# files (the request read whole first, so fish never waits to write it), and a timer that ends
		# it as timeout does; it prints what the engine has written once that has ended. The files are
		# the operator's alone and lose their names once they are open: the line typed, a password on
		# it too, stands in no file that has a name while the engine runs. A failure to start the
		# engine is then sh's to report (fish prints its own on the terminal)
		set lines (__mssh_complete_request "$flags" "$before" "$after" "$word" | command sh -c '
			limit=$1
			shift
			cleanup() {
				kill "$engine"
				rm -f "$request" "$answer"
				exit 1
			}
			trap cleanup HUP INT TERM
			request=$(mktemp) && answer=$(mktemp) || cleanup
			cat >"$request"
			exec 3<"$request" 4>"$answer" 5<"$answer"
			rm -f "$request" "$answer"
			"$@" <&3 >&4 3<&- 4>&- 5<&- &
			engine=$!
			(sleep "$limit"; kill "$engine") >/dev/null 2>&1 3<&- 4>&- 5<&- &
			timer=$!
			wait "$engine"
			kill "$timer"
			cat <&5
		' sh $limit @ENGINE@ query 2>/dev/null)
	end
	# the second answer takes the place of the first if it is whole, but for "vain" (the host gave no names)
	set -l second (contains -i -- MSSHC1 $lines[2..-1])
	if set -q second[1]
		test "$lines[-1]" = E; and test "$lines[-2]" != 'D vain'; and set -e lines[1..$second]
		or set lines $lines[1..$second]
	end
	test (count $lines) -ge 2; and test "$lines[1]" = MSSHC1; and test "$lines[-1]" = E; or return 1
	set -q lines[3]; and printf '%s\n' $lines[2..-2]
	return 0
end'''

def _fish_nested(text, depth):
	'''text indented by depth tabs, to sit inside a glue's blocks.'''
	return '\n'.join('\t' * depth + line if line else line for line in text.split('\n'))

FISH_GLUE = r'''# MSSH_COMPLETE_GLUE @VERSION@ fish: autocomplete for mssh (multiSSH3), protocol MSSHC1
# Generated by `mssh --completion fish`. Loading it only defines functions and registers one.
switch "$FISH_VERSION"
	case '1.*' '2.*'
		# needs fish 3.0 or later: register nothing
	case '*'
''' + _fish_nested(_FISH_QUERY, 2) + r'''
		function __mssh_complete_local_word --argument-names word
			# with no answer from the engine, whether file names are right for word: the first word, a word the engine would read as
			# hosts, and the value of one of mssh's file options (the word after it, or after its =, not after a --, which ends
			# mssh's options). Elsewhere, which the glue cannot tell without the engine, it may be a remote command's word or a password
			set -l words (commandline -opc)
			set -e words[1]
			set -l named @FILE_OPTIONS@
			if string match -q -- '-*=*' "$word"
				set -a words (string replace -r '(?s)=.*' '' -- "$word")
			else if not set -q words[1]
				not string match -q -- '-*' "$word"
				return
			end
			contains -- $words[-1] $named; and not contains -- -- $words[1..-2]
		end
		function __mssh_complete_under --argument-names word
			# the names after word that start with its directories, which are the remote host's: fish completes each as the start of one of
			# this machine, s/zz as subx/zzother, and wrote that name over it
			string match -r -- '(?s)^'(string escape --style=regex -- (string replace -r '[^/]*$' '' -- "$word"))'.*' $argv[2..-1]
		end
		function __mssh_complete_file_names --argument-names word remote
			# the file names word starts, after an option's = too: fish 3.3's __fish_complete_path takes the whole word for a path. An option's = is
			# one with no quote and no backslash in front of it: what follows keeps the operator's quotes
			set -l names
			if string match -qr -- '^-[^=\'"\\\\]*=' "$word"
				set -l value
				begin
					set -l IFS
					set value (string replace -r '^-[^=\'"\\\\]*=' '' -- "$word")
				end
				set names (__fish_complete_path "$value" | string replace -r -- '^' (string replace -r '(?s)=.*' '=' -- "$word"))
			else
				set names (__fish_complete_path "$word")
			end
			if test "$remote" = 1
				# (a copy's path on the remote host. The names come without quotes: word too, which string unescape reads with a quote left open)
				set word (string replace -r '[^/]*$' '' -- "$word")
				set word (string unescape -- "$word")
				set names (__mssh_complete_under "$word" $names)
			end
			set -q names[1]; and printf '%s\n' $names
		end
		function __mssh_complete
			# (each as one text, its line breaks in it, which the engine is told by the flag lines: with IFS empty a substitution is not split)
			set -l before
			set -l full
			set -l after
			set -l word
			set -l whole_word
			begin
				set -l IFS
				set before (commandline -cp)
				set full (commandline -p)
				set after (string sub -s (math (string length -- "$before") + 1) -- "$full")
				set word (commandline -ct)
				set whole_word (commandline -t)
			end
			set -l remote 0
			# (a TAB: fish's own suggestions call no function. In a path on the remote host the engine may ask that host for its names. Not where
			# more words of a quoted command stand behind the cursor in the word: fish 3.7 and 4.2 give the whole, as 3.3 and 4.0 do under another
			# name of mssh's, and the last path would be completed)
			set -l ask "ask=$MSSH_COMPLETE_REMOTE_TIMEOUT"
			set -l at (commandline -C -t 2>/dev/null)
			# (before fish 3.7, -C counts on the line as typed, while behind sudo, and, time and the like, or under another name of mssh's, fish
			# completes a line that it rewrote: where -C is not the length of that line up to its cursor, the place in the word is not known.
			# Seen in 3.3; 3.0 to 3.6 are taken to do as it does)
			set -l cursor (commandline -C 2>/dev/null)
			set -l upto (commandline -cb 2>/dev/null)
			set -l placed 1
			string match -qr '^3\.[0-6]\.' -- "$FISH_VERSION"; and test "$cursor" != (string length -- "$upto"); and set at 0; and set placed 0
			if string match -qr -- "(?s)^.{$at}.*[\s;&|<>]" "$word" 2>/dev/null
				# (nor would a name of this machine's go in at the cursor: fish 3.7 and 4.2 put it in at the command's end, and the cursor behind the quote)
				test $placed = 1; and return
				set ask
			end
			# (with a $(...) in double quotes in the word, fish 3.4 and later take what stands behind it for text of no quote. The word is read from its start: a
			# $( in single quotes is only text)
			set -l parted 0
			not string match -qr '^3\.[0-3]\.' -- "$FISH_VERSION"
			and string match -qr -- '(?s)^(?:[^\'"\\\\]|\\\\.|\'(?:[^\'\\\\]|\\\\.)*\'|"(?:[^"\\\\$]|\\\\.|\$(?!\())*")*"(?:[^"\\\\$]|\\\\.|\$(?!\())*\$\(' "$whole_word"
			and set parted 1
			# (so with a quote right behind the cursor a name would go in behind that quote: nothing goes in there)
			test $parted = 1; and string match -qr -- "(?s)^.{$at}[\"']" "$whole_word" 2>/dev/null
			and return
			set -l lines (__mssh_complete_query "nul=0 lines=1 $ask" "$before" "$after" "$word")
			or begin
				# no answer (slow, failing or missing engine): file names where they are right, as in the bash glue (with -G, -f's value, -fs's
				# too, is the remote host's: the word behind the option or behind its =. Every other file option's is this machine's)
				set -l given (commandline -opc)
				set -l option $given[-1]
				string match -q -- '-*=*' "$word"; and set option (string replace -r '(?s)=.*' '' -- "$word")
				string match -qr -- '^(-G|-gm|--gather_mode)$' $given; and contains -- "$option" -f -s -fs --file --file_sync; and set remote 1
				# (behind two words side by side that are no options plain names alone, as in the bash glue)
				set -l out '^$'
				string match -qr -- '@TWO_WORDS@' " $given[2..-1]"; and set out '^[^\t]*[^\t[:alnum:]/._+,@%=:-]'
				# (none where one of them is not plain: the plain ones alone would go in as if they were all, zz1 beside zz&c)
				set -l names (__mssh_complete_local_word "$word"; and __mssh_complete_file_names "$word" $remote)
				set -q names[1]; and not string match -qr -- $out $names; and printf '%s\n' $names
				return
			end
			set -l files 0
			set -l whole 0
			set -l spaced 0
			for line in $lines
				set -l rest (string sub -s 3 -- "$line")
				switch (string sub -l 1 -- "$line")
					case D
						for item in (string split ' ' -- "$rest")
							contains -- $item files; and set files 1
							contains -- $item whole; and set whole 1
							contains -- $item spaced; and set spaced 1
							contains -- $item remote; and set remote 1
						end
					case C
						set -l fields (string split \t -- "$rest")
						printf '%s\t%s\n' $fields[1] $fields[2]
					case X
						set -l fields (string split \t -- "$rest")
						set -l words $fields[3..-1]
						# the word is completed as the remote shell reads it (its backslashes off), and the words go in as
						# mssh's remote command needs them, a backslash before each character the remote shell reads (fish
						# quotes that in turn: zza&b goes in as zza\\\&b). In a remote command typed as words one holding
						# whitespace is left out (mssh would run each command word as a command of its own), in a quoted argument
						# too (D quoted alone: mssh joins it with the other words); in a quoted command (D whole; from an engine
						# before 6.41, its prefix in $fields[2]), which mssh hands on whole, a space and a tab are quoted too, and
						# only a newline leaves a name out
						# (whitespace as mssh splits its command words, Python's str.split: the separators \x1c to \x1f and the
						# no-break spaces too)
						# (and the \x01, which stands in for the backslash below: a name that holds one is left out)
						set -l blank '[\s\x{01}\x{1c}-\x{1f}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]'
						set -l chars '([][\\\\\'"$`|&;<>()!*?{}#])'
						test -n "$fields[2]"; and set whole 1
						if test $whole = 1
							set blank '[\n\x{01}]'
							set chars '([][\\\\\'"$`|&;<>()!*?{}# \t])'
						end
						# (a quote the remote command opens at the word's start, cat 'zz in double quotes: the names are looked up without it)
						set -l opened (string match -r -- '^["\'](?=[^~"\'\\\\$`][^"\'\\\\$`]*$)' "$words[-1]")
						test -n "$opened"; and set words[-1] (string sub -s 2 -- "$words[-1]")
						test -n "$words[-1]"; and set words[-1] (string replace -ra '\\\\(.)' '$1' -- $words[-1])
						# (a plain word stands for one in front that holds a ( or one of ; | & < >. What it has in front of its = stays: A=_ for env)
						set -l front
						for name in $words[1..-2]
							string match -qr -- '[(;|&<>]' $name; and set name (string replace -r -- '(?s)^["\']?([^=(;|&<>"\']*=|).*' '$1_' $name)
							set -a front $name
						end
						set -l cmdline (string join ' ' -- (string escape -- $front))
						if test -n "$words[-1]"
							set cmdline "$cmdline "(string escape -- $words[-1])
						else
							set cmdline "$cmdline "
						end
						# (a word starting with a dash, mssh h -- -x, would be taken for an option of complete after the -C. No command
						# starts with a dash: nothing for it)
						set -l typed (string trim -l -- "$cmdline")
						set -l items (string match -q -- '-*' "$typed"; or complete -C "$typed")
						for item in (__mssh_complete_under "$words[-1]" $items)
							set -l parts (string split -m 1 \t -- $item)
							# (D spaced: behind an option of the command mssh quotes a word with a blank in it for the hosts, so it goes in for this shell alone)
							set -l once 0
							if string match -qr -- $blank $parts[1]
								test $spaced = 1; and not string match -qr -- '[\t\n\x{01}]|^\s|\s$' $parts[1]; or continue
								set once 1
							end
							# a function of this shell's own is no command on the remote host, as in the bash glue
							# (_mssh_complete_delegate): by name, a leading underscore (the glue's, fish's __fish_*) or
							# fish's own that only make sense in fish, unless a file here or a command on PATH has the
							# name. The operator's other functions stay, and fish's that remote shells have too (ls, cd)
							if string match -qr -- '^(_.*|fish_.*|N_|contains_seq|cdh|dirh|nextd|nextd-or-.*|prevd|prevd-or-.*|funced|funcsave|psub|vared|down-or-search|up-or-search|edit_command_buffer|delete-or-exit|prompt_hostname|prompt_login|prompt_pwd)$' $parts[1]
								and functions -q -- $parts[1]
								test -e $parts[1]; or command -sq -- $parts[1]; or continue
							end
							# (behind a $(...) in the double quotes fish puts a backslash in front of each of these that the quote then keeps: k;r became k\\\;r, and
							# the remote shell ran r)
							test $parted = 1; and string match -qr -- '[][\'|&;<>()*?{}#\s]|^~' $parts[1]; and continue
							# (a control character stands in for the backslash: fish 3.3 reads a backslash before $1 as quoting it). A
							# ~ a name starts with too: the word went to complete -C escaped, so it is a local name's, which the remote
							# shell would expand
							if test $once = 1
								:
							else if test -z "$opened"
								set parts[1] (string replace -ra -- $chars \x01'$1' $parts[1] | string replace -r -- '^~' \x01'~' | string replace -a \x01 '\\')
							else
								# (inside the quote opened, which ends behind a name, not behind a directory; none that it would not keep as it is)
								string match -qr -- '["\'\\\\$`]' $parts[1]; and continue
								set parts[1] $opened(string replace -r -- '([^/])$' '$1'$opened $parts[1])
							end
							set item (string join \t -- $parts)
							printf '%s%s\n' $fields[2] $item
						end
				end
			end
			if test $files = 1
				__mssh_complete_file_names "$word" $remote
			end
		end
		# (-k: fish keeps the engine's order, where it would sort by name and the second TAB take the first by name. Not before fish 3.6, whose
		# complete -C gives what fish itself offers behind a remote command in no order)
		set -l keep -k
		string match -qr '^3\.[0-5]\.' -- "$FISH_VERSION"; and set keep
		for name in mssh mssh3 multissh multissh3 multiSSH3
			complete -c $name -f $keep -a '(__mssh_complete)'
		end
end
'''

FISH_KEYS_GLUE = r'''# MSSH_COMPLETE_GLUE @VERSION@ fish keys: Ctrl-R picker and warnings for mssh (multiSSH3), protocol MSSHC1
# Generated by `mssh --completion fish`. Loading it defines functions; Ctrl-R and space are taken at the first prompt.
switch "$FISH_VERSION"
	case '1.*' '2.*'
		# needs fish 3.0 or later: take nothing
	case '*'
		if not set -q __mssh_complete_keys
			set -g __mssh_complete_keys 1
''' + _fish_nested(_FISH_QUERY, 3) + r'''
			set -g __mssh_complete_start_script @START@
			function __mssh_complete_is_mssh
				string match -qr '^\s*([^\s=]*/(\S*/)?)?(mssh|mssh3|multissh|multissh3|multiSSH3)\s' -- "$argv[1]"
			end
			function __mssh_complete_ctrl_r --argument-names mode
				# Ctrl-R: the picker on mssh lines, else what Ctrl-R did before in this bind mode
				# (the check reads the line as a list, its line breaks as blanks: fish takes long to hand a long line over as one text)
				set -l typed (commandline)
				if __mssh_complete_is_mssh "$typed"
					set -l full
					set -l before
					set -l after
					begin
						# (each as one text: with IFS empty a substitution is not split at its line breaks)
						set -l IFS
						set full (commandline)
						set before (commandline -c)
						set after (string sub -s (math (string length -- "$before") + 1) -- "$full")
					end
					set -l keep 1000
					set -q MSSH_COMPLETE_SHELL_HISTORY; and set keep $MSSH_COMPLETE_SHELL_HISTORY
					# the history builtin: the operator's history function or alias (one showing times) would change the lines
					# MSSH_COMPLETE_START_TIMEOUT seconds (2) at most for the picker to take the terminal, then as
					# long as the operator takes: 124 when too slow, 130 on Ctrl-C while it starts (START_SCRIPT)
					set -l limit 2
					string match -qr '^(\d+|\d+\.\d*|\.\d+)$' -- "$MSSH_COMPLETE_START_TIMEOUT"; and set limit $MSSH_COMPLETE_START_TIMEOUT
					set -l locale (__mssh_complete_locale)
					set -l lines (begin
						string join0 -- MSSHC1 fish $FISH_VERSION "pick=1 nul=0 term=$TERM $locale" "$before" "$after" ''
						builtin history search -n $keep 2>/dev/null
					end | command sh -c $__mssh_complete_start_script sh $limit @ENGINE@ pick 2>/dev/null)
					set -l st $status
					if test $st -eq 0; and test (count $lines) -ge 3; and test "$lines[1]" = MSSHC1; and test "$lines[-1]" = E
						# (the cursor, and the line up to the last record, E: it may hold line breaks)
						if string match -qr '^L \d+\t' -- $lines[2]
							set -l cursor (string replace -r '^L (\d+)\t.*' '$1' -- $lines[2])
							set lines[2] (string replace -r '^L \d+\t' '' -- $lines[2])
							commandline -r -- $lines[2..-2]
							commandline -C -- $cursor
						end
					end
					commandline -f repaint
					# Ctrl-C while it started: the line stays as it is. Too slow (124): what Ctrl-R did before
					test $st -le 1; or test $st -eq 130; and return
				end
				set -l previous __mssh_complete_previous_$mode
				for command in $$previous
					if contains -- $command (bind --function-names)
						commandline -f $command
					else
						eval $command
					end
				end
			end
			function __mssh_complete_take_ctrl_r --on-event fish_prompt
				# at the first prompt, when the key bindings are set up: record Ctrl-R and take it
				functions -e __mssh_complete_take_ctrl_r
				for mode in default insert
					set -l line (bind -M $mode \cr 2>/dev/null)
					test (count $line) -ge 1; or continue
					string match -q '*__mssh_complete_ctrl_r*' -- "$line[-1]"; and continue
					# the words of bind's line: -- goes before the name (after it, set keeps a -- as a value)
					eval "set -g -- __mssh_complete_words $line[-1]"
					set -l words $__mssh_complete_words[2..-1]
					set -e __mssh_complete_words
					while set -q words[1]; and string match -q -- '-*' $words[1]
						contains -- $words[1] -M --mode -m --sets-mode; and set -e words[1]
						set -e words[1]
					end
					set -e words[1]
					set -q words[1]; or continue
					set -g __mssh_complete_previous_$mode $words
					bind -M $mode \cr "__mssh_complete_ctrl_r $mode"
				end
			end
			function __mssh_complete_echo
				# print $argv's output under the command line, then redraw the prompt (fish's __fish_echo, which fish 3.3 lacks)
				set -l line (commandline --line)
				string >&2 repeat -N \n --count=(math (commandline | count) - $line + 1)
				$argv >&2
				string >&2 repeat -N \n --count=(math (count (fish_prompt)) - 1)
				string >&2 repeat -N \n --count=(math $line - 1)
				commandline -f repaint
			end
			function __mssh_complete_check
				# after a space: the first warning about an mssh line, printed under it when it changes
				set -l typed (commandline)
				set -l reason
				if __mssh_complete_is_mssh "$typed"
					set -l full
					set -l before
					set -l after
					begin
						set -l IFS
						set full (commandline)
						set before (commandline -c)
						set after (string sub -s (math (string length -- "$before") + 1) -- "$full")
					end
					for line in (__mssh_complete_query 'diag=1 nul=0' "$before" "$after" '')
						string match -q 'R *' -- $line; and set reason (string sub -s 3 -- $line)
					end
				end
				test "$reason" = "$__mssh_complete_reason"; and return
				set -g __mssh_complete_reason $reason
				test -n "$reason"; and __mssh_complete_echo printf '%s\n' $reason
			end
			function __mssh_complete_take_space --on-event fish_prompt
				# at the first prompt: space does what it did, then checks the line. Not on fish 3, which
				# inserts nothing for self-insert in a binding that also runs a function
				functions -e __mssh_complete_take_space
				string match -qr '^3\.' -- $FISH_VERSION; and return
				for mode in default insert
					set -l line (bind -M $mode ' ' 2>/dev/null)
					test (count $line) -ge 1; or continue
					string match -q '*__mssh_complete_check*' -- "$line[-1]"; and continue
					eval "set -g -- __mssh_complete_words $line[-1]"
					set -l words $__mssh_complete_words[2..-1]
					set -e __mssh_complete_words
					while set -q words[1]; and string match -q -- '-*' $words[1]
						contains -- $words[1] -M --mode -m --sets-mode; and set -e words[1]
						set -e words[1]
					end
					set -e words[1]
					set -q words[1]; or continue
					bind -M $mode ' ' $words __mssh_complete_check
				end
			end
			function __mssh_complete_new_line --on-event fish_prompt
				# a new prompt: the next warning is printed even if it is the last line's
				set -e __mssh_complete_reason
			end
		end
end
'''

_GLUES = {'bash': BASH_GLUE, 'zsh': ZSH_GLUE, 'fish': FISH_GLUE, 'fish-keys': FISH_KEYS_GLUE}

# What module_command has python run (-c): the file named first as the module mssh_complete, from
# the bytecode cached beside it, then its main. One that cannot be read ends with status 2, as python
# ends for a script it cannot open: a glue takes more than 1 from the picker for "not there". No
# single quote in it, so that the glue holds it as it is, in single quotes.
MODULE_LOADER = '''import sys, types
from importlib.machinery import SourceFileLoader
path = sys.argv[0] = sys.argv.pop(1)
loader = SourceFileLoader("mssh_complete", path)
try:
	code = loader.get_code("mssh_complete")
except OSError as e:
	sys.stderr.write("{}: cannot open file {!r}: [Errno {}] {}\\n".format(sys.executable, path, e.errno, e.strerror))
	sys.exit(2)
module = sys.modules["mssh_complete"] = types.ModuleType("mssh_complete")
module.__file__, module.__loader__ = path, loader
exec(code, module.__dict__)
sys.exit(module.main())'''

def module_command(path=None):
	'''
	The command running the module file path (this file) with this python, as `python -I path` runs it
	but from the bytecode cached in __pycache__ beside it.

	python compiles a script anew every time it runs one, and compiling this file was about half of
	what a TAB waited for. As isolated as -I keeps a script (no current directory or user site on
	sys.path, no PYTHON* variables), and the file is loaded from its path: no other mssh_complete on
	sys.path is taken for it, and _import_mssh loads the multiSSH3 beside it from its path. The bytecode settings
	-I would drop are given on the command line: -B when this python writes none
	(PYTHONDONTWRITEBYTECODE), and its pycache_prefix. Where the cache cannot be written (a read-only
	directory) the file is compiled every time, as a script is.
	'''
	command = [sys.executable, '-I']
	if sys.dont_write_bytecode:
		command.append('-B')
	if getattr(sys, 'pycache_prefix', None):
		command += ['-X', 'pycache_prefix=' + os.path.abspath(sys.pycache_prefix)]
	return command + ['-c', MODULE_LOADER, os.path.abspath(path or __file__)]

def engine_command():
	'''How the glue runs the engine: mssh-complete if it is on PATH, else this file with this python (module_command).'''
	import shutil
	if shutil.which('mssh-complete'):
		return ['mssh-complete']
	return module_command()

def _fish_quote(word):
	return "'" + word.replace('\\', '\\\\').replace("'", "\\'") + "'"

def _zsh_guard(text):
	'''
	The zsh glue as zsh must read it: after its comment lines, read by eval in zsh's own options.

	zsh parses what it sources in the options of the moment, and a .zshrc can set them before the mssh
	block: sh_glob made `(<->|<->.<->|.<->)` a parse error, ignore_braces made `exec {fd}< <(...)` run a
	command named {fd} (the shell exited), ksh_arrays kept compdef from running, and aliases were
	expanded into the functions. emulate -L in an anonymous function gives the operator's options back
	when it returns, however loading ended (no_aliases is set apart: zsh 5.0.2 forgets -L when emulate
	is also given -o). Not `emulate zsh -c`: its sticky emulation would switch the options at every
	call of a glue function too, and _mssh must hand over to the completion functions in the options
	it was called with.
	'''
	import re
	head = re.match(r'(?:#[^\n]*\n)*', text).group(0)
	return (head + "# Read in zsh's own options whatever the .zshrc set before it; the .zshrc's options are back after it.\n"
		+ "() {\n\temulate -L zsh\n\tsetopt no_aliases\n\teval '\n" + text[len(head):].replace("'", "'\\''") + "'\n}\n")

def render_glue(shell, command=None):
	'''The glue script for shell, running the engine with command (a list of words).'''
	import shlex
	if shell not in _GLUES:
		raise ValueError('unsupported shell {!r}, use one of {}'.format(shell, ', '.join(SHELLS)))
	command = engine_command() if command is None else command
	quote = _fish_quote if shell.startswith('fish') else shlex.quote
	text = _GLUES[shell].replace('@VERSION@', version).replace('@ENGINE@', ' '.join(quote(word) for word in command))
	text = text.replace('@START@', quote(START_SCRIPT)).replace('@FILE_OPTIONS@', ' '.join(FILE_OPTION_WORDS)).replace('@TWO_WORDS@', _TWO_WORDS)
	# (and a web address with a password, _URL_SECRET as the shells' [[ =~ ]] reads it: a shell's own suggestion draws no such line of mssh's)
	text = text.replace('@MSSH_NAME@', quote(MSSH_NAME)).replace('@PASSWORD_WORD@', quote(PASSWORD_WORD
		+ '|[hH][tT][tT][pP][sS]?://[^[:space:]/]*@|://[^[:space:]/:]*:[^[:space:]/]*@'))
	return _zsh_guard(text) if shell == 'zsh' else text

#%% ------------ Printing to a reader that may go ----------------
# the status shells report for a command SIGPIPE ended (128 + 13), as for seq in `seq 100000 | head -1`
SIGPIPE_STATUS = 141

def _stderr_shares_stdout():
	'''Whether stderr is the file stdout is (2>&1).'''
	try:
		return os.path.sameopenfile(sys.stdout.fileno(), sys.stderr.fileno())
	except (OSError, ValueError, AttributeError):
		return False

def _discard_stdout():
	'''
	After a write failed, point at devnull stdout when it still holds what it cannot write, and stderr when
	it is the same file (2>&1): what is left in the buffer goes nowhere, and the flush at exit does not fail
	again. A stdout with nothing left to write is left as it is, for a program that called main().
	'''
	try:
		fds = [sys.stderr.fileno()] if _stderr_shares_stdout() else []
		try:
			sys.stdout.flush()
		except (OSError, ValueError):
			fds.append(sys.stdout.fileno())
		devnull = os.open(os.devnull, os.O_WRONLY)
		try:
			for fd in fds:
				os.dup2(devnull, fd)
		finally:
			os.close(devnull)
	except (OSError, ValueError, AttributeError):
		# not a file descriptor (a caller's own stream): nothing to redirect
		pass

def _quiet_when_stdout_is_gone(command):
	'''
	command, ending as SIGPIPE ends other tools when the reader of its output exits early
	(mssh --completion bash | head -3): no traceback, status SIGPIPE_STATUS. stdout is flushed before
	command returns (also through argparse's exit), where a failure can still be reported: at exit it
	would be "Exception ignored" (a full disk even exited 0 on Python 3.6 and 3.13). So is stderr when it
	goes to the same reader (2>&1): Python 3.6 buffers it, and a usage error 2>&1 | head failed there.
	'''
	def run(*args, **kwargs):
		try:
			try:
				return command(*args, **kwargs)
			finally:
				if sys.stdout is not None:
					sys.stdout.flush()
				if _stderr_shares_stdout():
					sys.stderr.flush()
		except BrokenPipeError:
			_discard_stdout()
			return SIGPIPE_STATUS
		except OSError:
			# a full disk: reported once, and the flush at exit does not report it again
			_discard_stdout()
			raise
	run.__name__, run.__doc__, run.__wrapped__ = command.__name__, command.__doc__, command
	return run

#%% ------------ Install ----------------
RC_BEGIN = '# >>> mssh completion >>>'
RC_BEGIN_CREATED = '# >>> mssh completion (created this file) >>>'
RC_END = '# <<< mssh completion <<<'

class InstallError(Exception):
	'''Install or uninstall stopped without changing the file it names; its args are the lines to print.'''

class NotRegularFile(InstallError):
	'''The rc file is not a regular file: /dev/null (rc files turned off), a FIFO, a device.'''

def _reason(error, path):
	'''What went wrong with path in an OSError, in a few words (naming the file it was about if another one).'''
	if not error.strerror:
		return str(error)
	return error.strerror + (': ' + error.filename if error.filename and error.filename != path else '')

def _replace_file(path, text):
	'''
	Replace the file at path with text, all at once: a write that fails part way (disk full, quota)
	leaves the old file as it was.

	The text goes to a temporary file in the same directory, which then takes the old file's place.
	A symbolic link stays a link: the file it points to is the one replaced. The new file keeps the
	old one's permissions and owner (a file whose owner we may not set is not replaced); ACLs and
	other extended attributes are not copied.

	Raises:
		OSError: nothing was changed; a file we may not write counts, as it did when files were written in place
	'''
	import errno
	import stat
	import tempfile
	target = os.path.realpath(path)
	try:
		old = os.stat(target)
	except FileNotFoundError:
		old = None
	if old is not None and not stat.S_ISREG(old.st_mode):
		# renaming over /dev/null would replace the device with a file
		raise OSError(errno.EINVAL, 'not a regular file')
	if old is not None and not os.access(target, os.W_OK):
		raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
	try:
		fd, temporary = tempfile.mkstemp(prefix='.' + os.path.basename(target).lstrip('.') + '.', suffix='.mssh-tmp', dir=os.path.dirname(target))
	except OSError as error:
		# a directory the user may not write: say so, not the temporary file's name
		raise OSError(error.errno, 'cannot make a file beside it ({})'.format(error.strerror))
	try:
		with os.fdopen(fd, 'w', encoding='utf-8', errors='surrogateescape', newline='') as f:
			f.write(text)
			f.flush()
			if old is None:
				# what creating the file directly would have given it
				mask = os.umask(0o22)
				os.umask(mask)
				mode = 0o666 & ~mask
			else:
				mode = stat.S_IMODE(old.st_mode)
				new = os.fstat(f.fileno())
				if (new.st_uid, new.st_gid) != (old.st_uid, old.st_gid):
					try:
						os.fchown(f.fileno(), old.st_uid, old.st_gid)
					except OSError:
						# another user's file we may write (group-writable): it must stay theirs
						raise PermissionError(errno.EPERM, 'replacing it would change its owner')
			os.fchmod(f.fileno(), mode)
			os.fsync(f.fileno())
		try:
			os.replace(temporary, target)
		except OSError as error:
			# a bind-mounted file (EBUSY, EXDEV) cannot be renamed over
			raise OSError(error.errno, 'cannot replace it ({})'.format(error.strerror))
	except BaseException:
		try:
			os.unlink(temporary)
		except OSError:
			pass
		raise

def _append_file(path, text):
	'''
	Append text to the regular file at path in place, as a shell's >> would: links (hard or symbolic),
	bind mounts, owner and attributes stay as they are, and the directory need not be writable.

	A write that fails part way is cut off again, which leaves the file as it was.
	'''
	import errno
	import stat
	data = memoryview(text.encode('utf-8', 'surrogateescape'))
	fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NONBLOCK)
	try:
		info = os.fstat(fd)
		if not stat.S_ISREG(info.st_mode):
			raise OSError(errno.EINVAL, 'not a regular file')
		try:
			while data:
				data = data[os.write(fd, data):]
			os.fsync(fd)
		except BaseException:
			try:
				os.ftruncate(fd, info.st_size)
			except OSError:
				pass
			raise
	finally:
		os.close(fd)

def detect_shell(environ=None):
	'''The shell that ran us (parent process), else $SHELL; None if neither is bash, zsh or fish.'''
	environ = os.environ if environ is None else environ
	name = ''
	try:
		with open('/proc/{}/comm'.format(os.getppid())) as f:
			name = f.read().strip()
	except OSError:
		pass
	name = os.path.basename(name).lstrip('-')
	if name not in SHELLS:
		name = os.path.basename(environ.get('SHELL', '')).lstrip('-')
	return name if name in SHELLS else None

def _ours(path):
	try:
		with open(path, encoding='utf-8', errors='replace') as f:
			return GLUE_MARK in f.readline()
	except OSError:
		return False

def _write_glue(path, text, messages):
	'''Write a glue file unless another file is in the way. Returns whether path holds the glue.'''
	if os.path.lexists(path) and not _ours(path):
		messages.append('skipped {}: it exists and mssh did not write it'.format(path))
		return False
	try:
		os.makedirs(os.path.dirname(path), exist_ok=True)
		_replace_file(path, text)
	except OSError as error:
		raise InstallError('could not write {}: {}'.format(path, _reason(error, path)))
	messages.append('wrote ' + path)
	return True

def _as_written(path):
	'''
	path as text for a file written as UTF-8 (surrogateescape), so that the file holds the bytes the
	path has on disk: under a Latin-1 locale Python decodes them as Latin-1.
	'''
	return os.fsencode(path).decode('utf-8', 'surrogateescape')

def _as_shown(text):
	'''Text written by _as_written, as printed: in the locale's encoding, the bytes on disk again.'''
	return os.fsdecode(text.encode('utf-8', 'surrogateescape'))

def _read_rc(rc):
	'''
	The text of the rc file, or None when there is none.

	Raises:
		NotRegularFile: it is /dev/null, a FIFO or a device (reading a FIFO would wait for a writer)
		InstallError: it cannot be read
	'''
	import stat
	try:
		if not stat.S_ISREG(os.stat(rc).st_mode):
			raise NotRegularFile('did not change {}: not a regular file'.format(_shown(rc)))
		with open(rc, encoding='utf-8', errors='surrogateescape', newline='') as f:
			return f.read()
	except FileNotFoundError:
		return None
	except OSError as error:
		raise InstallError('could not read {}: {}'.format(rc, _reason(error, rc)))

def _shown(rc):
	'''rc as messages name it: with the file it links to, the one that changes.'''
	return '{} (a link to {})'.format(rc, os.path.realpath(rc)) if os.path.islink(rc) else rc

def _write_rc(rc, text, by_hand, append=False):
	'''
	Replace rc with text, or append text to it. by_hand: the lines that tell the operator how to make
	the change when mssh may not.
	'''
	import errno
	try:
		if append:
			_append_file(rc, text)
		else:
			try:
				links = os.stat(rc).st_nlink
			except FileNotFoundError:
				links = 0
			if links > 1:
				# the other name (a dotfiles copy) would keep the old text; writing in place risks the
				# file when the disk is full: the operator edits it (editors write hard-linked files in place)
				raise InstallError('did not change {}: it has {} hard links, which replacing it would split'.format(rc, links), *by_hand)
			_replace_file(rc, text)
	except OSError as error:
		lines = ['could not change {}: {}; it is as it was'.format(rc, _reason(error, rc))]
		# a file mssh may not change: home-manager links rc files into the read-only Nix store, managed
		# dotfiles may be read-only, a bind-mounted one cannot be replaced; a full disk is fixed by
		# freeing space and running this again
		if error.errno in (errno.EACCES, errno.EPERM, errno.EROFS, errno.EBUSY, errno.EXDEV):
			lines += by_hand
		raise InstallError(*lines)

def _rc_block(rc, text):
	'''
	Where the mssh block is in text, rc's contents: (begin marker, start, body start, body end, end), or None.

	Its marker lines are found anywhere in the file, with spaces around them, CRLF line ends, and an
	end marker without a final newline.

	Raises:
		InstallError: the markers are not one begin line followed by one end line (one was deleted,
			or the block copied): mssh can no longer tell its own lines from the user's
	'''
	markers = []
	line_start = number = 0
	while line_start < len(text):
		newline = text.find('\n', line_start)
		line_end = len(text) if newline < 0 else newline + 1
		number += 1
		line = text[line_start:line_end].strip()
		if line in (RC_BEGIN, RC_BEGIN_CREATED, RC_END):
			markers.append((line, number, line_start, line_end))
		line_start = line_end
	if not markers:
		return None
	ends = [marker == RC_END for marker, _, _, _ in markers]
	# one begin line, then one end line
	if ends != [False, True]:
		where = ['{} at line {}'.format('end' if is_end else 'begin', marker[1]) for is_end, marker in zip(ends, markers)]
		where += ['no end'] if not any(ends) else ['no begin'] if all(ends) else []
		raise InstallError('did not change {}: its mssh completion markers ({}) are not one block, so mssh cannot tell its lines from yours'.format(rc, ', '.join(where)),
			'fix them by hand (leave one block or none), then run this again')
	(begin, _, start, body_start), (_, _, body_end, end) = markers
	return begin, start, body_start, body_end, end

def _editor_on(rc):
	'''Whether the mssh block in rc turns the mssh line editor on.'''
	try:
		text = _read_rc(rc)
		found = _rc_block(rc, text) if text is not None else None
	except InstallError:
		# adding the block says what is wrong
		return False
	return found is not None and 'export MSSH_COMPLETE_EDITOR=1' in text[found[2]:found[3]].splitlines()

def _add_rc_block(rc, body, messages):
	'''Append a marked block holding body to rc; a block with other lines (editor on or off) is replaced.'''
	shown = _as_shown(body).split('\n')
	add_by_hand = ['to load it anyway, add these lines to it yourself:', RC_BEGIN] + shown + [RC_END]
	try:
		text = _read_rc(rc)
	except NotRegularFile as error:
		raise InstallError(*(error.args + tuple(add_by_hand)))
	found = _rc_block(rc, text) if text is not None else None
	if found is not None:
		begin, start, body_start, body_end, _ = found
		if text[body_start:body_end].replace('\r\n', '\n') == body + '\n':
			messages.append('{} already loads it'.format(_shown(rc)))
			return
		by_hand = ['to load it anyway, replace lines {} to {} of it (the mssh block) with these yourself:'.format(
			text.count('\n', 0, start) + 1, text.count('\n', 0, body_end) + 1), begin] + shown + [RC_END]
		_write_rc(rc, text[:body_start] + body + '\n' + text[body_end:], by_hand)
		messages.append('updated the mssh block in ' + _shown(rc))
		return
	block = '\n{}\n{}\n{}\n'.format(RC_BEGIN if text is not None else RC_BEGIN_CREATED, body, RC_END)
	# a new block is appended in place: the user's lines are never rewritten, and a write that fails
	# part way could only leave an incomplete block, which is cut off again (or refused next time)
	_write_rc(rc, block, add_by_hand, append=text is not None)
	messages.append('added a block loading it to ' + _shown(rc))

def _remove_rc_block(rc, messages):
	try:
		text = _read_rc(rc)
	except NotRegularFile:
		# nothing mssh wrote can be in it
		return
	found = _rc_block(rc, text) if text is not None else None
	if found is None:
		return
	begin, start, _, body_end, end = found
	by_hand = ['to remove it anyway, delete lines {} to {} of it (the mssh block) yourself'.format(
		text.count('\n', 0, start) + 1, text.count('\n', 0, body_end) + 1)]
	# the line break install put before the block goes with it, but not where it is all that ends the line there now: a last line that had
	# none, with something written behind the block since
	head = text[:start]
	cut = head[:-2] if head.endswith('\r\n') else head[:-1] if head.endswith('\n') else head
	if not text[end:] or not cut or cut.endswith('\n'):
		head = cut
	text = head + text[end:]
	if begin == RC_BEGIN_CREATED and not text and not os.path.islink(rc):
		try:
			os.unlink(rc)
		except OSError as error:
			raise InstallError('could not remove {}: {}'.format(rc, _reason(error, rc)))
		messages.append('removed ' + rc + ' (mssh had created it)')
	else:
		_write_rc(rc, text, by_hand)
		messages.append('removed the mssh block from ' + _shown(rc))

def _login_text(path):
	'''
	The text of a login file, or None when there is none, or it is not a regular file (a FIFO
	would wait for a writer); raises OSError when it cannot be read.
	'''
	import stat
	try:
		if not stat.S_ISREG(os.stat(path).st_mode):
			return None
	except FileNotFoundError:
		return None
	with open(path, encoding='utf-8', errors='replace') as f:
		return f.read()

def _loads_bashrc(home, text):
	'''Whether a login file's text loads ~/.bashrc: itself, or through a file in home it sources (one level).'''
	import re
	if 'bashrc' in text:
		return True
	for line in text.splitlines():
		if line.lstrip().startswith('#'):
			continue
		# `. ~/.profile`, `source "$HOME/.profile"`, `. "$HOME"/.profile`, `[ -f ~/.profile ] && . ~/.profile`
		for name in re.findall(r'''(?:^|[\s;&|(])(?:\.|source)\s+["']?(?:~|\$HOME|\$\{HOME\})["']?/([^\s"';&|)]+)''', line):
			try:
				sourced = _login_text(os.path.join(home, name))
			except OSError:
				continue
			if sourced is not None and 'bashrc' in sourced:
				return True
	return False

def _bash_login_note(home, rc):
	'''
	A note for when bash login shells (ssh logins, macOS terminals) do not seem to load rc, else None.

	They read the first of ~/.bash_profile, ~/.bash_login and ~/.profile that exists and is readable,
	not ~/.bashrc; most of those load ~/.bashrc (the distributions' own do), but not all.
	'''
	line = '[ -f ~/.bashrc ] && . ~/.bashrc'
	for name in ('.bash_profile', '.bash_login', '.profile'):
		login = os.path.join(home, name)
		if not os.path.exists(login):
			continue
		try:
			text = _login_text(login)
		except PermissionError:
			# bash skips a login file it cannot read
			continue
		except OSError:
			return None
		if text is None or _loads_bashrc(home, text):
			# no telling what a FIFO holds
			return None
		return 'note: bash login shells (ssh logins, macOS terminals) read {}, which does not seem to load {}; for autocomplete there too, add this line to it: {}'.format(login, rc, line)
	return ('note: bash login shells (ssh logins, macOS terminals) read {0}/.bash_profile, .bash_login or .profile, and there is none to load {1};'
		' for autocomplete there too, create {0}/.bash_profile holding: {2}').format(home, rc, line)

def _zsh_rc(home, environ):
	'''
	The .zshrc zsh reads, the one in $ZDOTDIR when that is set (and not empty), else ~/.zshrc; and a
	note when zsh could not say which (else None).

	ZDOTDIR is often set in ~/.zshenv or /etc/zshenv, not always exported, so mssh's environment may
	not hold it: zsh is asked, running only those zshenv files, as every zsh does. Without an answer
	from zsh, the environment's ZDOTDIR is used.
	'''
	import subprocess
	import tempfile
	zdotdir = environ.get('ZDOTDIR')
	why = None
	fd, answer = tempfile.mkstemp(prefix='mssh-zdotdir.')
	os.close(fd)
	try:
		# the answer goes to a file: a zshenv may print, or start a background job that keeps zsh's
		# stdout open long after zsh is done
		process = subprocess.Popen(['zsh', '-c', 'print -r -- "${ZDOTDIR-}" >| "$1"', 'zsh', answer], env=environ,
			stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
		try:
			status = process.wait(timeout=5)
		except subprocess.TimeoutExpired:
			process.kill()
			process.wait()
			why = 'it took over 5 s'
		else:
			with open(answer, 'rb') as f:
				said = f.read()
			if said.endswith(b'\n'):
				zdotdir = os.fsdecode(said[:-1])
			else:
				why = 'it exited with status {}'.format(status) if status else 'it gave no answer'
	except FileNotFoundError:
		why = 'zsh is not on PATH'
	except OSError as error:
		why = 'zsh could not be run: {}'.format(error.strerror or error)
	finally:
		os.unlink(answer)
	rc = os.path.join(zdotdir or home, '.zshrc')
	return rc, (None if why is None else 'note: zsh did not say whether ZDOTDIR is set ({}): using {}'.format(why, rc))

def _home_directory(home, environ):
	'''
	The home directory to install into: home when given, else $HOME, else the user database's.

	Raises:
		InstallError: there is none, or it is / (with HOME empty, expanduser('~') gives '/', and
			install wrote /.bashrc)
	'''
	where = 'HOME'
	if not home:
		home = environ.get('HOME')
	if not home:
		where = 'the user database (HOME is empty)'
		try:
			import pwd
			home = pwd.getpwuid(os.getuid()).pw_dir
		except (ImportError, KeyError):
			raise InstallError('did not change anything: HOME is empty and the user database names no home directory; set HOME and run this again')
	if not home or os.path.realpath(home) == os.path.realpath(os.sep):
		raise InstallError('did not change anything: the home directory from {} is {!r}; set HOME to your home directory and run this again'.format(where, home))
	return home

def _zsh_starts_completion(rc):
	'''Whether rc (comments left out) starts zsh's completion system, which TAB needs: compinit, or a framework that runs it.'''
	import re
	try:
		with open(rc, encoding='utf-8', errors='replace') as f:
			text = ''.join(line for line in f if not line.lstrip().startswith('#'))
	except OSError:
		return False
	return re.search(r'compinit|oh-my-zsh|prezto|zimfw|ZIM_HOME|antigen|zplug|zgen', text) is not None

def _paths(shell, home, environ):
	data = environ.get('XDG_DATA_HOME') or os.path.join(home, '.local', 'share')
	# fish's own configuration directory: $XDG_CONFIG_HOME/fish, else ~/.config/fish
	config = environ.get('XDG_CONFIG_HOME') or os.path.join(home, '.config')
	if shell == 'fish':
		# completions load lazily; the Ctrl-R glue must load at startup: conf.d (written whole, like the rc blocks)
		return {'files': [os.path.join(config, 'fish', 'completions', name + '.fish') for name in MSSH_NAMES],
			'keys': os.path.join(config, 'fish', 'conf.d', 'mssh-complete.fish')}
	if shell == 'zsh':
		# zsh reads .zshrc from $ZDOTDIR when that is set (often in ~/.zshenv), and never reads ~/.zshrc then
		rc, note = _zsh_rc(home, environ)
		return {'files': [os.path.join(data, 'multiSSH3', 'completion.zsh')], 'rc': rc, 'note': note}
	# always from ~/.bashrc: bash-completion's per-user directory only loads where bash-completion
	# runs, which an installed package does not guarantee (stock Debian root shells do not load it)
	return {'files': [os.path.join(data, 'multiSSH3', 'completion.bash')], 'rc': os.path.join(home, '.bashrc')}

def install(shell, home=None, environ=None, command=None, editor=False):
	'''
	Install the glue for shell for the current user. Never overwrites a file mssh did not write.

	An rc file is replaced whole or not at all, and left alone when its mssh markers are not one block.

	Args:
		editor (bool): bash only: also turn on the mssh line editor (MSSH_COMPLETE_EDITOR=1 in the rc block);
			an rc block that already turns it on keeps it on

	Returns:
		tuple: (exit code, list of messages saying what was done)
	'''
	import shlex
	environ = os.environ if environ is None else environ
	try:
		home = _home_directory(home, environ)
	except InstallError as error:
		return 1, list(error.args)
	messages = []
	# paths go into files written as UTF-8 as the bytes they have on disk
	command = [_as_written(word) for word in (engine_command() if command is None else command)]
	text = render_glue(shell, command)
	paths = _paths(shell, home, environ)
	if paths.get('note'):
		messages.append(paths['note'])
	try:
		written = [path for path in paths['files'] if _write_glue(path, text, messages)]
		if paths.get('keys') and written:
			_write_glue(paths['keys'], render_glue('fish-keys', command), messages)
			messages.append('note: these files need fish 3.0 or later; an older fish keeps its own completion')
		if paths.get('rc') and written:
			quoted = shlex.quote(_as_written(written[0]))
			# always ends with status 0: a missing or broken file must not even change $? in a new shell
			line = '[[ -r {0} ]] && source {0} 2>/dev/null || :' if shell == 'zsh' else '[ -r {0} ] && . {0} 2>/dev/null || :'
			body = line.format(quoted)
			if shell == 'bash' and not editor and _editor_on(paths['rc']):
				# installing again after an upgrade keeps what the operator turned on
				editor = True
				messages.append('kept the mssh line editor on (to turn it off: mssh --completion uninstall bash, then install bash)')
			if editor and shell == 'bash':
				body = 'export MSSH_COMPLETE_EDITOR=1\n' + body
			_add_rc_block(paths['rc'], body, messages)
			if shell == 'zsh' and not _zsh_starts_completion(paths['rc']):
				messages.append("TAB needs zsh's completion system, which {0} does not seem to start: if TAB does not complete mssh in a new zsh, add this line to {0}: autoload -Uz compinit && compinit".format(paths['rc']))
			if shell == 'bash':
				note = _bash_login_note(home, paths['rc'])
				if note:
					messages.append(note)
	except InstallError as error:
		return 1, messages + list(error.args)
	return (0 if written else 1), messages

def uninstall(shell, home=None, environ=None):
	'''Remove what install wrote for shell. Returns (exit code, messages).'''
	environ = os.environ if environ is None else environ
	try:
		home = _home_directory(home, environ)
	except InstallError as error:
		return 1, list(error.args)
	messages = []
	paths = _paths(shell, home, environ)
	if paths.get('note'):
		messages.append(paths['note'])
	try:
		for path in paths['files'] + ([paths['keys']] if paths.get('keys') else []):
			if _ours(path):
				try:
					os.unlink(path)
				except OSError as error:
					raise InstallError('could not remove {}: {}'.format(path, _reason(error, path)))
				messages.append('removed ' + path)
		if paths.get('rc'):
			_remove_rc_block(paths['rc'], messages)
	except InstallError as error:
		return 1, messages + list(error.args)
	if len(messages) == (1 if paths.get('note') else 0):
		messages.append('nothing to remove')
	if shell == 'zsh':
		for dump in _zsh_dumps_naming_mssh(home, environ):
			messages.append("zsh's completion dump {0} still maps mssh to _mssh, which is gone: "
				"remove it (rm {0}) and zsh makes a new one".format(dump))
	return 0, messages

def _zsh_dumps_naming_mssh(home, environ):
	'''
	The zsh completion dumps (compinit's .zcompdump, oh-my-zsh's .zcompdump-HOST-VERSION) that map mssh
	to _mssh. A dump written while the glue was loaded keeps that after it is removed, and zsh then
	answers TAB with "command not found: _mssh". They are zsh's: they are named, not changed.
	'''
	candidates = [environ.get('ZSH_COMPDUMP')]
	for directory in (environ.get('ZDOTDIR'), home):
		try:
			names = sorted(os.listdir(directory)) if directory else []
		except OSError:
			names = []
		candidates.extend(os.path.join(directory, name) for name in names
			if name.startswith('.zcompdump') and not name.endswith('.zwc'))
	found = []
	for path in candidates:
		if not path or path in found:
			continue
		try:
			with open(path, encoding='utf-8', errors='replace') as dump:
				if "'_mssh'" in dump.read(4 << 20):
					found.append(path)
		except OSError:
			pass
	return found

def prepare_index():
	'''
	Build the index now, for `mssh --completion install`: the first TAB in a new shell then answers
	from it instead of starting the build. A failure does not fail the install. Returns the message.
	'''
	directory = cache_dir()
	if directory is None:
		return 'no private runtime directory for the completion index: TAB offers options and shell history only'
	try:
		return 'built the completion index ' + build_index(directory)
	except Exception as e:
		_debug(lambda: 'install: rebuild failed: {!r}'.format(e))
		return 'could not build the completion index now ({}): the first TAB tries again'.format(e)

def _become_the_home_s_owner():
	'''
	Under a sudo that keeps HOME, go on as the user whose home it is, for good: the files install and uninstall write there are theirs, a
	link there leads no further than they may write, and their zsh is asked as they start it.
	'''
	home = os.environ.get('HOME')
	# (the directory itself: at some sites /home/NAME is root's link to it)
	user = _import_mssh()._sudo_user_of(os.path.realpath(home)) if home else None
	if user is not None:
		uid, gid, groups = user
		os.setgroups(groups)
		os.setgid(gid)
		os.setuid(uid)

def completion_command(values):
	'''`mssh --completion ...`: print the glue for a shell, or install / uninstall it.'''
	action = values[0] if values else ''
	if action in SHELLS and len(values) == 1:
		sys.stdout.write(render_glue(action) + (render_glue('fish-keys') if action == 'fish' else ''))
		return 0
	editor = action == 'install' and values[-1:] in (['editor'], ['--editor'])
	if editor:
		values = values[:-1]
	if action in ('install', 'uninstall') and len(values) <= 2:
		shell = values[1] if len(values) == 2 else detect_shell()
		if shell not in SHELLS and len(values) == 2:
			print('mssh: autocomplete is for bash, zsh and fish, not {}'.format(shell), file=sys.stderr)
			return 2
		if shell not in SHELLS:
			print('mssh: cannot tell which shell to set up, name it: mssh --completion {} bash|zsh|fish'.format(action), file=sys.stderr)
			return 2
		if editor and shell != 'bash':
			print('mssh: the mssh line editor is for bash only', file=sys.stderr)
			return 2
		_become_the_home_s_owner()
		# every new shell runs what install writes: neither its group nor others may write it, or the folders it makes, whatever the umask (002 at many sites)
		mask = os.umask(0o22)
		os.umask(mask | 0o22)
		try:
			code, messages = install(shell, editor=editor) if action == 'install' else uninstall(shell)
		finally:
			os.umask(mask)
		if action == 'install' and code == 0:
			messages.append(prepare_index())
		for message in messages:
			print(message)
		return code
	print('usage: mssh --completion bash|zsh|fish | install [SHELL] [editor] | uninstall [SHELL]', file=sys.stderr)
	return 2

# as main is: mssh --completion calls this directly, not through main
completion_command = _quiet_when_stdout_is_gone(completion_command)

#%% ------------ Command line ----------------
def _cmd_query():
	deadline = time.monotonic() + float(os.environ.get('MSSH_COMPLETE_SOFT_DEADLINE', '0.2'))
	data = sys.stdin.buffer.read() if hasattr(sys.stdin, 'buffer') else sys.stdin.read().encode('utf-8', 'surrogateescape')
	try:
		request = parse_request(data)
	except ValueError as e:
		_debug(lambda: 'bad request: {}'.format(e))
		return 1
	try:
		response = answer(request, deadline)
	except Exception as e:
		_debug(lambda: 'query failed: {!r}'.format(e))
		return 1
	nul = request.flags.get('nul', '1') != '0'
	question = response.question
	if question is not None:
		# a second answer may follow: the shell waits for the seconds the host is given and five more. A backstop for an engine that hangs, no
		# limit on its work: in them mssh says whom to ask (20 to 40 ms, and 8 to 30 ms more for each 1,000 hosts, many times that on a loaded
		# machine) and the shell reads the answer, a byte at a time (5,000 words of 100 characters took it 0.4 to 0.9 s from the end of the host's
		# listing: bash 5.2, a load of 130, 9 runs). With one second in place of five a loaded machine gave up before the answer, and today's word
		# went in front of keys typed meanwhile (on 0.7 of a CPU: 37 TABs of 80, none of 80 with five). A silent host costs nothing more: the
		# shell's read ends with this process
		response.directives.add('more={:.2f}'.format(question.limit + 5.0))
	sys.stdout.buffer.write(format_response(response, nul=nul))
	sys.stdout.buffer.flush()
	if question is not None:
		if request.shell == 'fish':
			import signal
			# fish's glue ends the engine by a signal when the time for the first answer is over: that one is out, and the host has a limit of
			# its own. An engine that hangs past it (a temporary directory on a dead disk) would then hold fish for good, where the other shells
			# stop waiting by themselves: it ends by a timer, by the signal's default action, as a handler of Python's does not run in a process
			# that hangs. The timer is for a hang alone: mssh says whom to ask before the host's limit starts, in 20 to 40 ms and 8 to 30 ms more
			# for each 1,000 hosts, up to 0.3 s for 10,000, and a loaded machine can take many times that: 5 s behind the limit
			signal.signal(signal.SIGTERM, signal.SIG_IGN)
			signal.setitimer(signal.ITIMER_REAL, question.limit + 5.0)
		second = _ask_the_host(question, response)
		if second is not None:
			# (fish cannot tell that keys wait, as the other glues do. Where the host gave no names: an answer with no word, so that nothing
			# goes in in front of them. Behind a name that alone goes on fish puts its space, and the end of a quote, and the keys would be a
			# word of their own, rm -rf data *: offered a second time, with a "/", it gets neither)
			if request.shell == 'fish' and _keys_wait():
				if 'vain' in second.directives:
					second.directives = {'nodefault', 'listed'}
				elif len(second.candidates) == 1 and second.candidates[0].text[-1:] != '/':
					second.candidates.append(Candidate(second.candidates[0].text + '/'))
			sys.stdout.buffer.write(format_response(second, nul=nul))
			sys.stdout.buffer.flush()
	return 0

def _keys_wait():
	'''Whether keys typed wait in the terminal, which a shell that completes has in a mode that hands each one on.'''
	import select
	try:
		with open('/dev/tty', 'rb', 0) as terminal:
			return bool(select.select([terminal], [], [], 0)[0])
	except OSError:
		return False

def _ask_the_host(question, first):
	'''
	question's answer (RemoteQuestion.answer), None where there is none, whatever the reason. A Ctrl-C or a closed terminal does not end
	the engine here: it ends by the question's limit, which starts once mssh has said whom to ask, with the ssh it started, which would be left behind.
	'''
	import signal
	handlers = [(number, signal.signal(number, signal.SIG_IGN)) for number in (signal.SIGINT, signal.SIGHUP)]
	try:
		return question.answer(first)
	except Exception as e:
		_debug(lambda: 'remote paths: no answer: {!r}'.format(e))
		return None
	finally:
		for number, handler in handlers:
			signal.signal(number, handler)

def _prompt_from_flags(flags):
	'''
	The prompt line to redraw when a request says redraw=1 (bash clears the line before running
	pick or edit), or None. The prompt is in $MSSH_COMPLETE_PROMPT, expanded; expand=1 (a glue that could
	not expand it) says there is none to draw.
	'''
	if flags.get('redraw') != '1':
		return None
	prompt = '' if flags.get('expand') == '1' else os.environ.get('MSSH_COMPLETE_PROMPT', '')
	return prompt.rsplit('\n', 1)[-1].replace('\x01', '').replace('\x02', '')

def _ready():
	'''
	Say "ready" on stdout, just before taking the terminal (pick with ready=1, edit --ready): the bash
	glue of 6.48 and earlier waits only so long for it. False when nobody reads any more: the shell went
	on without the picker or the editor, and the terminal must be left alone.
	'''
	try:
		os.write(1, b'ready\n')
		return True
	except OSError:
		return False

def _claim_terminal(command):
	'''
	Create the directory MSSH_COMPLETE_CLAIM names (START_SCRIPT sets it: the picker of every shell,
	bash's editor), just before taking the terminal.

	The shell waits only so long (MSSH_COMPLETE_START_TIMEOUT) for the picker or the editor to take it,
	and creates that directory itself when it stops waiting (also on Ctrl-C): mkdir succeeds for one of
	the two only, so one slow to start never draws after the shell went on. True when the terminal is
	ours (also without MSSH_COMPLETE_CLAIM, as the bash glue of 6.48 and earlier runs them). command
	(pick, edit) starts the log line.
	'''
	path = os.environ.get('MSSH_COMPLETE_CLAIM')
	if not path:
		return True
	try:
		os.mkdir(path, 0o700)
		return True
	except OSError as e:
		if isinstance(e, (FileExistsError, FileNotFoundError)):
			# the shell claimed it first (its directory is there), or cleaned its directory up
			_debug(lambda: '{}: the shell went on before the claim: the terminal is left alone ({!r})'.format(command, e))
		else:
			_debug(lambda: '{}: the claim on the terminal failed: the terminal is left alone ({!r})'.format(command, e))
		return False

def _cmd_pick():
	'''
	mssh-complete pick: the Ctrl-R picker. Reads a request on stdin, draws on /dev/tty, prints the new
	line (MSSHC1, L <cursor>\\t<line>, E; no NUL: shells read it with command substitution). Exit 0
	chosen, 1 cancelled, 2 unavailable (the shell then does what Ctrl-R did before). With the flag
	ready=1, "ready" comes first, before the terminal is taken.
	'''
	started = time.monotonic()
	data = sys.stdin.buffer.read() if hasattr(sys.stdin, 'buffer') else sys.stdin.read().encode('utf-8', 'surrogateescape')
	try:
		request = parse_request(data)
	except ValueError:
		return 2
	if ghost_style(os.environ.get('TERM', '')) is None:
		return 2
	now = time.time()
	try:
		engine = engine_for(request, now=now)
		history_lines = read_history(engine.history_path)[0] if engine.history_path else []
		slot, title, history, word = picker_items(request, engine, history_lines, now)
		if not slot and not history:
			return 2
		picker = Picker(slot, history, title, now, unicode=engine.unicode, warnings=picker_warnings(engine, request))
		prompt = _prompt_from_flags(request.flags)
		line = before = None
		if prompt is not None:
			line, before = prompt + request.before + request.after, prompt + request.before
		# each check says itself why it failed (START_SCRIPT's claim; the bash glue of 6.48 and earlier asks for ready)
		if not _claim_terminal('pick'):
			return 2
		if request.flags.get('ready') == '1' and not _ready():
			_debug('pick: the shell went on before it was ready, {:.3f} s in: the terminal is left alone'.format(time.monotonic() - started))
			return 2
		with Terminal(idle=idle_limit()) as term:
			# logged once the terminal is taken: "ready" comes just before that, nothing between
			_debug('pick: ready {:.3f} s in'.format(time.monotonic() - started))
			outcome = picker.run(term, line, before)
	except Idle:
		_debug('pick: no key for MSSH_COMPLETE_IDLE seconds: the terminal is given back, as cancelled')
		return 1
	except Exception as e:
		_debug(lambda: 'pick failed: {!r}\n{}'.format(e, _traceback()))
		return 2
	_debug('pick: {}, {:.3f} s in'.format(outcome, time.monotonic() - started))
	if outcome == 'unavailable':
		return 2
	if outcome != 'choose':
		return 1
	line, cursor = apply_pick(request, picker, word, parse_context(request.before, request.after, engine.spec, request.shell))
	try:
		sys.stdout.buffer.write('MSSHC1\nL {}\t{}\nE\n'.format(cursor, line).encode('utf-8', 'surrogateescape'))
		sys.stdout.buffer.flush()
	except OSError as e:
		_debug(lambda: 'pick: the answer did not reach the shell: {!r}'.format(e))
		raise
	return 0

def _editor_fold(context, before, flags):
	'''
	How TAB in the editor matches the word that ends before (a CaseFold), with the request flags of bash's glue: None for in the case typed, which it is
	too where a quote or a backslash stands among the letters that would change their case.
	'''
	return _ignored_case(flags) if before.endswith(context.prefix[context.fold_start:]) else None

class _Folder(str):
	'''A word of editor_completions that names a directory of this machine's.'''
	__slots__ = ()

def editor_completions(engine, before, flags=None):
	'''
	What the editor's TAB may put in place of the word ending before: (texts, word). With flags, the request flags of bash's glue, in any case where
	readline ignores it.

	Paths are listed as bash's TAB lists them: ~ expanded, names taken as they are, hidden files
	included; what is added to the word as typed is escaped (inside an open quote, names the quote
	cannot hold are left out). A backslash typed last is left out of word and texts (_half_escaped):
	LineEditor._go_on takes it away where a text goes in.
	'''
	if _half_escaped(before):
		before = before[:-1]
	context = parse_context(before, '', engine.spec)
	if context is None:
		return [], ''
	# the word as typed (escapes and quotes included): what the candidates' rests are added to
	tokens = lex(before)
	if not context.prefix:
		word = ''
	elif tokens and tokens[-1].text == context.prefix and before.endswith(tokens[-1].raw):
		word = tokens[-1].raw
	elif before.endswith(context.prefix):
		word = context.prefix
	else:
		return [], ''
	asked = {name: value for name, value in (flags or {}).items() if name != 'ask'}
	icase = _editor_fold(context, before, asked)
	response = engine.query(Request('bash', before, '', context.prefix, flags=dict(asked, insert='1', icase='1' if icase else '0')))
	# (of the word typed, the part that counts in any case comes from the candidate)
	fold_start = context.fold_start if icase else len(context.prefix)
	kept = word[:len(word) - (len(context.prefix) - fold_start)]
	texts = [kept + candidate.text[fold_start:] for candidate in response.candidates if _starts(candidate.text, context.prefix, icase, fold_start)]
	if 'files' in response.directives:
		# (a file option's value behind an = that no slot tells of: Context.files)
		path = context.prefix.partition('=')[2] if context.files else context.value
		directory, slash, start = path.rpartition('/')
		listed = os.path.expanduser(directory + slash) if slash else '.'
		try:
			names = sorted(os.listdir(listed))
		except OSError:
			names = []
		unsafe = _QUOTE_SPECIAL.get(context.open_quote, '')
		if context.open_quote == '"':
			# in "..." bash also expands ! (history expansion)
			unsafe += '!'
		for name in names:
			if not _starts(name, start, icase) or _has_control(name):
				continue
			is_dir = os.path.isdir(os.path.join(listed, name))
			rest = name[len(start):] + ('/' if is_dir else '')
			if context.open_quote:
				if any(char in unsafe for char in rest):
					continue
			else:
				rest = _shell_escape('bash', rest, True)
			text = word[:len(word) - len(start)] + name[:len(start)] + rest if icase else word + rest
			if is_dir:
				text = _Folder(text)
			if text not in texts:
				texts.append(text)
			elif is_dir:
				# (mssh's own word for it is this directory too)
				texts[texts.index(text)] = text
	return texts, word

def editor_question(engine, before, after, flags):
	'''
	What TAB in the editor asks the remote host with the request flags of bash's glue, as bash's own TAB does (remote_question): (RemoteQuestion or
	None, the Context). bash hands a completion function the command that the cursor is in and nothing else of the line, so that is cut out here:
	in `mssh web1 uptime; mssh web2 ls /srv/` the host is web2, and `mssh web1 uptime | tee /srv/` has a path of this machine's.
	'''
	view, _, texts = _outer_view(before + CURSOR + after)
	if CURSOR not in view:
		# (in a substitution, which the operator's own shell runs, or in a comment)
		return None, None
	start = view.rfind('\n', 0, view.index(CURSOR)) + 1
	texts = iter(texts[view.count(_SUBSTITUTED, 0, start):])
	command = ''.join(next(texts, '') if char == _SUBSTITUTED else char for char in view[start:].partition('\n')[0])
	before, _, after = command.partition(CURSOR)
	words = lex(before)
	if not words or _command_name(words[0].text) not in MSSH_NAMES:
		return None, None
	context = parse_context(before, after, engine.spec)
	if context is None:
		return None, None
	context.icase = _editor_fold(context, before, flags)
	return remote_question(engine, Request('bash', before, after, flags=flags), context, ''), context

def editor_host_names(engine, before, after, flags):
	'''
	The remote host's names for TAB in the editor, between before and after: (names, typed, title), None where no host is asked (editor_question, or
	no connection is open), () where one gives no listing of the folder. names: each name there that goes on from typed, the last part of the path before
	the cursor -> whether it is whole, so that its quote is closed and, at TAB, a space goes behind it: not a directory's, nor one cut short, nor a
	lone link to a directory, nor one in a quote that the command itself has open. title: for a menu of them, host:folder, REMOTE_TITLE columns at most.
	'''
	try:
		question, context = editor_question(engine, before, after, flags)
	except Exception as e:
		_debug(lambda: 'remote paths: no question: {!r}'.format(e))
		return None
	second = _ask_the_host(question, Response(context)) if question is not None else None
	if second is None:
		return None
	if 'vain' in second.directives:
		return ()
	directory = question.path[:_path_start(question.path)]
	start = len(context.prefix) - len(question.path) + len(directory)
	texts = [candidate.text for candidate in second.candidates]
	lone = question.inner or len(texts) == 1 and 'unfinished' in second.directives
	names = {text[start:]: not (lone or text[-1:] == '/' or text in second.cut) for text in texts}
	title = '{}:{}'.format(question.destination, directory)
	if text_width(title) > REMOTE_TITLE:
		# (the folder's end tells it apart)
		mark = '…' if engine.unicode else '...'
		while text_width(mark + title) > REMOTE_TITLE:
			title = title[1:]
		title = mark + title
	return names, context.prefix[start:], title

def _cmd_edit(args):
	'''
	mssh-complete edit [--claim] [--ready] [--flags FLAGS] TEXT: the plain-bash editor for an mssh line (bash 4.4+).

	The prompt to redraw is in $MSSH_COMPLETE_PROMPT, expanded; stdin holds the
	shell's history tail. Prints MSSHC1, L <cursor>\\t<line>, K <action>\\t<keys> (pass: readline
	replays keys, written as a readline key sequence; abandon: drop the line), E. Exit 3 when the
	editor cannot start; the shell then goes on as if it had not been asked. With --claim, the editor
	claims the terminal first (MSSH_COMPLETE_CLAIM, as pick does: START_SCRIPT); with --ready (bash glue
	of 6.48 and earlier), "ready" comes first, before the terminal is taken.
	'''
	import argparse
	parser = argparse.ArgumentParser(prog='mssh-complete edit')
	parser.add_argument('--ready', action='store_true')
	# an engine without it fails on the option, before it claims anything: START_SCRIPT would stop an editor that never
	# claims at its time limit, terminal and all, so the bash glue then gives a space
	parser.add_argument('--claim', action='store_true')
	# taken and ignored: no released glue passes it (the editor needs bash 4.4, which expands PS1 itself)
	parser.add_argument('--expand', action='store_true', help=argparse.SUPPRESS)
	# request flags from bash's glue: the locale it measured in the shell (utf8, turkic) and, as for its TAB, whether readline ignores the case
	# (icase) and how long a remote host may be asked for its file names (ask; a glue file from before says neither: in the case typed, and nobody
	# is asked)
	parser.add_argument('--flags', default='')
	parser.add_argument('text')
	options = parser.parse_args(args)
	flags = parse_flags(options.flags)
	started = time.monotonic()
	prompt = _prompt_from_flags({'redraw': '1'}) or ''
	history = []
	if not sys.stdin.isatty():
		data = sys.stdin.buffer.read() if hasattr(sys.stdin, 'buffer') else sys.stdin.read().encode('utf-8', 'surrogateescape')
		history = [line for line in data.decode('utf-8', 'surrogateescape').split('\n') if line.strip()]
	try:
		engine = engine_for(Request('bash', options.text, '', '', flags=flags, history=history))
		term = Terminal(idle=idle_limit())
	except Exception as e:
		_debug(lambda: 'editor cannot start: {!r}'.format(e))
		return 3
	cache = {}
	style = ghost_style(os.environ.get('TERM', ''))

	def suggest(before):
		return engine.suggest(Request('bash', before, '', ''))

	def complete(before):
		return editor_completions(engine, before, flags)

	def pick(text, cursor, slot_only):
		if 'history' not in cache:
			cache['history'] = read_history(engine.history_path)[0] if engine.history_path else []
		# (the menu that TAB opens matches as that TAB does, readline's setting too. No host is asked for a menu: the query only says whom it could)
		asked = flags if slot_only else {}
		request = Request('bash', text[:cursor], text[cursor:], None, flags=asked, history=history)
		slot, title, items, word = picker_items(request, engine, cache['history'])
		if slot_only:
			# (the menu of a TAB offers what TAB does)
			slot = [item for item in slot if not _holds_url_secret(item.text)]
		if not slot and (slot_only or not items):
			return None
		picker = menu(request, slot, [] if slot_only else items, title)
		if picker is None:
			return None
		return apply_pick(request, picker, word, parse_context(request.before, request.after, engine.spec, request.shell))

	def menu(request, slot, items, title):
		'''The Picker once a row was chosen in it, None where none was.'''
		picker = Picker(slot, items, title, unicode=engine.unicode, warnings=picker_warnings(engine, request))
		editor.erase(term)
		outcome = picker.run(term, prompt + request.before + request.after, prompt + request.before)
		return picker if outcome == 'choose' else None

	def host_names(before, after):
		# (of keys that came at once nothing is drawn yet, and the host may take its time. No grey text meanwhile: the host's names may change
		# the line that it goes on from)
		editor.ghost, editor._ghost_for = '', None
		editor.draw(term, prompt, style)
		return editor_host_names(engine, before, after, flags)

	def choose(names, title):
		if term.has_input():
			# keys typed while the host was asked are the line's, as at bash's own TAB: the menu would take them, a Ctrl-C too
			return None
		# (the names of which nothing can go in are one '', which has no row)
		rows = [PickItem(name) for name in sorted(names) if name]
		picker = menu(Request('bash', editor.text[:editor.cursor], editor.text[editor.cursor:]), rows, [], title)
		return None if picker is None else (picker.chosen().text, picker.typed_after)

	def diagnose(text, cursor):
		return engine.diagnose(Request('bash', text[:cursor], text[cursor:], ''))

	editor = LineEditor(options.text, suggest, complete, pick, diagnose, unicode=engine.unicode, host_names=host_names, choose=choose,
		icase=_ignored_case(flags))
	# the suggestion and the warnings it opens with: asked before the shell hears "ready"
	editor.refresh()
	editor.refresh_warnings()
	if options.claim and not _claim_terminal('edit'):
		return 3
	if options.ready and not _ready():
		_debug('edit: the shell went on before it was ready, {:.3f} s in: the terminal is left alone'.format(time.monotonic() - started))
		return 3
	try:
		with term:
			# logged once the terminal is taken, as pick does: keys typed before that are echoed by it
			_debug(lambda: 'edit: ready {:.3f} s in'.format(time.monotonic() - started))
			try:
				action, replay = editor.run(term, prompt, style)
			except Idle:
				# the line as it stands goes back to readline, as for a key the editor does not handle
				_debug('edit: no key for MSSH_COMPLETE_IDLE seconds: the line is handed back')
				editor.erase(term)
				action, replay = 'pass', b''
	except Exception as e:
		_debug(lambda: 'editor failed: {!r}\n{}'.format(e, _traceback()))
		action, replay = 'pass', b''
	out = 'MSSHC1\nL {}\t{}\nK {}\t{}\nE\n'.format(editor.cursor, editor.text, action, readline_keyseq(replay))
	try:
		sys.stdout.buffer.write(out.encode('utf-8', 'surrogateescape'))
		sys.stdout.buffer.flush()
	except OSError as e:
		_debug(lambda: 'edit: the answer did not reach the shell: {!r}'.format(e))
		raise
	# after the answer: nothing here may change the exit status (the glue drops the answer of a failure)
	_debug(lambda: 'edit: {}, {:.3f} s in'.format(action or 'done', time.monotonic() - started))
	return 0

def _cmd_rebuild(args):
	# args: --lock PATH, which an engine of 0.11 still running passes, is ignored (the flock is inherited)
	directory = cache_dir()
	if directory is None:
		print('mssh-complete: no private cache directory', file=sys.stderr)
		return 1
	failed = os.path.join(directory, FAILED_NAME)
	try:
		path = build_index(directory)
	except Exception as e:
		_debug(lambda: 'rebuild failed: {!r}'.format(e))
		print('mssh-complete: rebuild failed: {!r}'.format(e), file=sys.stderr)
		try:
			with open(failed, 'a'):
				os.utime(failed, None)
		except OSError:
			pass
		return 1
	try:
		os.unlink(failed)
	except OSError:
		pass
	print(path)
	return 0

def _cmd_probe(args):
	# args: --lock PATH, as for rebuild
	try:
		directory = cache_dir()
		if directory is None:
			return 1
		run_probe(directory)
		return 0
	except Exception as e:
		_debug(lambda: 'probe failed: {!r}'.format(e))
		return 1

@_quiet_when_stdout_is_gone
def main(argv=None):
	argv = sys.argv[1:] if argv is None else argv
	command = argv[0] if argv else ''
	if command == 'query':
		return _cmd_query()
	if command == 'rebuild':
		return _cmd_rebuild(argv[1:])
	if command == 'probe':
		return _cmd_probe(argv[1:])
	if command == 'eval':
		print('mssh-complete eval moved to the source tree: python3 tests/replay.py', file=sys.stderr)
		return 2
	if command == 'pick':
		return _cmd_pick()
	if command == 'edit':
		return _cmd_edit(argv[1:])
	if command in ('glue', 'install', 'uninstall'):
		return completion_command(argv[1:] if command == 'glue' else argv)
	if command in ('-V', '--version'):
		print('mssh-complete {} (protocol {})'.format(version, PROTOCOL))
		return 0
	print('usage: mssh-complete query | pick | edit TEXT | rebuild | probe | glue SHELL | install [SHELL] | uninstall [SHELL]', file=sys.stderr)
	return 2

if __name__ == '__main__':
	sys.exit(main())
