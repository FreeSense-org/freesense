<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\System\CommandOutput;

/**
 * A stand-in for the FreeBSD account database: it answers the `pw`, chown, rm and service commands AccountOs runs,
 * keeps users and groups in memory and records every command line (a hash must never be among them).
 */
final class AccountFakeSystem {
	/** @var array<string,array{name:string,hash:string,uid:string,gid:string,comment:string,home:string,shell:string}> */
	public array $users = [];
	/** @var array<string,array{name:string,members:string}> by gid */
	public array $groups = [];
	/** @var list<string> */
	public array $log = [];
	/** @var list<string> */
	public array $stdin = [];
	public ?string $failOn = null;

	public function __construct(public string $root) {
		mkdir($root . '/etc', 0755, true);
		mkdir($root . '/home', 0755, true);
		$this->persist();
	}

	/** The public account files, as pw keeps them. */
	public function persist(): void {
		$passwd = "root:*:0:0:Charlie &:/root:/bin/sh\nnobody:*:65534:65534:Unprivileged user:/nonexistent:/usr/sbin/nologin\ndaemon:*:1:1:Owner of many system processes:/root:/usr/sbin/nologin\n";
		foreach ($this->users as $name => $user) {
			if ($name !== 'root') $passwd .= "$name:*:{$user['uid']}:{$user['gid']}:{$user['comment']}:{$user['home']}:{$user['shell']}\n";
		}
		$group = "wheel:*:0:root\nnobody:*:65534:\n";
		foreach ($this->groups as $gid => $record) $group .= "{$record['name']}:*:$gid:{$record['members']}\n";
		file_put_contents($this->root . '/etc/passwd', $passwd);
		file_put_contents($this->root . '/etc/group', $group);
	}

	public function run(): Closure {
		return fn(array $argv, ?string $stdin = null): ?CommandOutput => $this->exec($argv, $stdin);
	}

	public function state(): array {
		return ['users' => $this->users, 'groups' => $this->groups, 'homes' => glob($this->root . '/home/*') ?: []];
	}

	private function exec(array $argv, ?string $stdin): CommandOutput {
		$line = implode(' ', $argv);
		$this->log[] = $line;
		if ($stdin !== null) {
			$this->stdin[] = $stdin;
		}
		if ($this->failOn !== null && str_contains($line, $this->failOn)) {
			return new CommandOutput(1, '');
		}
		$result = match ($argv[0]) {
			'/usr/sbin/pw' => $this->pw(array_slice($argv, 1), $stdin),
			'/bin/rm' => $this->rm($argv[count($argv) - 1]),
			default => new CommandOutput(0, ''),
		};
		$this->persist();
		return $result;
	}

	private function rm(string $path): CommandOutput {
		if (is_dir($path)) {
			foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
				$item->isDir() && !$item->isLink() ? rmdir($item->getPathname()) : unlink($item->getPathname());
			}
			rmdir($path);
		}
		return new CommandOutput(0, '');
	}

	private function pw(array $args, ?string $stdin): CommandOutput {
		$sub = $args[0];
		$opt = [];
		$flags = [];
		$positional = null;
		for ($i = 1; $i < count($args); $i++) {
			if (in_array($args[$i], ['-q', '-m', '-o'], true)) {
				$flags[] = $args[$i];
			} elseif (str_starts_with($args[$i], '-')) {
				$opt[$args[$i]] = $args[++$i] ?? '';
			} else {
				$positional = $args[$i];
			}
		}
		$fail = new CommandOutput(1, "pw: failed\n");
		switch ($sub) {
			case 'usershow':
				$u = $this->users[$opt['-n']] ?? null;
				return $u === null ? $fail : new CommandOutput(0, "{$u['name']}:{$u['hash']}:{$u['uid']}:{$u['gid']}::0:0:{$u['comment']}:{$u['home']}:{$u['shell']}\n");
			case 'useradd':
				if (isset($this->users[$opt['-n']]) || !isset($opt['-u'])) {
					return $fail;
				}
				foreach ($this->users as $other) {
					if ($other['uid'] === $opt['-u'] && !in_array('-o', $flags, true)) {
						return $fail;
					}
				}
				$this->users[$opt['-n']] = ['name' => $opt['-n'], 'hash' => $stdin ?? '*', 'uid' => $opt['-u'], 'gid' => $opt['-g'] ?? '0',
					'comment' => $opt['-c'] ?? '', 'home' => $opt['-d'] ?? '', 'shell' => $opt['-s'] ?? ''];
				if (in_array('-m', $flags, true)) {
					@mkdir($this->root . $opt['-d'], 0700, true);
				}
				return new CommandOutput(0, '');
			case 'usermod':
				$name = $opt['-n'];
				if (!isset($this->users[$name])) {
					return $fail;
				}
				$u = $this->users[$name];
				if (isset($opt['-l'])) {
					if (isset($this->users[$opt['-l']])) {
						return $fail;
					}
					unset($this->users[$name]);
					$u['name'] = $opt['-l'];
				}
				foreach (['-u' => 'uid', '-g' => 'gid', '-c' => 'comment', '-d' => 'home', '-s' => 'shell'] as $flag => $field) {
					if (isset($opt[$flag])) {
						$u[$field] = $opt[$flag];
					}
				}
				if (isset($opt['-H'])) {
					$u['hash'] = $stdin ?? '';
				}
				$this->users[$u['name']] = $u;
				return new CommandOutput(0, '');
			case 'userdel':
				if (!isset($this->users[$opt['-n']])) {
					return $fail;
				}
				unset($this->users[$opt['-n']]);
				return new CommandOutput(0, '');
			case 'lock':
			case 'unlock':
				if (!isset($this->users[$positional])) {
					return $fail;
				}
				$hash = preg_replace('/^\*LOCKED\*/', '', $this->users[$positional]['hash']);
				$this->users[$positional]['hash'] = ($sub === 'lock' ? '*LOCKED*' : '') . $hash;
				return new CommandOutput(0, '');
			case 'groupshow':
				$g = $this->groups[$opt['-g']] ?? null;
				return $g === null ? $fail : new CommandOutput(0, "{$g['name']}:*:{$opt['-g']}:{$g['members']}\n");
			case 'groupadd':
				if (isset($this->groups[$opt['-g']])) {
					return $fail;
				}
				$this->groups[$opt['-g']] = ['name' => $opt['-n'], 'members' => $opt['-M'] ?? ''];
				return new CommandOutput(0, '');
			case 'groupmod':
				if (!isset($this->groups[$opt['-g']])) {
					return $fail;
				}
				$this->groups[$opt['-g']] = ['name' => $opt['-l'] ?? $this->groups[$opt['-g']]['name'], 'members' => $opt['-M'] ?? $this->groups[$opt['-g']]['members']];
				return new CommandOutput(0, '');
			case 'groupdel':
				foreach ($this->groups as $gid => $g) {
					if ($g['name'] === $opt['-n']) {
						unset($this->groups[$gid]);
						return new CommandOutput(0, '');
					}
				}
				return $fail;
		}
		return $fail;
	}
}
