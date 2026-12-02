<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth\Accounts;

use Closure;
use FreeSense\System\CommandOutput;
use RuntimeException;
use Throwable;

/**
 * Makes the FreeBSD accounts match the configured users and groups, as the pinned local_user_set()/local_user_del()
 * did: `pw` adds, changes and removes the account, the password hash goes to pw on standard input (never on a command
 * line), the shell follows the privileges, a disabled or expired account is locked with a nologin shell, and
 * authorized_keys follows the configuration. Every process is a fixed executable with an argument vector.
 *
 * apply() takes a snapshot of every account and group it touches before it touches it. A failed step restores them
 * all and throws; on success it returns the rollback the caller runs when the configuration then fails to commit.
 * Removed home directories are only deleted by finalize(), after the configuration committed (an irreversible step).
 * Deviations from the pinned code: a rename moves the home directory (pw -m would copy the skeleton into a new one) instead of deleting it, `-o` (duplicate UID)
 * is only used for UID 0, authorized_keys is only touched when the configured keys changed, a new home is mode 0700,
 * /etc/skel is only passed when it exists (current FreeBSD uses /usr/share/skel), and the skeleton dot files are not
 * copied over an existing home on every change.
 */
final readonly class AccountOs {
	/** The login shell of the UID 0 administrator, shipped by the System: the console menu (Console\ConsoleSession). */
	public const string CONSOLE_SHELL = '/etc/rc.initial';
	private const string PW = '/usr/sbin/pw';
	private const string SKEL = '/etc/skel';
	private const string NAME = '/\A[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\z/';

	/** @var Closure(list<string>, ?string): ?CommandOutput */
	private Closure $run;

	/** @param string $root prefix of the file system the account files live in ('' on the appliance; a scratch directory in tests) */
	public function __construct(?Closure $run = null, private string $root = '') {
		$this->run = $run ?? self::probe(...);
	}

	/** The real runner: null when this is not FreeBSD, so a development host never changes its own accounts. */
	public static function probe(array $argv, ?string $stdin = null): ?CommandOutput {
		if (PHP_OS !== 'FreeBSD' || !is_executable($argv[0])) {
			return null;
		}
		$process = proc_open($argv, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
		if ($process === false) {
			throw new RuntimeException('Cannot start the account command.');
		}
		try {
			if ($stdin !== null) {
				fwrite($pipes[0], $stdin);
			}
			fclose($pipes[0]);
			$output = stream_get_contents($pipes[1], 65536);
		} finally {
			fclose($pipes[1]);
			$code = proc_close($process);
		}
		return new CommandOutput($code, $output === false ? '' : $output);
	}

	/** True when the name belongs to an account that exists in the system (for example root or a service account). */
	public function reserved(string $name): bool {
		$passwd = @file_get_contents($this->root . '/etc/passwd');
		if ($passwd === false) {
			return false;
		}
		foreach (explode("\n", $passwd) as $line) {
			if (explode(':', $line, 2)[0] === $name) {
				return true;
			}
		}
		return false;
	}

	/** The local identities of FreeSense services (libexec/freesense-management-account); never an operator's. */
	public const array SERVICE_ACCOUNTS = ['fscgi', 'fslive', 'fsra', 'fsportal'];

	/**
	 * The accounts and groups of the system that FreeSense owns: UID 0 other than root and toor, the user IDs from 2000
	 * and the group IDs from 1998, as the pinned local_sync_accounts() limited its removals. Their hashes are not read.
	 * @return array{0:array<string,OsUser>,1:array<string,OsGroup>} users by name, groups by gid
	 */
	public function inventory(): array {
		$users = [];
		foreach ($this->records('/etc/passwd', 7) as $field) {
			[$name, , $uid] = $field;
			if (!($uid === '0' ? !in_array($name, ['root', 'toor'], true) : self::managedUid($uid)) || preg_match(self::NAME, $name) !== 1) {
				continue;
			}
			$home = $field[count($field) - 2];
			$history = $uid !== '0' && $home === '/home/' . $name && is_file($this->root . $home . '/.tcshrc') && !is_link($this->root . $home . '/.tcshrc')
				&& str_contains((string)file_get_contents($this->root . $home . '/.tcshrc'), self::HISTORY_BEGIN);
			$users[$name] = new OsUser($name, $uid, '', $field[count($field) - 1], $home, false, '', '', $history);
		}
		$groups = [];
		foreach ($this->records('/etc/group', 3) as $field) {
			[$name, , $gid] = $field;
			if (self::managedGid($gid) && preg_match(self::NAME, $name) === 1 && !in_array($name, self::SERVICE_ACCOUNTS, true)) {
				$groups[$gid] = new OsGroup($name, $gid, false, []);
			}
		}
		return [$users, $groups];
	}

	public static function managedUid(string $uid): bool {
		return ctype_digit($uid) && (int)$uid >= 2000 && (int)$uid < 65000;
	}

	public static function managedGid(string $gid): bool {
		return ctype_digit($gid) && (int)$gid >= 1998 && (int)$gid < 65000;
	}

	/** Whether the name belongs to a system or service account or group, which a configuration may never rewrite. */
	public function foreign(string $name, bool $group = false): bool {
		foreach ($this->records($group ? '/etc/group' : '/etc/passwd', 3) as $field) {
			if ($field[0] === $name) {
				return $group ? !self::managedGid($field[2]) || in_array($name, self::SERVICE_ACCOUNTS, true) : $name === 'toor' || !($field[2] === '0' || self::managedUid($field[2]));
			}
		}
		return false;
	}

	/** @return list<list<string>> */
	private function records(string $file, int $fields): array {
		$content = @file_get_contents($this->root . $file);
		if ($content === false) {
			throw new RuntimeException("Cannot read {$file}.");
		}
		$records = [];
		foreach (explode("\n", $content) as $line) {
			$record = explode(':', $line);
			if ($line !== '' && $line[0] !== '#' && count($record) >= $fields) {
				$records[] = $record;
			}
		}
		return $records;
	}

	public static function homeFor(string $name, string $uid): string {
		return $uid === '0' ? '/root' : '/home/' . $name;
	}

	/**
	 * The shell by most to least privileged privilege, and whether the account is locked (pinned local_user_set()).
	 * UID 0 keeps the console menu and is never locked.
	 * @param list<string> $privileges effective privileges
	 * @return array{0:string,1:bool} shell, locked
	 */
	public static function shellFor(array $privileges, bool $inactive, string $uid): array {
		if ($uid === '0') {
			return [self::CONSOLE_SHELL, false];
		}
		$has = static fn(string $id): bool => in_array($id, $privileges, true);
		$locked = false;
		if ($has('user-shell-access') || $has('page-all')) {
			$shell = '/bin/tcsh';
		} elseif ($has('user-copy-files-chroot')) {
			$shell = '/usr/local/sbin/scponlyc';
		} elseif ($has('user-copy-files')) {
			$shell = '/usr/local/bin/scponly';
		} elseif ($has('user-ssh-tunnel')) {
			$shell = '/usr/local/sbin/ssh_tunnel_shell';
		} else {
			$shell = '/sbin/nologin';
			$locked = !$has('user-ipsec-xauth-dialin');
		}
		return $inactive ? ['/sbin/nologin', true] : [$shell, $locked];
	}

	/** The pw comment (GECOS) field: no field separator, no control characters, bounded. */
	public static function comment(string $description): string {
		$text = preg_replace('/[\x00-\x1f\x7f]/', '', str_replace([':', '!', '@'], ' ', $description)) ?? '';
		return preg_match('/\A.{0,100}/su', $text, $m) === 1 ? trim($m[0]) : '';
	}

	/** @return Closure(): list<string> rollback; returns what it could not restore */
	public function apply(OsPlan $plan): Closure {
		$undo = [];
		$rollback = static function () use (&$undo): array {
			$failures = [];
			foreach (array_reverse($undo) as $step) {
				try {
					$step();
				} catch (Throwable $error) {
					$failures[] = $error->getMessage();
				}
			}
			$undo = [];
			return $failures;
		};
		try {
			foreach ($plan->deletedUsers as $user) {
				$this->removeUser($user, $undo);
			}
			// Another ID under the same name is another account: all of those go first, so that accounts can swap IDs.
			foreach ($plan->changedUsers as $change) {
				['before' => $before, 'after' => $after] = $change;
				if ($before !== null && $after->uid !== '0' && $before->name === $after->name && $before->uid !== $after->uid) {
					$this->removeUser($after, $undo);
				}
			}
			foreach ($plan->changedUsers as $change) {
				$this->writeUser($change['before'], $change['after'], $undo);
			}
			foreach ($plan->deletedGroups as $group) {
				$this->removeGroup($group, $undo);
			}
			foreach ($plan->changedGroups as $change) {
				$this->writeGroup($change['after'], $undo);
			}
		} catch (Throwable $error) {
			$failures = $rollback();
			throw new RuntimeException('The system accounts could not be changed; the previous accounts were restored. ' . $error->getMessage()
				. ($failures === [] ? '' : ' Not restored: ' . implode(' ', $failures)), 0, $error);
		}
		return $rollback;
	}

	/**
	 * The steps that cannot be undone, run after the configuration committed: remove the home directories of removed
	 * users, restart sshd when the administrator account changed. A failure here is reported, never thrown.
	 * @return list<string> warnings
	 */
	public function finalize(OsPlan $plan): array {
		$warnings = [];
		foreach ($plan->deletedUsers as $user) {
			try {
				$this->removeHome($user);
			} catch (Throwable $error) {
				$warnings[] = "The home directory of {$user->name} could not be removed: " . $error->getMessage();
			}
		}
		$root = array_filter([...array_map(static fn(OsUser $u): string => $u->uid, $plan->deletedUsers),
			...array_map(static fn(array $c): string => $c['after']->uid, $plan->changedUsers)], static fn(string $uid): bool => $uid === '0');
		if ($root !== []) {
			try {
				($this->run)(['/usr/sbin/service', 'sshd', 'restart'], null);
			} catch (Throwable) {
				$warnings[] = 'sshd could not be restarted after the administrator account changed.';
			}
		}
		return $warnings;
	}

	private function pw(array $args, ?string $stdin = null, string $failure = ''): CommandOutput {
		$result = ($this->run)([self::PW, ...$args], $stdin);
		if ($result === null) {
			throw new RuntimeException('Account management is not available on this system.');
		}
		if ($failure !== '' && $result->exitCode !== 0) {
			throw new RuntimeException($failure);
		}
		return $result;
	}

	private static function safe(string $name): string {
		if (preg_match(self::NAME, $name) !== 1) {
			throw new RuntimeException('Invalid account name.');
		}
		return $name;
	}

	/** @return array{name:string,hash:string,uid:string,gid:string,comment:string,home:string,shell:string}|null */
	private function userRecord(string $name): ?array {
		$read = $this->pw(['usershow', '-n', self::safe($name)]);
		$fields = explode(':', trim(explode("\n", $read->stdout)[0]));
		if ($read->exitCode !== 0 || count($fields) < 10 || $fields[0] !== $name) {
			return null;
		}
		return ['name' => $fields[0], 'hash' => $fields[1], 'uid' => $fields[2], 'gid' => $fields[3], 'comment' => $fields[7], 'home' => $fields[8], 'shell' => $fields[9]];
	}

	/** @return array{name:string,gid:string,members:string}|null */
	private function groupRecord(string $gid): ?array {
		if (preg_match('/\A[0-9]{1,10}\z/', $gid) !== 1) {
			throw new RuntimeException('Invalid group id.');
		}
		$read = $this->pw(['groupshow', '-g', $gid]);
		$fields = explode(':', trim(explode("\n", $read->stdout)[0]));
		if ($read->exitCode !== 0 || count($fields) < 3 || $fields[2] !== $gid) {
			return null;
		}
		return ['name' => $fields[0], 'gid' => $fields[2], 'members' => $fields[3] ?? ''];
	}

	/** Puts a recorded account back: renames it back if needed, then writes every recorded field including the hash. */
	private function restoreUser(?array $record, string $current, ?string $createdHome, ?array $moved = null): void {
		if ($record === null) {
			if ($this->userRecord($current) !== null) {
				$this->pw(['userdel', '-n', self::safe($current)], null, "Could not remove the new account {$current} again.");
			}
			if ($createdHome !== null) {
				$this->removePath($createdHome);
			}
			return;
		}
		if ($current !== $record['name'] && $this->userRecord($current) !== null && $this->userRecord($record['name']) === null) {
			$this->pw(['usermod', '-n', self::safe($current), '-l', self::safe($record['name']), '-d', $record['home']], null,
				"Could not rename {$current} back to {$record['name']}.");
		}
		$operation = $this->userRecord($record['name']) === null ? 'useradd' : 'usermod';
		$this->pw([$operation, '-q', '-n', self::safe($record['name']), '-u', $record['uid'], '-g', $record['gid'], '-c', $record['comment'],
			'-d', $record['home'], '-s', $record['shell'], '-H', '0'], $record['hash'] !== '' ? $record['hash'] : '*',
			"Could not restore the account {$record['name']}.");
		if ($moved !== null && is_dir($this->root . $moved[0]) && !file_exists($this->root . $moved[1]) && !rename($this->root . $moved[0], $this->root . $moved[1])) {
			throw new RuntimeException("Could not move the home directory of {$record['name']} back.");
		}
	}

	private function removeUser(OsUser $user, array &$undo): void {
		$record = $this->userRecord($user->name);
		if ($record === null) {
			return;
		}
		$undo[] = fn() => $this->restoreUser($record, $user->name, null);
		$this->pw(['userdel', '-n', self::safe($user->name)], null, "Could not remove the account {$user->name}.");
	}

	private function writeUser(?OsUser $before, OsUser $after, array &$undo): void {
		$root = $after->uid === '0';
		$group = $root ? 'wheel' : 'nobody';
		$name = self::safe($after->name);
		if ($root) {
			$rootRecord = $this->userRecord('root');
			$undo[] = fn() => $this->restoreUser($rootRecord, 'root', null);
			$this->pw(['usermod', '-q', '-n', 'root', '-s', '/bin/sh', '-H', '0'], $after->hash, 'Could not set the root password.');
		}
		$rename = $before !== null && $before->name !== $after->name && !$root;
		$old = $this->userRecord($rename ? self::safe($before->name) : $name);
		$createdHome = $old === null && !is_dir($this->root . $after->home) ? $after->home : null;
		$move = $rename && $old !== null && str_starts_with($old['home'], '/home/') && is_dir($this->root . $old['home']) && !is_link($this->root . $old['home'])
			&& !file_exists($this->root . $after->home);
		$undo[] = fn() => $this->restoreUser($old, $after->name, $createdHome, $move ? [$after->home, $old['home']] : null);
		if ($rename && $old !== null) {
			$this->pw(['usermod', '-q', '-n', $before->name, '-l', $name, '-d', $after->home], null, "Could not rename {$before->name} to {$after->name}.");
			if ($move && !rename($this->root . $old['home'], $this->root . $after->home)) {
				throw new RuntimeException("Could not move the home directory of {$before->name}.");
			}
		}
		$exists = $this->userRecord($name) !== null;
		if (!$root && !is_dir($this->root . '/home') && !mkdir($this->root . '/home', 0755)) {
			throw new RuntimeException('Could not create /home.');
		}
		$args = [$exists ? 'usermod' : 'useradd', '-q'];
		if (!$exists) {
			$args[] = '-m';
			if (is_dir($this->root . self::SKEL)) {
				array_push($args, '-k', self::SKEL);
			}
			if ($root) {
				$args[] = '-o';
			}
		}
		array_push($args, '-u', $after->uid, '-n', $name, '-g', $group, '-s', $after->shell, '-d', $after->home,
			'-c', $after->comment, '-H', '0');
		$this->pw($args, $after->hash, "Could not " . ($exists ? 'change' : 'create') . " the account {$after->name}.");
		$this->ensureHome($after, $group);
		// A replaced configuration may give the same name another ID: its files follow, or sshd refuses its keys.
		if (!$root && $before !== null && $before->uid !== $after->uid && $createdHome === null) {
			$owned = ($this->run)(['/usr/sbin/chown', '-R', '-P', $name . ':' . $group, $this->root . $after->home], null);
			if ($owned === null || $owned->exitCode !== 0) {
				throw new RuntimeException("Could not set the owner of the home directory of {$after->name}.");
			}
		}
		if ($createdHome !== null && !chmod($this->root . $after->home, 0700)) {
			throw new RuntimeException("Could not protect the home directory of {$after->name}.");
		}
		if (($before->keys ?? '') !== $after->keys) {
			$this->writeKeys($after, $group, $undo);
		}
		if (!$root && ($before->keepHistory ?? false) !== $after->keepHistory) {
			$this->writeHistory($after, $group, $undo);
		}
		$this->pw([$after->locked ? 'lock' : 'unlock', $name, '-q']);
	}

	private function ensureHome(OsUser $user, string $group): void {
		$home = $this->root . $user->home;
		if (is_link($home)) {
			throw new RuntimeException("The home directory of {$user->name} is a symbolic link.");
		}
		if (!is_dir($home)) {
			if (!mkdir($home, 0700, true) && !is_dir($home)) {
				throw new RuntimeException("Could not create the home directory of {$user->name}.");
			}
			$this->chown($user->name, $group, $home);
		}
	}

	private function chown(string $name, string $group, string $path): void {
		$result = ($this->run)(['/usr/sbin/chown', '-h', self::safe($name) . ':' . $group, $path], null);
		if ($result === null || $result->exitCode !== 0) {
			throw new RuntimeException("Could not set the owner of {$path}.");
		}
	}

	private function writeKeys(OsUser $user, string $group, array &$undo): void {
		$directory = $this->root . $user->home . '/.ssh';
		$file = $directory . '/authorized_keys';
		if (is_link($directory) || is_link($file)) {
			throw new RuntimeException("The .ssh directory of {$user->name} contains a symbolic link.");
		}
		$previous = null;
		if (is_file($file)) {
			$previous = file_get_contents($file);
			if ($previous === false) {
				throw new RuntimeException("Could not read the authorized keys of {$user->name}.");
			}
		}
		$undo[] = function () use ($file, $previous, $user): void {
			if ($previous === null) {
				if (is_file($file) && !unlink($file)) {
					throw new RuntimeException("Could not remove the authorized keys of {$user->name} again.");
				}
			} elseif (file_put_contents($file, $previous) === false) {
				throw new RuntimeException("Could not restore the authorized keys of {$user->name}.");
			}
		};
		if ($user->keys === '') {
			if ($previous !== null && !unlink($file)) {
				throw new RuntimeException("Could not remove the authorized keys of {$user->name}.");
			}
			return;
		}
		if (!is_dir($directory)) {
			if (!mkdir($directory, 0700)) {
				throw new RuntimeException("Could not create the .ssh directory of {$user->name}.");
			}
			$this->chown($user->name, $group, $directory);
		}
		$temporary = $directory . '/.authorized_keys.' . bin2hex(random_bytes(6));
		if (file_put_contents($temporary, $user->keys) === false || !chmod($temporary, 0600)) {
			@unlink($temporary);
			throw new RuntimeException("Could not write the authorized keys of {$user->name}.");
		}
		try {
			$this->chown($user->name, $group, $temporary);
			if (!rename($temporary, $file)) {
				throw new RuntimeException("Could not install the authorized keys of {$user->name}.");
			}
		} catch (Throwable $error) {
			@unlink($temporary);
			throw $error;
		}
	}

	private const string HISTORY_BEGIN = '# BEGIN FreeSense command history';
	private const string HISTORY_END = '# END FreeSense command history';

	/**
	 * "Keep Command History": a marked block in the user's ~/.tcshrc turns on the saved command history of tcsh. Everything else in
	 * the file is kept; switching the option off removes the block, and the file when nothing else is left in it.
	 */
	private function writeHistory(OsUser $user, string $group, array &$undo): void {
		$file = $this->root . $user->home . '/.tcshrc';
		if (is_link($file) || is_link($this->root . $user->home)) {
			throw new RuntimeException("The shell start file of {$user->name} is a symbolic link.");
		}
		$previous = null;
		if (is_file($file)) {
			$previous = file_get_contents($file);
			if ($previous === false) {
				throw new RuntimeException("Could not read the shell start file of {$user->name}.");
			}
		}
		$undo[] = function () use ($file, $previous, $user): void {
			if ($previous === null) {
				if (is_file($file) && !unlink($file)) {
					throw new RuntimeException("Could not remove the shell start file of {$user->name} again.");
				}
			} elseif (file_put_contents($file, $previous) === false) {
				throw new RuntimeException("Could not restore the shell start file of {$user->name}.");
			}
		};
		$quoted = preg_quote(self::HISTORY_BEGIN, '/') . '.*?' . preg_quote(self::HISTORY_END, '/') . "
?";
		$rest = preg_replace('/' . $quoted . '/s', '', $previous ?? '') ?? '';
		if (!$user->keepHistory) {
			if ($previous === null) {
				return;
			}
			if (trim($rest) === '') {
				if (!unlink($file)) {
					throw new RuntimeException("Could not remove the shell start file of {$user->name}.");
				}
			} elseif (file_put_contents($file, $rest) === false) {
				throw new RuntimeException("Could not update the shell start file of {$user->name}.");
			}
			return;
		}
		$block = self::HISTORY_BEGIN . "
if ( $?prompt ) then
	set history = 1000
	set savehist = (1000 merge)
"
			. "	bindkey -k down history-search-forward
	bindkey -k up history-search-backward
endif
" . self::HISTORY_END . "
";
		$text = ($rest === '' || str_ends_with($rest, "
") ? $rest : $rest . "
") . $block;
		$temporary = dirname($file) . '/.tcshrc.' . bin2hex(random_bytes(6));
		if (file_put_contents($temporary, $text) === false || !chmod($temporary, 0644)) {
			@unlink($temporary);
			throw new RuntimeException("Could not write the shell start file of {$user->name}.");
		}
		try {
			$this->chown($user->name, $group, $temporary);
			if (!rename($temporary, $file)) {
				throw new RuntimeException("Could not install the shell start file of {$user->name}.");
			}
		} catch (Throwable $error) {
			@unlink($temporary);
			throw $error;
		}
	}

	private function removeGroup(OsGroup $group, array &$undo): void {
		$record = $this->groupRecord($group->gid);
		if ($record === null) {
			return;
		}
		$undo[] = fn() => $this->restoreGroup($record);
		$this->pw(['groupdel', '-n', self::safe($record['name'])], null, "Could not remove the group {$group->name}.");
	}

	private function writeGroup(OsGroup $group, array &$undo): void {
		$record = $this->groupRecord($group->gid);
		if ($group->remote) {
			if ($record !== null) {
				$undo[] = fn() => $this->restoreGroup($record);
				$this->pw(['groupdel', '-n', self::safe($record['name'])], null, "Could not remove the group {$group->name}.");
			}
			return;
		}
		if ($record !== null && in_array($record['name'], self::SERVICE_ACCOUNTS, true)) {
			throw new RuntimeException("Group ID {$group->gid} belongs to a FreeSense service. Restart the WebUI and try again.");
		}
		$name = self::safe($group->name);
		$members = implode(',', array_map(self::safe(...), $group->members));
		$undo[] = fn() => $record === null ? $this->forgetGroup($name) : $this->restoreGroup($record);
		if ($record === null) {
			$this->pw(['groupadd', '-n', $name, '-g', $group->gid, '-M', $members], null, "Could not create the group {$group->name}.");
		} else {
			$this->pw(['groupmod', '-g', $group->gid, '-l', $name, '-M', $members], null, "Could not change the group {$group->name}.");
		}
	}

	private function forgetGroup(string $name): void {
		$this->pw(['groupdel', '-n', $name]);
	}

	/** @param array{name:string,gid:string,members:string} $record */
	private function restoreGroup(array $record): void {
		$name = self::safe($record['name']);
		if ($this->groupRecord($record['gid']) === null) {
			$this->pw(['groupadd', '-n', $name, '-g', $record['gid'], '-M', $record['members']], null, "Could not restore the group {$name}.");
		} else {
			$this->pw(['groupmod', '-g', $record['gid'], '-l', $name, '-M', $record['members']], null, "Could not restore the group {$name}.");
		}
	}

	private function removeHome(OsUser $user): void {
		if ($user->uid === '0' || $user->home !== '/home/' . $user->name) {
			return;
		}
		$path = $this->root . $user->home;
		$base = realpath($this->root . '/home');
		if (is_link($path) || !is_dir($path) || $base === false || realpath($path) !== $base . '/' . $user->name) {
			return;
		}
		$this->removePath($user->home);
	}

	private function removePath(string $home): void {
		$path = $this->root . $home;
		if (!str_starts_with($home, '/home/') || str_contains($home, '..') || is_link($path)) {
			return;
		}
		$result = ($this->run)(['/bin/rm', '-rf', '--', $path], null);
		if ($result === null || $result->exitCode !== 0) {
			throw new RuntimeException("Could not remove {$home}.");
		}
	}
}
