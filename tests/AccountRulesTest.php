<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Auth\Accounts\{AccountExpiry, AccountNameRules, PasswordPolicy, PrivilegeHolder};

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$checks = 0;
function verify(bool $result, string $message): void {
	global $checks;
	$checks++;
	if (!$result) {
		throw new RuntimeException($message);
	}
}

$names = new AccountNameRules();
foreach (['admin', 'a', 'user.name', 'user_name-1', str_repeat('a', 32)] as $ok) {
	verify($names->userNameError($ok) === null, "User name $ok was refused.");
}
foreach (['', str_repeat('a', 33), 'bad name', 'bad/name', 'bad:name', "bad\nname", 'caf' . "\u{e9}", '-rf', 'a$'] as $bad) {
	verify($names->userNameError($bad) !== null, 'User name was accepted: ' . json_encode($bad));
}
verify($names->groupNameError('admins', 'system') === null && $names->groupNameError('ops-1', 'local') === null, 'Local group names changed.');
verify($names->groupNameError(str_repeat('g', 16), 'local') === null && $names->groupNameError(str_repeat('g', 17), 'local') !== null, 'Local group length limit changed.');
verify($names->groupNameError('Remote Admins', 'remote') === null && $names->groupNameError('Remote Admins', 'local') !== null,
	'Remote groups may contain spaces; local groups may not.');
verify($names->groupNameError('bad/name', 'remote') !== null && $names->groupNameError(str_repeat('r', 65), 'remote') !== null, 'Remote group rules changed.');
verify($names->groupNameError('x', 'other') !== null && $names->groupNameError('', 'local') !== null
	&& $names->groupNameError('-x', 'local') !== null, 'Group scope or empty name accepted.');

$policy = new PasswordPolicy();
verify($policy->errors('admin', 'correct horse') === [], 'A good password was refused.');
verify($policy->errors('admin', 'adminadmin') === [], 'A password that merely contains the name was refused.');
verify($policy->errors('administrator', 'administrator') !== [], 'A password equal to the name was accepted.');
verify($policy->errors('admin', 'short') !== [], 'A short password was accepted.');
verify($policy->errors('admin', str_repeat('p', 72)) === [] && $policy->errors('admin', str_repeat('p', 73)) !== [], 'The bcrypt length limit changed.');
verify($policy->errors('admin', str_repeat("\u{e9}", 40)) !== [], 'A password over 72 bytes (40 two-byte characters) was accepted.');
verify($policy->errors('admin', "pass\0word1") !== [], 'A password with NUL was accepted.');
verify($policy->errors('admin', "caf\xe9 and more") !== [], 'A password with invalid UTF-8 was accepted.');
verify($policy->errors('admin', str_repeat("\u{e9}", 8)) === [], 'Eight two-byte characters (16 bytes) were refused.');
verify((new PasswordPolicy(1))->errors('admin', 'x') === [], 'A configured minimum was ignored.');

$expiry = new AccountExpiry();
verify($expiry->normalize('') === '' && $expiry->normalize('  ') === '', 'An empty expiry changed.');
verify($expiry->normalize('01/31/2027') === '01/31/2027' && $expiry->normalize('2027-01-31') === '01/31/2027', 'Date formats changed.');
foreach (['02/30/2027', '13/01/2027', '2027-02-30', 'tomorrow', '+1 day', '1/1/27', '01/31/2027 10:00', '2027-1-1x'] as $bad) {
	$refused = false;
	try {
		$expiry->normalize($bad);
	} catch (InvalidArgumentException) {
		$refused = true;
	}
	verify($refused, 'An invalid expiry was accepted: ' . $bad);
}
$now = gmmktime(12, 0, 0, 6, 15, 2027);
verify(!$expiry->expired('', $now) && !$expiry->expired('06/16/2027', $now) && $expiry->expired('06/15/2027', $now)
	&& $expiry->expired('06/14/2027', $now), 'Expiry comparison changed.');
verify($expiry->expired('garbage', $now), 'A stored invalid expiry must count as expired.');

$admin = new PrivilegeHolder('root', '0', []);
$page = new PrivilegeHolder('ops', '2000', ['page-system-restapi-keys', 'page-firewall']);
$wild = new PrivilegeHolder('wild', '2001', ['page-all']);
verify($admin->superuser() && $wild->superuser() && !$page->superuser(), 'Superuser rule changed.');
verify($admin->missing(['x']) === [] && $wild->missing(['x']) === [], 'A superuser was refused a privilege.');
verify($page->missing(['page-firewall', 'page-dhcp', 'page-dhcp', '']) === ['page-dhcp'], 'Missing privileges are wrong.');
verify($page->missing([]) === [] && (new PrivilegeHolder('x', null, []))->missing(['a', 'b']) === ['a', 'b'], 'Empty or UID-less holder rules changed.');

echo "AccountRulesTest passed ($checks checks)\n";
