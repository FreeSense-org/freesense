<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationDocument;

require __DIR__ . '/../src/usr/local/FreeSense/autoload.php';

function checkLocal(bool $condition, string $failure): void {
	if (!$condition) {
		throw new RuntimeException($failure);
	}
}

$secret = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$key = 'Bearer fsk_012345abcdef_' . $secret;
$hash = hash('sha256', $secret);
$doc = static fn(string $user, string $groups, string $token = ''): DOMDocument => ConfigurationDocument::parse(
	'<freesense format="2.0"><system><user><name>reader</name>' . $user . '</user>' . $groups
	. '</system><restapi><apitoken><id>012345abcdef</id><username>reader</username><hash>' . $hash
	. '</hash>' . $token . '</apitoken></restapi></freesense>');
$resolve = static fn(string $user, string $groups, string $token = ''): ?ApiIdentity =>
	ApiIdentity::authenticate($doc($user, $groups, $token), $key, time());
$uid = '<uid>2001</uid>';
$gate = '<priv>page-system-restapi-keys</priv>';
$status = '<priv>api-status-read</priv>';
$rules = '<priv>api-firewall-rules-write</priv>';
$package = '<priv>api-packages-tftp-write</priv>';
$readonly = '<priv>user-config-readonly</priv>';
$membership = '<member>2001</member>';
$group = static fn(string $name, string $scope, string $fields): string =>
	"<group><name>$name</name><scope>$scope</scope>$fields</group>";
$ops = $group('operators', 'local', $membership . $gate . $rules . $package);
$full = $resolve($uid, $ops);
checkLocal($full?->allows(ApiPermission::EditRules) && $full->allows(ApiPermission::FirewallRules)
	&& $full->allowsPackage('packages.tftp', 'page-services-tftpd', true)
	&& !$full->allows(ApiPermission::Interfaces), 'Local group exact read/write permissions.');
$limited = $resolve($uid, $ops, '<scopes>firewall.rules:read, packages.tftp:read</scopes>');
checkLocal($limited->allows(ApiPermission::FirewallRules) && !$limited->allows(ApiPermission::EditRules)
	&& $limited->allowsPackage('packages.tftp', 'page-services-tftpd', false)
	&& !$limited->allowsPackage('packages.tftp', 'page-services-tftpd', true), 'Token scope widened by group.');
foreach ([[$uid . $readonly, $ops, ''], [$uid, $ops, '<readonly/>'],
	[$uid, $ops . $group('limits', 'system', $membership . $readonly), '']] as [$owner, $groups, $token]) {
	$limited = $resolve($owner, $groups, $token);
	checkLocal($limited->allows(ApiPermission::FirewallRules) && !$limited->allows(ApiPermission::EditRules)
		&& !$limited->allowsPackage('packages.tftp', 'page-services-tftpd', true), 'Readonly ceiling bypassed.');
}
$all = $group('all', 'system', '<gid>1998</gid>' . $gate);
checkLocal($resolve($uid . $status, $all)->allows(ApiPermission::Interfaces), 'Built-in all group missing.');
checkLocal($resolve($uid, $all . $group('others', 'local', '<gid>1998</gid>')) === null, 'Ambiguous all-group ID accepted.');
foreach ([$group('all', 'local', $gate), $group('all', 'system', '<gid>2004</gid>' . $gate),
	$group('outsiders', 'remote', $membership . $gate), $group('unknown', 'unknown', $membership . $gate),
	$group('others', 'local', '<member>reader</member>' . $gate), $group('others', 'local', '<member>02001</member>' . $gate),
	$group('others', 'local', '<member>2002</member>' . $gate)] as $unrelated) {
	checkLocal(!$resolve($uid . $status, $unrelated)->mayUseApi(), 'Unexpected group or membership admitted.');
}
checkLocal($resolve($gate . $status, $ops, '<scopes>status:read</scopes>')->allows(ApiPermission::Interfaces)
	&& !$resolve($gate, $ops)->allows(ApiPermission::EditRules)
	&& !$resolve('', $all)->mayUseApi(), 'Owner without UID did not retain direct-only behavior.');
checkLocal($resolve('<priv><![CDATA[page-system-restapi-keys]]></priv>' . $status, '',
	'<scopes><![CDATA[status:read]]></scopes>')->allows(ApiPermission::Interfaces), 'Existing direct-only CDATA scalar was lost.');
foreach (['<uid/>', '<uid>02001</uid>', $uid . '<uid>2002</uid>', '<uid>4294967295</uid>',
	'<uid><nested>2001</nested></uid>', $uid . '<scope>remote</scope>', $uid . '<disabled/>', '<expires>invalid</expires>'] as $bad) {
	checkLocal($resolve($bad . $gate, $ops) === null, 'Malformed or disabled local owner accepted.');
}
foreach ([$ops . $group('operators', 'local', '<member>2002</member>'),
	$ops . '<user><name>other</name><uid>2001</uid></user>', $ops . '<user><name>other</name><uid>02001</uid></user>',
	$ops . '<user><name>reader</name><uid>2002</uid></user>',
	$group('operators', 'local', '<member><nested>2001</nested></member>' . $gate)] as $ambiguous) {
	checkLocal($resolve($uid, $ambiguous) === null, 'Ambiguous authority accepted.');
}
foreach (['<id>012345abcdef</id>', '<scopes/><scopes>status:read</scopes>', '<username>reader</username>'] as $field) {
	checkLocal($resolve($uid, $ops, $field) === null, 'Ambiguous token field accepted.');
}
checkLocal(!$resolve('<uid>0</uid>', '')->mayUseApi() && !$resolve($uid . '<priv>page-all</priv>', '')->mayUseApi(),
	'An implicit administrative wildcard was granted.');
$admin = $resolve($uid . $readonly, $group('admins', 'system', $membership . $gate . $rules));
checkLocal($admin->allows(ApiPermission::FirewallRules) && !$admin->allows(ApiPermission::EditRules), 'Admin name removed readonly.');
$binding = $full->credentialBinding();
checkLocal(ApiIdentity::resume($doc('<uid>2002</uid>', $ops), $binding, time()) === null,
	'Live ticket passed to a changed local UID.');
checkLocal(!ApiIdentity::resume($doc($uid, ''), $binding, time())->mayUseApi(), 'Live binding preserved removed group.');
// Administrator override: only a system-scope UID 0 user or a member of the unique system admins group carrying page-all.
$adminsGroup = static fn(string $body = '<member>2001</member><priv>page-all</priv>', string $scope = 'system', string $gid = '1999'): string =>
	'<group><name>admins</name><scope>' . $scope . '</scope><gid>' . $gid . '</gid>' . $body . '</group>';
checkLocal($resolve('<scope>system</scope><uid>0</uid>', '')->mayUseApi(), 'The system administrator user was refused.');
checkLocal($resolve($uid, $adminsGroup())->mayUseApi() && $resolve($uid, $adminsGroup())->allows(ApiPermission::FirewallRules),
	'A member of the system admins group with page-all was refused.');
foreach ([$adminsGroup('<member>2001</member>'), $adminsGroup('<member>2002</member><priv>page-all</priv>'), $adminsGroup(scope: 'local'),
	$adminsGroup(scope: 'remote'), $adminsGroup(gid: '2000'), $adminsGroup() . $adminsGroup()] as $notAdmin) {
	$identity = $resolve($uid, $notAdmin);
	checkLocal($identity === null || !$identity->mayUseApi(), 'An unqualified admins group granted the administrator override.');
}
checkLocal(!$resolve('<scope>user</scope><uid>0</uid>', '')->mayUseApi() && !$resolve($uid . '<priv>fs-administrator</priv>', '')->mayUseApi(),
	'A configured administrator marker or a non-system UID 0 user was honoured.');
$readonlyAdmin = $resolve($uid . $readonly, $adminsGroup());
checkLocal($readonlyAdmin->allows(ApiPermission::FirewallRules) && !$readonlyAdmin->allows(ApiPermission::EditRules),
	'The administrator override removed the read-only restriction.');

echo "Direct and local group grants, UID binding, scoped keys and read-only ceilings passed.\n";
