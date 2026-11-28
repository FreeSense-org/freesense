<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\Servers\AuthServer;
use FreeSense\Auth\Servers\ShellAuthPlan;
use FreeSense\Auth\Servers\ShellAuthService;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\System\ProgramAvailability;
use FreeSense\System\Ssh\SshGuardService;

/* P2 owners (planning/p2-programs.md): LDAP shell login through pam_ldap/nss_ldap/pam_mkhomedir, the login protection state. */
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function p2Check(bool $ok, string $message): void {
	if (!$ok) throw new RuntimeException($message);
}

$all = new ProgramAvailability(static fn(): bool => true);
$none = new ProgramAvailability(static fn(): bool => false);
$caPem = "-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n";
$doc = ConfigurationDocument::parse('<freesense format="2.0"><ca><refid>ca1</refid><descr>Lab CA</descr><crt>' . base64_encode($caPem) . '</crt></ca></freesense>');
$ldap = static fn(array $extra = []): AuthServer => new AuthServer($extra + ['refid' => 'r1', 'name' => 'Corp LDAP', 'type' => 'ldap', 'host' => 'ldap.example.net',
	'ldap_port' => '636', 'ldap_urltype' => 'SSL/TLS Encrypted', 'ldap_protver' => '3', 'ldap_scope' => 'subtree', 'ldap_basedn' => 'dc=example,dc=net',
	'ldap_binddn' => 'cn=bind,dc=example,dc=net', 'ldap_bindpw' => 'synthetic-bind', 'ldap_attr_user' => 'uid', 'ldap_attr_member' => 'memberUid',
	'ldap_pam_groupdn' => 'cn=admins,dc=example,dc=net', 'ldap_timeout' => '10', 'ldap_caref' => 'ca1']);

// The plan follows the pinned set_pam_auth(): ldap.conf, CA chain, PAM stacks with pam_ldap and pam_mkhomedir, nsswitch with ldap.
$plan = ShellAuthPlan::forDocument($doc, true, $ldap(), $all);
$files = $plan->files();
p2Check($plan->ldap() && !$plan->radius(), 'An LDAP server with a group DN and the modules gives an LDAP plan.');
$conf = $files[ShellAuthPlan::LDAP_CONF]['content'];
foreach (["bind_policy soft\nbind_timelimit 10\nuri ldaps://ldap.example.net/\nport 636\nssl on\ntls_cacertfile /var/etc/pam_ldap_ca.crt\ntls_checkpeer yes\n",
	"ldap_version 3\ntimelimit 10\nbase dc=example,dc=net\nscope sub\nbinddn cn=bind,dc=example,dc=net\nbindpw synthetic-bind\n",
	"pam_login_attribute uid\npam_member_attribute memberUid\npam_groupdn cn=admins,dc=example,dc=net\n"] as $line) {
	p2Check(str_contains($conf, $line), 'pam_ldap.conf lacks ' . json_encode($line));
}
p2Check($files[ShellAuthPlan::LDAP_CONF]['mode'] === 0600 && $files[ShellAuthPlan::NSS_LDAP_CONF] === $files[ShellAuthPlan::LDAP_CONF]
	&& str_contains($files[ShellAuthPlan::LDAP_CA]['content'], $caPem), 'Private ldap.conf for PAM and NSS, and the CA chain.');
p2Check(str_contains($files[ShellAuthPlan::PAM_SSHD]['content'], "auth\t\tsufficient\t/usr/local/lib/pam_ldap.so\tconfig=/var/etc/pam_ldap.conf\n")
	&& str_contains($files[ShellAuthPlan::PAM_SSHD]['content'], "session\t\trequired\t/usr/local/lib/pam_mkhomedir.so\tumask=0077 skel=/etc/skel/ silent\n")
	&& str_contains($files[ShellAuthPlan::PAM_SYSTEM]['content'], 'ignore_authinfo_unavail ignore_unknown_user')
	&& str_contains($files[ShellAuthPlan::NSSWITCH]['content'], "group: files ldap\n") && str_contains($files[ShellAuthPlan::NSSWITCH]['content'], "passwd: files ldap\n"),
	'PAM stacks and nsswitch as in 1.2.');
$tcp = ShellAuthPlan::forDocument($doc, true, $ldap(['ldap_urltype' => 'Standard TCP', 'ldap_port' => '389', 'ldap_caref' => 'global']), $all)->files();
p2Check(!str_contains($tcp[ShellAuthPlan::LDAP_CONF]['content'], 'tls_') && !isset($tcp[ShellAuthPlan::LDAP_CA]), 'Plain LDAP has no TLS lines.');
$global = ShellAuthPlan::forDocument($doc, true, $ldap(['ldap_urltype' => 'STARTTLS Encrypted', 'ldap_caref' => 'global']), $all)->files();
p2Check(str_contains($global[ShellAuthPlan::LDAP_CONF]['content'], "ssl start_tls\ntls_cacertfile /etc/ssl/cert.pem\n"), 'STARTTLS with the global bundle.');
// Without the modules or the group DN, LDAP shell login falls back to the local stacks (the save itself refuses it).
foreach ([ShellAuthPlan::forDocument($doc, true, $ldap(), $none), ShellAuthPlan::forDocument($doc, true, $ldap(['ldap_pam_groupdn' => '']), $all)] as $fallback) {
	p2Check(!$fallback->ldap() && !isset($fallback->files()[ShellAuthPlan::LDAP_CONF]) && !str_contains($fallback->files()[ShellAuthPlan::PAM_SSHD]['content'], 'ldap'),
		'No modules or no group DN: local stacks.');
}
try {
	ShellAuthPlan::forDocument($doc, true, $ldap(['ldap_basedn' => "dc=x\nrootbinddn cn=evil"]), $all)->files();
	p2Check(false, 'A line break in an LDAP field must be refused.');
} catch (InvalidArgumentException) {
}

// The service writes and later removes the LDAP files it owns.
$root = sys_get_temp_dir() . '/p2-shell-' . bin2hex(random_bytes(6));
mkdir($root, 0700);
$service = new ShellAuthService($root);
$written = $service->apply($plan);
p2Check(in_array(ShellAuthPlan::LDAP_CONF, $written, true) && in_array(ShellAuthPlan::NSSWITCH, $written, true)
	&& (PHP_OS_FAMILY === 'Windows' || (fileperms($root . ShellAuthPlan::LDAP_CONF) & 0777) === 0600), 'LDAP files written, private.');
$service->apply(new ShellAuthPlan(false, null));
p2Check(!is_file($root . ShellAuthPlan::LDAP_CONF) && !is_file($root . ShellAuthPlan::NSS_LDAP_CONF) && !is_file($root . ShellAuthPlan::LDAP_CA)
	&& !str_contains((string)file_get_contents($root . ShellAuthPlan::NSSWITCH), 'ldap'), 'Turning the option off removes the LDAP files and restores nsswitch.');
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
	$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
}
rmdir($root);

// Login protection: missing package, then installed but not enforced (firewall table not owned yet).
$state = SshGuardService::enforcement($none);
p2Check($state['state'] === 'not-installed' && $state['missingPrograms'][0]['package'] === 'security/sshguard'
	&& str_starts_with($state['message'], ProgramAvailability::NOTICE), 'Missing sshguard is named.');
$state = SshGuardService::enforcement($all, static fn(): bool => false);
p2Check($state['state'] === 'not-running' && str_contains($state['message'], 'not running'), 'Installed but stopped sshguard is reported.');
p2Check(SshGuardService::enforcement($all, static fn(): bool => true)['state'] === 'enforced', 'A running sshguard enforces.');
// The guard reads the auth log, starts when installed, and a failed start (no policy table yet) is reported, not fatal.
$guardRoot = sys_get_temp_dir() . '/p2-guard-' . bin2hex(random_bytes(6));
mkdir($guardRoot . '/usr/local/etc', 0700, true);
$calls = [];
$runner = static function (array $argv) use (&$calls): FreeSense\System\CommandOutput {
	$calls[] = implode(' ', array_slice($argv, 1));
	return new FreeSense\System\CommandOutput($argv[2] === 'onestart' ? 1 : 1, '');
};
$step = (new SshGuardService($runner, $guardRoot, installed: static fn(): bool => true))->apply(new FreeSense\System\Ssh\SshGuardSettings());
p2Check($step->ok && str_contains($step->detail, 'starts once the firewall policy') && $calls === ['sshguard onestatus', 'sshguard onestart']
	&& str_contains((string)file_get_contents($guardRoot . SshGuardService::CONFIG), "FILES=\"/var/log/auth.log\"
")
	&& str_contains((string)file_get_contents($guardRoot . SshGuardService::RC_FILE), 'sshguard_enable="YES"'),
		'sshguard start: ' . json_encode([$calls, $step->record(), @file_get_contents($guardRoot . SshGuardService::RC_FILE)]));
foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($guardRoot, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST) as $item) {
	$item->isDir() ? rmdir($item->getPathname()) : unlink($item->getPathname());
}
rmdir($guardRoot);
// S.M.A.R.T.: a virtual disk says it has no SMART capability; the page then says so instead of showing unknown health.
$virtual = FreeSense\System\SmartReport::summarize("Device Model:     VMware Virtual disk\nSMART support is: Unavailable - device lacks SMART capability.\n");
$real =
	FreeSense\System\SmartReport::summarize(
	"SMART support is: Available - device has SMART capability.\nSMART support is: Enabled\nSMART overall-health self-assessment test result: PASSED\n");
p2Check($virtual['support'] === 'unavailable' && $real['support'] === 'available' && $real['health'] === 'passed', 'SMART support detection.');
echo "P2ProgramsTest OK\n";
