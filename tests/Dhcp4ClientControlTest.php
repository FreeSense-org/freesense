<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\Interfaces\Dhcp4ClientForm;
use FreeSense\Network\Interfaces\Dhcp4ClientConfig;
use FreeSense\Network\Interfaces\Dhcp4ClientControl;
use FreeSense\System\CommandOutput;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';
require_once __DIR__ . '/IfconfigFixture.php';

function d4(bool $ok, string $reason): void { if (!$ok) throw new RuntimeException($reason); }

$dir = sys_get_temp_dir() . '/freesense-dhcp4-control-' . bin2hex(random_bytes(6));
mkdir($dir, 0700);
try {
	$xml = '<freesense format="2.0"><interfaces>'
		. '<lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan>'
		. '<wan><enable/><if>em1</if><ipaddr>dhcp</ipaddr><upstream4>dhcp</upstream4></wan>'
		. '<opt1><enable/><if>em2</if><ipaddr>dhcp</ipaddr><dhcphostname>edge</dhcphostname></opt1></interfaces></freesense>';
	$doc = ConfigurationDocument::parse($xml);
	$collector = IfconfigFixture::collector("em1: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tether 02:00:00:00:00:01\n\tinet 198.51.100.7/24\n\tinet 198.51.100.88/32\n"
		. "em2: flags=8843<UP,BROADCAST,RUNNING> mtu 1500\n\tether 02:00:00:00:00:02\n\tinet 203.0.113.9/24\n");
	$calls = [];
	$running = true;
	$command = static function (array $argv) use (&$calls, &$running): CommandOutput {
		$calls[] = implode(' ', $argv);
		return new CommandOutput($argv[1] === 'dhclient' && ($argv[2] ?? '') === 'onestatus' && !$running ? 1 : 0, '');
	};
	$control = new Dhcp4ClientControl($collector, $command, new Dhcp4ClientConfig($dir), $dir);

	// Renew restarts the client of that interface only, with the saved client settings.
	$message = $control->renew($doc, 'opt1');
	d4(str_contains($message, 'OPT1'), $message);
	d4($calls === ['/usr/sbin/service dhclient onestatus em2', '/usr/sbin/service dhclient onestop em2',
		'/usr/bin/install -d -o root -g wheel -m 0755 /var/run/dhclient', '/sbin/ifconfig em2 up',
		'/sbin/dhclient -b -c ' . $dir . '/dhclient_opt1.conf em2'], 'Renew commands: ' . implode(' | ', $calls));
	d4(is_file($dir . '/dhclient_opt1.conf'), 'The saved client settings are written for the restart.');

	// A client that is not running is just started.
	$calls = [];
	$running = false;
	$control->renew($doc, 'wan');
	d4(!in_array('/usr/sbin/service dhclient onestop em1', $calls, true) && end($calls) === '/sbin/dhclient -b em1', 'Renew without a running client: ' . implode(' | ', $calls));

	// Release stops the client and takes the leased addresses off.
	$calls = [];
	$running = true;
	file_put_contents("$dir/dhclient.leases.em1", "lease {\n  interface \"em1\";\n  fixed-address 198.51.100.7;\n}\n");
	$message = $control->release($doc, 'wan');
	d4($calls === ['/usr/sbin/service dhclient onestatus em1', '/usr/sbin/service dhclient onestop em1', '/sbin/ifconfig em1 inet 198.51.100.7 -alias'], 'Release commands: ' . implode(' | ', $calls));
	d4(str_contains($message, 'Renew'), $message);

	$calls = [];
	$control->followDefaultGateway($doc);
	d4(end($calls) === '/sbin/dhclient -b em1', 'A running automatic WAN restarts with its current route ownership.');
	$selected = ConfigurationDocument::parse(str_replace('</freesense>', '<gateways><defaultgw4>OPT</defaultgw4></gateways></freesense>', $xml));
	$control->followDefaultGateway($selected);
	d4(end($calls) === '/sbin/dhclient -b -c ' . $dir . '/dhclient_wan.conf em1'
		&& str_contains(file_get_contents($dir . '/dhclient_wan.conf'), 'freesense-dhclient-script'), 'The running WAN reloads the route-suppressing script.');
	$running = false;
	$calls = [];
	$control->followDefaultGateway($doc);
	d4($calls === ['/usr/sbin/service dhclient onestatus em1'], 'Changing the selected default keeps a released WAN stopped.');
	$running = true;
	// Only an interface that uses DHCP.
	try {
		$control->renew($doc, 'lan');
		throw new RuntimeException('A static interface must be refused.');
	} catch (InvalidArgumentException) {
	}

	// The form: the grant, the interface check and the platform guard.
	$store = new ConfigurationStore($dir);
	$store->save($xml);
	$deny = static function (): never { throw new FormError(403, 'forbidden', 'Denied.'); };
	$allow = static fn(DOMDocument $d) => true;
	foreach ([Dhcp4ClientForm::Renew, Dhcp4ClientForm::Release] as $form) {
		d4($form->schema()['fields']['role']['format'] === 'assignedRole' && $form->schema()['maxRequestBytes'] > 0, "{$form->value} descriptor.");
		foreach ([[$deny, 'wan', 403], [$allow, 'lan', 422]] as [$authorize, $role, $status]) {
			try {
				$form->execute($store, ['role' => $role], $authorize, $control);
				throw new RuntimeException('Expected a refusal.');
			} catch (FormError $error) {
				d4($error->status === $status, "{$form->value} $role gave {$error->status}.");
			}
		}
	}
	d4(Dhcp4ClientForm::Renew->path() === '/api/v1/interfaces/dhcp4/renew' && Dhcp4ClientForm::Release->path() === '/api/v1/interfaces/dhcp4/release', 'Paths.');
	$calls = [];
	d4(str_contains(Dhcp4ClientForm::Renew->execute($store, ['role' => 'opt1'], $allow, $control)['message'], 'again'), 'The form renews.');
} finally {
	foreach (glob($dir . '/*') ?: [] as $file) {
		is_file($file) && unlink($file);
	}
	@rmdir($dir);
}
