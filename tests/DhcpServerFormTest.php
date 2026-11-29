<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Dhcp\ScopeSettings;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormError;
use FreeSense\Http\Dhcp\DhcpServerForm;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$expect = static function (bool $matched): void {
	if (!$matched) {
		throw new RuntimeException('Unexpected saved DHCPv4 form state.');
	}
};
$refused = static function (Closure $operation, int $status) use ($expect): void {
	try {
		$operation();
		throw new RuntimeException('An invalid DHCP form save succeeded.');
	} catch (FormError $error) {
		$expect($error->status === $status);
	}
};
$dir = sys_get_temp_dir() . '/freesense-dhcp-form-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$form = new DhcpServerForm();
	$fields = $form->schema();
	$fresh = ScopeSettings::draft($store->document(), 'lan');
	$expect(!$fresh['enabled'] && $fresh['device'] === null && $fresh['routerMode'] === 'auto' && $fresh['dns'] === []);
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces>'
		. '<unbound><enable/></unbound></freesense>');
	$initial = ScopeSettings::draft($store->document(), 'lan');
	$guard = static fn(DOMDocument $doc) => $expect($doc->documentElement->tagName === 'freesense');
	$checks = $form->checks($store->document(), 'lan');
	$data = ['interface' => 'lan', 'enabled' => true, 'revision' => $initial['revision'], 'from' => '192.0.2.10', 'to' => '192.0.2.20',
		'routerMode' => 'explicit', 'gateway' => '192.0.2.1', 'dns' => ['198.51.100.8'], 'defaultLease' => 40, 'maxLease' => 900];
	$expect(FormConditions::errors($checks, $data) === []);
	$expect(isset(FormConditions::errors($checks, array_replace($data, ['enabled' => false]))['from']));
	$expect(isset(FormConditions::errors($checks, array_replace($data, ['to' => '192.0.2.2']))['to']));
	$expect(isset(FormConditions::errors($checks, array_replace($data, ['routerMode' => 'none']))['gateway']));
	$before = $store->read();
	$refused(fn() => $form->execute($store, $data, static fn() => throw new FormError(403, 'forbidden', 'Revoked')), 403);
	$refused(fn() => $form->execute($store, array_replace($data, ['revision' => $fresh['revision']]), $guard), 409);
	foreach ([['from' => '192.0.1.255'], ['to' => '192.0.2.255'], ['gateway' => '192.0.2.15'],
		['dns' => ['192.0.2.10']], ['maxLease' => 30]] as $bad) {
		$refused(fn() => $form->execute($store, array_replace($data, $bad), $guard), 422);
	}
	$expect($store->read() === $before);
	$saved = $form->execute($store, $data, $guard);
	$expect($saved['enabled'] && $saved['cidr'] === '192.0.2.1/24' && $saved['dns'] === $data['dns']
		&& $saved['revision'] !== $initial['revision'] && str_contains($store->read(), '<unbound><enable/></unbound>'));
	$refused(fn() => $form->execute($store, ['interface' => 'lan', 'enabled' => false, 'revision' => $initial['revision']], $guard), 409);
	$disabled = $form->execute($store, ['interface' => 'lan', 'enabled' => false, 'revision' => $saved['revision']], $guard);
	$expect(!$disabled['enabled'] && $disabled['from'] === $data['from'] && $disabled['gateway'] === $data['gateway']
		&& $disabled['defaultLease'] === 40 && $disabled['dns'] === $data['dns']);
	$expect($form->execute($store, array_replace($data, ['revision' => $disabled['revision']]), $guard) === $saved);
	$expect(ApiPermission::Dhcp->permits(['page-services-dhcpserver'], ['services.dhcp:read'])
		&& !ApiPermission::EditDhcp->permits(['page-services-dhcpserver'], ['services.dhcp:read'])
		&& !ApiPermission::EditDhcp->permits(['page-services-dnsresolver'], ['services.dhcp:write']));
} finally {
	foreach (glob($dir . '/*') as $file) {
		unlink($file);
	}
	rmdir($dir);
}
echo "DHCP server form grant, revision, transactional validation, disable and re-enable passed.\n";
