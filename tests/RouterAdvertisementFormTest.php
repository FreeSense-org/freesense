<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\ManagementRoute;
use FreeSense\Http\Dhcp\RouterAdvertisementForm;
use FreeSense\Network\RouterAdvertisement\RouterAdvertisement;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function checkRaForm(bool $passed, string $message): void {
	if (!$passed) {
		throw new RuntimeException($message);
	}
}

$save = RouterAdvertisementForm::Save;
$apply = RouterAdvertisementForm::Apply;
checkRaForm(ManagementRoute::resolve($save->path())->permission() === ApiPermission::RouterAdvertisement
	&& ManagementRoute::resolve(RouterAdvertisementForm::PAGE) === ManagementRoute::Shell && $save->permission() !== $apply->permission(),
	'Each advertisement operation must use its own grant.');
$permits = static fn(ApiPermission $p, string $grant, string $scope, bool $readonly = false): bool =>
	$p->permits([$grant], [$scope], $readonly);
foreach ([
	['page-services-router-advertisement','services.ra:read',[true,false,false]],
	['page-services-router-advertisement','services.ra:write',[true,true,false]],
	['api-services-ra-apply-write','services.ra.apply:write',[true,false,true]],
	['page-services-dhcpserver','services.ra:write',[false,false,false]],
] as [$grant,$scope,$expected]) {
	checkRaForm(array_map(static fn($p) => $permits($p, $grant, $scope), [ApiPermission::RouterAdvertisement, $save->permission(),
		$apply->permission()]) === $expected, 'Confused independent read, save and service scopes.');
}
checkRaForm(!$permits($apply->permission(), 'page-services-router-advertisement', 'services.ra.apply:write', true), 'Read-only ceiling failed.');
$directory = sys_get_temp_dir() . '/fs-ra-web-' . bin2hex(random_bytes(8));
mkdir($directory, 0700);
try {
	$store = new ConfigurationStore($directory);
	$store->initialize();
	$defaults = RouterAdvertisement::snapshot($store->document());
	$values = array_intersect_key($defaults, $save->schema()['fields']);
	$auth = static function (DOMDocument $doc): void {};
	$denied = static function (): never { throw new FormError(403, 'forbidden', 'Access changed.'); };
	try {
		$save->execute($store, $values, $denied);
		throw new LogicException('Revoked draft access reached the configuration.');
	} catch (FormError $error) {
		checkRaForm($error->status === 403 && $store->read() === ConfigurationStore::INITIAL_XML, 'Save failed to preserve revoked authorization.');
	}
	try {
		$save->execute($store, array_replace($values, ['mode'=>'unmanaged']), $auth);
		throw new LogicException('An unassigned LAN was offered for advertisements.');
	} catch (FormError $error) {
		checkRaForm($error->status === 422 && isset($error->fields['mode']), 'Missing prerequisite was not attributed to Router Mode.');
	}
	$next = $save->execute($store, array_replace($values, ['priority'=>'high']), $auth);
	checkRaForm($next['priority'] === 'high' && $next['revision'] !== $values['revision'], 'Disabled settings were not saved.');
	try {
		$save->execute($store, $values, $auth);
		throw new LogicException('Stale draft accepted.');
	} catch (FormError $error) {
		checkRaForm($error->status === 409 && RouterAdvertisement::snapshot($store->document()) === $next, 'Stale write mutated the configuration.');
	}
} finally {
	foreach (glob("$directory/*") as $file) {
		unlink($file);
	}
	rmdir($directory);
}
echo "Router Advertisement page grants, separate activation, locked authorization, saved settings and field errors passed.\n";
