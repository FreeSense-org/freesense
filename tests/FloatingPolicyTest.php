<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\RuleListJson;
use FreeSense\Firewall\Activation\StoredPolicy;
use FreeSense\Network\Interfaces\InterfaceGroups;
require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$dir = sys_get_temp_dir() . '/fs-floating-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
try {
	$store = new ConfigurationStore($dir);
	$store->initialize();
	$store->save('<freesense format="2.0"><interfaces><lan><enable/><if>em0</if></lan>'
		. '<wan><enable/><if>em1</if></wan></interfaces></freesense>');
	$doc = $store->document();
	$groups = InterfaceGroups::save($doc, InterfaceGroups::snapshot($doc)['revision'], null, 'Office', '', ['wan']);
	$store->save($doc->saveXML());
	$id = $groups['groups'][0]['id'];
	$draft = new StoredPolicy($store);
	$rows = [];
	foreach (['reject', 'match', 'pass', 'block'] as $action) {
		foreach (['in', 'out', 'any'] as $direction) {
			foreach ([false, true] as $quick) {
				$rows[] = ['enabled' => $quick, 'action' => $action, 'source' => 'any', 'destination' => 'any',
					'traffic' => 'floating', 'direction' => $direction, 'quick' => $quick,
					'interfaces' => $quick ? [] : ['wan', 'group:' . $id]];
			}
		}
	}
	$saved = $draft->replace($draft->read()['revision'], RuleListJson::decode(json_encode($rows, JSON_THROW_ON_ERROR)));
	if ($draft->read() !== $saved || count($saved['rules']) !== 24) {
		throw new RuntimeException('Floating policy did not round trip.');
	}
	foreach ($saved['rules'] as $i => $row) {
		unset($row['id']);
		if ($rows[$i] !== $row) throw new RuntimeException('Floating fields changed during storage.');
	}
	try {
		InterfaceGroups::remove($store->document(), $groups['revision'], $id);
		throw new RuntimeException('A disabled floating rule lost its group.');
	} catch (DomainException) {}
	$bytes = $store->read();
	foreach ([['interface' => 'lan'], ['traffic' => 'transit'], ['interfaces' => ['opt9']],
		['interfaces' => ['group:' . str_repeat('e', 32)]], ['quick' => 1], ['interfaces' => 'lan,wan']] as $invalid) {
		try {
			$draft->replace($saved['revision'], [array_replace($rows[0], $invalid)]);
			throw new RuntimeException('Malformed rule was accepted.');
		} catch (InvalidArgumentException) {
			if ($store->read() !== $bytes) throw new RuntimeException('Rejected write changed XML.');
		}
	}
	echo "24 floating policy records round-tripped JSON and XML. Disabled references and failed writes retained.\n";
} finally {
	foreach (glob($dir . '/*') as $file) unlink($file);
	rmdir($dir);
}
