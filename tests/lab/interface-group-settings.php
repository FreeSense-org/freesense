<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceGroups;

require dirname(__DIR__, 2) . '/src/usr/local/FreeSense/autoload.php';
if (!preg_match('/\Afswan_[a-zA-Z0-9]{8}_edge\z/', (string)gethostname())) {
	exit(64);
}
[$program, $verb] = $argv;
$store = new ConfigurationStore('/cfg');
$view = $store->editDocument(static function (DOMDocument $doc) use ($verb): array {
	if ($verb === 'swap-devices') {
		$xpath = new DOMXPath($doc);
		$first = $xpath->query('/freesense/interfaces/opt1/if')->item(0);
		$other = $xpath->query('/freesense/interfaces/opt2/if')->item(0);
		[$first->textContent, $other->textContent] = [$other->textContent, $first->textContent];
		return InterfaceGroups::snapshot($doc);
	}
	$current = InterfaceGroups::snapshot($doc);
	if ($verb === 'create' && !$current['groups']) {
		$current = InterfaceGroups::save($doc, $current['revision'], null, 'Restricted', '', ['opt1']);
		return InterfaceGroups::save($doc, $current['revision'], null, 'Offices', '', ['wan', 'opt1']);
	}
	$group = $current['groups'][1];
	$members = match ($verb) {
		'only-wan' => ['wan'],
		'both', 'rename' => ['wan', 'opt1'],
		'empty' => [],
		default => throw new InvalidArgumentException('Unknown lab operation.')
	};
	return InterfaceGroups::save($doc, $current['revision'], $group['id'],
		$verb === 'rename' ? 'OfficesRenamed' : $group['name'], '', $members);
});
echo json_encode($view['groups'], JSON_THROW_ON_ERROR), "\n";
