<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
require dirname(__DIR__,2).'/src/usr/local/FreeSense/autoload.php';
if (PHP_OS !== 'FreeBSD' || $argc !== 3 || !preg_match('/\Afspt_([A-Za-z0-9]{8})_router\z/',gethostname(),$id)
	|| $argv[1] !== '/tmp/freesense-pf.'.$id[1]) exit(64);
$hosts = match($argv[2]) {
	'initial'=>['remote'=>'203.0.113.2','local'=>'192.0.2.2','upstream'=>'198.51.100.2'],
	'collision'=>['remote'=>'203.0.113.34','local'=>'192.0.2.3','upstream'=>'198.51.100.3'],
	'updated'=>['remote'=>'203.0.113.35','local'=>'192.0.2.3','upstream'=>'198.51.100.3'],
	default=>exit(64),
};
(new ConfigurationStore($argv[1]))->editDocument(static function(DOMDocument $doc) use ($hosts): void {
	$old=(new DOMXPath($doc))->query('/freesense/unbound')->item(0);
	if ($old) $doc->documentElement->removeChild($old);
	$u=$doc->documentElement->appendChild($doc->createElement('unbound'));
	$u->appendChild($doc->createElement('enable'));
	$u->appendChild($doc->createElement('active_interface','lo0'));
	foreach ($hosts as $host=>$ip) {
		$h=$u->appendChild($doc->createElement('hosts'));
		foreach (['host'=>$host,'domain'=>'nat.test','ip'=>$ip] as $field=>$text) $h->appendChild($doc->createElement($field,$text));
	}
});
