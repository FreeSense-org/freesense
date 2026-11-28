<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Aliases\AliasResolutionInterval;
require dirname(__DIR__, 2).'/src/usr/local/FreeSense/autoload.php';
if (PHP_OS !== 'FreeBSD' || $argc !== 3 || !in_array($argv[2], ['update','slow'], true)
	|| !preg_match('/\Afspt_([A-Za-z0-9]{8})_router\z/', gethostname(),$host)
	|| $argv[1] !== '/tmp/freesense-pf.'.$host[1]) exit(64);
(new ConfigurationStore($argv[1]))->editDocument(static function (DOMDocument $doc) use ($argv): void {
	if ($argv[2] === 'slow') {
		AliasResolutionInterval::save($doc, AliasResolutionInterval::snapshot($doc)['revision'], 86400);
		return;
	}
	$ip = (new DOMXPath($doc))->query('/freesense/unbound/hosts/ip')->item(0);
	if ($ip?->textContent !== '192.0.2.2,2001:db8:1::2') throw new RuntimeException('Unexpected DNS fixture.');
	$ip->textContent = '192.0.2.3,2001:db8:1::3';
	AliasResolutionInterval::save($doc, AliasResolutionInterval::snapshot($doc)['revision'], 1);
});
