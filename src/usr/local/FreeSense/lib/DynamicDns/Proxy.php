<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

use DOMDocument;
use DOMXPath;

/** The proxy of System > Advanced > Miscellaneous, offered to Dynamic DNS and Check IP requests. */
final class Proxy {
	/** @return ?array{url:string,port:?int,user:string,password:string} */
	public static function configured(DOMDocument $document): ?array {
		$path = new DOMXPath($document);
		$text = static fn(string $name): string => trim($path->evaluate("string(/freesense/system/$name)"));
		$url = $text('proxyurl');
		if ($url === '') return null;
		$port = (int)$text('proxyport');
		return ['url' => $url, 'port' => $port > 0 && $port < 65536 ? $port : null, 'user' => $text('proxyuser'), 'password' => $text('proxypass')];
	}
}
