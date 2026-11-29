<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\DynamicDns;

/** Removes credentials, in the forms a request or an answer may repeat them, from every line that is logged or kept. */
final readonly class SecretMask {
	/** @var list<string> */
	private array $secrets;

	/** @param list<string> $secrets */
	public function __construct(array $secrets) {
		$forms = [];
		foreach ($secrets as $secret) {
			if (strlen($secret) < 3 || strtolower($secret) === 'none') continue;
			array_push($forms, $secret, rawurlencode($secret), urlencode($secret), base64_encode($secret),
				substr((string)json_encode($secret), 1, -1));
		}
		$forms = array_values(array_unique(array_filter($forms)));
		usort($forms, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));
		$this->secrets = $forms;
	}

	public function clean(string $text, int $limit = 800): string {
		$text = str_replace($this->secrets, '********', $text);
		// Credentials a service repeats inside an address or header that is not one of the saved values.
		$text = (string)preg_replace(['~(https?://)[^/\s@]+@~i', '~(?<![a-z])((?:password|passwordfld|token|apikey|secretapikey|key|pass|secret|p)=)[^&\s"\']+~i',
			'~(authorization:\s*)[^\r\n]+~i'], ['$1********@', '$1********', '$1********'], $text);
		$text = trim((string)preg_replace('/[\x00-\x1f\x7f]+/', ' ', $text));
		return strlen($text) > $limit ? substr($text, 0, $limit) . '...' : $text;
	}
}
