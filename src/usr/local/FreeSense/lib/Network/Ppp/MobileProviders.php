<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * The cellular provider picker of the PPP editor (pinned getserviceproviders.php): countries, providers and APN plans from
 * the mobile-broadband-provider-info package. Without the package the picker reports itself unavailable and the operator
 * types the values, as the pinned page allows.
 */
final readonly class MobileProviders {
	public const string FILE = '/usr/local/share/mobile-broadband-provider-info/serviceproviders.xml';

	public function __construct(private string $file = self::FILE) {}

	/** @param array<string,string> $query country (2 letters) and provider (name) narrow the answer */
	public function forQuery(array $query): array {
		$doc = $this->load();
		if ($doc === null) {
			return ['providers' => ['available' => false]];
		}
		$path = new DOMXPath($doc);
		$countries = [];
		foreach ($path->query('/serviceproviders/country[@code]') as $country) {
			$code = strtolower($country->getAttribute('code'));
			if (preg_match('/\A[a-z]{2}\z/', $code) === 1) {
				$countries[] = strtoupper($code);
			}
		}
		sort($countries);
		$out = ['available' => true, 'countries' => array_values(array_unique($countries))];
		$code = strtolower($query['country'] ?? '');
		if (preg_match('/\A[a-z]{2}\z/', $code) === 1) {
			$out['country'] = strtoupper($code);
			$out['list'] = [];
			foreach ($path->query("/serviceproviders/country[@code='$code']/provider/name") as $name) {
				$out['list'][] = trim($name->textContent);
			}
			$provider = $query['provider'] ?? '';
			if ($provider !== '') {
				$out['plans'] = [];
				foreach ($path->query("/serviceproviders/country[@code='$code']/provider") as $node) {
					if (!$node instanceof DOMElement || trim($path->evaluate('string(name)', $node)) !== $provider) {
						continue;
					}
					foreach ($path->query('gsm/apn', $node) as $apn) {
						$out['plans'][] = ['name' => trim($path->evaluate('string(name)', $apn)) ?: $apn->getAttribute('value'),
							'apn' => $apn->getAttribute('value'), 'username' => trim($path->evaluate('string(username)', $apn)),
							'password' => trim($path->evaluate('string(password)', $apn)), 'phone' => '*99#'];
					}
					if ($path->query('cdma', $node)->length > 0) {
						$out['plans'][] = ['name' => 'CDMA', 'apn' => '', 'username' => trim($path->evaluate('string(cdma/username)', $node)),
							'password' => trim($path->evaluate('string(cdma/password)', $node)), 'phone' => '#777'];
					}
				}
			}
		}
		return ['providers' => $out];
	}

	private function load(): ?DOMDocument {
		if (!is_file($this->file) || filesize($this->file) > 8388608) {
			return null;
		}
		$doc = new DOMDocument();
		$previous = libxml_use_internal_errors(true);
		try {
			return $doc->load($this->file, LIBXML_NONET) && $doc->doctype === null ? $doc : null;
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors($previous);
		}
	}
}
