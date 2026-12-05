<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use DOMDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use FreeSense\Network\Wireless\WirelessScan;
use FreeSense\Network\Wireless\WirelessSettings;

/**
 * Status > Wireless: for every wireless interface (or the one named by `?if=<role>`) the access points and ad-hoc peers it sees and
 * the stations associated with it. Nothing is read when the interface is not up.
 */
final readonly class WirelessStatusPage implements PageReader {
	public function __construct(private ?WirelessScan $scan = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		$scan = $this->scan ?? new WirelessScan();
		$only = $query['if'] ?? null;
		if ($only !== null && preg_match('~\A' . InterfaceSettingsForm::ID_PATTERN . '\z~', $only) !== 1) {
			return ManagementResponse::error(404, 'not_found', 'No such interface.');
		}
		$interfaces = [];
		foreach ((new \DOMXPath($document))->query('/freesense/interfaces/*[enable]') as $element) {
			if (!$element instanceof \DOMElement || ($only !== null && $element->tagName !== $only) || !WirelessSettings::isWireless($document, $element)) {
				continue;
			}
			$device = WirelessSettings::deviceOf($element);
			$values = WirelessSettings::effective($document, $element);
			$read = ['aps' => [], 'stations' => []];
			$problem = '';
			try {
				$read = $scan->read($device);
			} catch (\Throwable) {
				$problem = 'The interface could not be read now.';
			}
			$descr = trim((string)$element->getElementsByTagName('descr')->item(0)?->textContent);
			$interfaces[] = ['role' => $element->tagName, 'label' => $descr !== '' ? $descr : strtoupper($element->tagName), 'device' => $device,
				'mode' => $values['mode'], 'ssid' => $values['ssid'], 'channel' => $values['channel'], 'problem' => $problem] + $read;
		}
		if ($only !== null && $interfaces === []) {
			return ManagementResponse::error(404, 'not_found', 'This interface is not a wireless one.');
		}
		return new ManagementResponse(200, ['data' => ['interfaces' => $interfaces]]);
	}
}
