<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\ManagementResponse;
use FreeSense\Http\PageReader;
use DOMDocument;
use DOMXPath;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\RestApi\RestApiListener;
use FreeSense\System\RestApi\RestApiListenerService;
use FreeSense\System\RestApi\RestApiListeners;
use FreeSense\System\RestApi\RestApiSettings;

/* Read operation of System > REST API > Listeners: the configured listeners with their state, and the editor's choices. */
final readonly class RestApiListenersPage implements PageReader {
	public function __construct(private ?RestApiListenerService $service = null) {}

	public function read(ConfigurationStore $store, DOMDocument $document, string $path, array $query = []): ManagementResponse {
		return new ManagementResponse(200, ['data' => self::view($document, $this->service ?? new RestApiListenerService())]);
	}

	/** @return array<string,mixed> */
	public static function view(DOMDocument $document, RestApiListenerService $service): array {
		$devices = $service->devices();
		$choices = RestApiListeners::addresses($document, $devices);
		$certificates = RestApiListeners::certificates($document);
		$states = $service->status();
		$settings = RestApiSettings::read($document);
		$rows = [];
		foreach (RestApiListeners::all($document) as $listener) {
			$state = $states[$listener->id] ?? [];
			$rows[] = $listener->view() + ['name' => $listener->name(),
				'state' => $listener->enable ? (string)($state['state'] ?? 'not_started') : 'disabled',
				'error' => (string)($state['error'] ?? ''),
				'listening' => array_map(static fn(string $address): string => (str_contains($address, ':') ? "[$address]" : $address) . ':' . $listener->port,
					$state['addresses'] ?? []),
				'addressLabel' => $choices[$listener->address] ?? $listener->address,
				'certificateName' => $certificates[$listener->certref] ?? '',
				'ownNetworks' => $listener->networks()];
		}
		$certref = trim((string)(new DOMXPath($document))->evaluate('string(/freesense/system/webgui/ssl-certref)'));
		return ['revision' => self::revision($document), 'enabled' => $settings->enabled, 'networks' => $settings->networks, 'listeners' => $rows,
			'states' => RestApiListenerService::STATES, 'choices' => (object)$choices, 'certificates' => (object)$certificates,
			'reservedPorts' => RestApiListeners::reservedPorts($document), 'max' => RestApiListeners::MAX,
			'defaults' => ['id' => '', 'enable' => true, 'descr' => '', 'address' => isset($choices['wan']) ? 'wan' : (string)array_key_first($choices),
				'port' => RestApiListener::DEFAULT_PORT, 'certref' => isset($certificates[$certref]) ? $certref : '', 'readonly' => true, 'allowednetworks' => '',
				'ratelimit' => RestApiListener::DEFAULT_RATE, 'firewall' => true]];
	}

	/** Changes whenever any listener changes, so an editor cannot overwrite another administrator's change. */
	public static function revision(DOMDocument $document): string {
		return hash('sha256', "rest-api-listeners\n" . json_encode(array_map(static fn(RestApiListener $listener): array => $listener->view(),
			RestApiListeners::all($document)), JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE));
	}
}
