<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\OpenVpn;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Vpn\OpenVpn\ManagementSocket;
use FreeSense\Vpn\OpenVpn\OpenVpnSection;
use FreeSense\Vpn\OpenVpn\OpenVpnService;
use InvalidArgumentException;

/** Status > OpenVPN actions: disconnect a connected client and restart one server or client (the pinned kill and service buttons). */
enum OpenVpnStatusForm: string implements SystemCommand {
	case Kill = 'killOpenVpnClient';
	case Restart = 'restartOpenVpnInstance';

	public const string PAGE = '/status/openvpn';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . ($this === self::Kill ? '/kill' : '/restart');
	}

	public function permission(): ApiPermission {
		return ApiPermission::KillOpenVpnClient;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['instance' => ['type' => 'string', 'maxBytes' => 11, 'required' => true, 'label' => 'Instance']];
		if ($this === self::Kill) {
			$fields['remote'] = ['type' => 'string', 'maxBytes' => 64, 'required' => true, 'label' => 'Real address'];
			$fields['client_id'] = ['type' => 'string', 'maxBytes' => 10, 'required' => true, 'label' => 'Client ID'];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields,
			'confirmation' => $this === self::Kill ? 'Disconnect this client?' : 'Restart this OpenVPN instance? Its connected clients reconnect.'];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$instance = $values['instance'];
		if (preg_match('/\A(server|client)([1-9][0-9]{0,4})\z/', $instance, $match) !== 1) {
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['instance' => 'Select a configured instance.']);
		}
		return $store->withLockedDocument(function (DOMDocument $document) use ($authorize, $values, $instance, $match, $store): array {
			$authorize($document);
			$entry = (new OpenVpnSection($document))->find($match[1], (int)$match[2]);
			if ($entry === null || $entry->disabled()) {
				throw new FormError(404, 'not_found', 'The selected OpenVPN instance is unavailable.');
			}
			if (PHP_OS !== 'FreeBSD') {
				throw new FormError(503, 'service_unavailable', 'Controlling OpenVPN requires FreeBSD.');
			}
			if ($this === self::Restart) {
				$report = OpenVpnService::forStore($store)->apply($document, $instance, true);
				$state = $report['instances'][$instance] ?? ['state' => 'failed'];
				if ($state['state'] !== 'running') {
					throw new FormError(503, 'service_unavailable', $state['error'] ?? 'The OpenVPN instance did not start.');
				}
				return ['message' => 'OpenVPN instance restarted.'];
			}
			try {
				$killed = (new ManagementSocket())->kill($instance, $values['remote'], $values['client_id'] ?? '');
			} catch (InvalidArgumentException $error) {
				throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['remote' => $error->getMessage()]);
			}
			if (!$killed) {
				throw new FormError(409, 'not_connected', 'The client could not be disconnected. It may have disconnected already.');
			}
			return ['message' => 'Client disconnected.'];
		});
	}
}
