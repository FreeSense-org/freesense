<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Nic\NicSettingsOperations;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** The NIC Settings writes. The service owns validation, persistence, native apply and rollback. */
enum NicSettingsForm: string implements SystemCommand {
	case SaveAdapter = 'saveNicAdapter';
	case ApplyRecommended = 'applyNicRecommended';
	case SaveProfile = 'saveNicProfile';

	public const string PAGE = '/interfaces/nic-settings';
	public const string PATH = '/api/v1/interfaces/nic-settings';
	public const array OFFLOADS = ['checksum' => 'Checksum offload', 'tso' => 'TCP segmentation offload (TSO)',
		'lro' => 'Large receive offload (LRO)', 'vlan' => 'VLAN hardware acceleration', 'wol' => 'Wake-on-LAN magic packet',
		'ipsec' => 'Inline IPsec offload (experimental)'];
	public const array TUNING = ['fc' => 'Flow control', 'aim' => 'Interrupt moderation', 'tx_abdicate' => 'TX abdicate',
		'queues' => 'Queues', 'rxds' => 'Receive descriptors', 'txds' => 'Transmit descriptors'];
	public const array PROFILES = ['firewall', 'throughput', 'latency', 'capture'];

	public function path(): string {
		return self::PATH . match ($this) {
			self::SaveAdapter => '/adapter', self::ApplyRecommended => '/recommended', self::SaveProfile => '/profile',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditNicSettings;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		if ($this !== self::SaveProfile) {
			$fields['id'] = ['type' => 'string', 'required' => true, 'minBytes' => 5, 'maxBytes' => 64, 'label' => 'Network adapter'];
		}
		if ($this === self::SaveAdapter) {
			$fields += [
				'settings' => ['type' => 'record', 'required' => true, 'label' => 'Offloads', 'fields' => array_map(
					static fn(string $label): array => ['type' => 'enum', 'required' => false, 'label' => $label, 'choices' => ['inherit', 'on', 'off']],
					self::OFFLOADS)],
				'mtu' => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => 5, 'label' => 'MTU'],
				'tuning' => ['type' => 'record', 'required' => true, 'label' => 'Performance', 'fields' => array_map(
					static fn(string $label): array => ['type' => 'string', 'required' => false, 'label' => $label, 'minBytes' => 0, 'maxBytes' => 5],
					self::TUNING)],
			];
		} elseif ($this === self::SaveProfile) {
			$fields += [
				'profile' => ['type' => 'enum', 'required' => true, 'label' => 'Default profile', 'choices' => self::PROFILES],
				'checksumDefaultOff' => ['type' => 'boolean', 'required' => true, 'label' => 'Keep checksum offload off on every adapter'],
				'hnAltq' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable ALTQ traffic shaping on vtnet and hn adapters'],
			];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** @return array{message:string,reboot:bool,revision:string} */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?NicSettingsOperations $service = null): array {
		$authorize($store->document());
		$id = $values['id'] ?? '';
		try {
			if ($this !== self::SaveProfile && preg_match('/\Anic_[a-z0-9]{1,24}(?:_[a-z0-9]{1,24}){0,7}\z/', $id) !== 1) {
				throw new InvalidField('id', 'Select a listed network adapter.');
			}
			$service ??= NicSettingsView::service($store);
			$receipt = match ($this) {
				self::SaveAdapter => $service->saveAdapter($id, ['revision' => $values['revision'], 'settings' => $values['settings'],
					'mtu' => $values['mtu'], 'tuning' => $values['tuning']], $authorize),
				self::ApplyRecommended => $service->applyRecommended($id, $values['revision'], $authorize),
				self::SaveProfile => $service->saveProfile(['revision' => $values['revision'], 'profile' => $values['profile'],
					'checksumDefaultOff' => $values['checksumDefaultOff'], 'hnAltq' => $values['hnAltq']], $authorize),
			};
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			$public = preg_match('/\A(?:id|mtu|profile|settings\.[a-z]{1,16}|tuning\.[a-z_]{1,16})\z/', $error->field) === 1
				? [$error->field => $error->getMessage()] : [];
			throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', $public);
		} catch (\OutOfBoundsException) {
			throw new FormError(404, 'not_found', 'No such network adapter.');
		} catch (InvalidArgumentException) {
			throw new FormError(422, 'invalid_fields', 'Check the submitted network adapter settings.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'apply_failed', 'The settings could not be applied. The previous settings were restored.');
		}
		return ['message' => (string)$receipt['message'], 'reboot' => $receipt['reboot'] === true, 'revision' => (string)$receipt['revision']];
	}
}
