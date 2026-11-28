<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\System;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\System\Networking\Dhcp6Duid;
use FreeSense\System\Networking\NetworkingApplier;
use FreeSense\System\Networking\NetworkingSettings;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * System > Advanced > Networking save. The values are validated first, the native switches are set and read back, and the
 * configuration is committed only when they held. A switch that could not be confirmed is put back and nothing is saved.
 */
enum AdvancedNetworkForm: string implements SystemCommand {
	case Save = 'saveAdvancedNetwork';

	public const string PAGE = '/system/advanced/network';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array LABELS = [
		'radvddebug' => 'RADVD Debug', 'dhcp6debug' => 'DHCP6 Debug', 'dhcp6norelease' => 'Do not allow PD/Address release',
		'ipv6allow' => 'Allow IPv6', 'prefer_ipv4' => 'Prefer IPv4 over IPv6', 'ipv6dontcreatelocaldns' => 'IPv6 DNS entry',
		'sharednet' => 'ARP Handling', 'ip_change_kill_states' => 'Reset All States',
	];
	public const array DUID_TYPES = [
		'0' => 'Raw DUID: As stored in DUID file or seen in firewall logs', '1' => 'DUID-LLT: Based on Link-layer Address Plus Time',
		'2' => 'DUID-EN: Assigned by Vendor based on Enterprise Number', '3' => 'DUID-LL: Based on Link-layer Address',
		'4' => 'DUID-UUID: Based on Universally Unique Identifier',
	];

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAdvancedNetwork;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $name): array => ['type' => 'boolean', 'required' => true, 'label' => self::LABELS[$name]];
		$text = static fn(string $label, int $bytes): array => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => $bytes, 'label' => $label];
		$fields = ['revision' => ['type' => 'revision', 'required' => true],
			'radvddebug' => $flag('radvddebug'), 'dhcp6debug' => $flag('dhcp6debug'), 'dhcp6norelease' => $flag('dhcp6norelease'),
			'ipv6duidtype' => ['type' => 'enum', 'required' => true, 'label' => 'DHCP6 DUID', 'choices' => array_map('strval', array_keys(self::DUID_TYPES))],
			'global-v6duid' => $text('Raw DUID', 4 * Dhcp6Duid::MAX_PAYLOAD_OCTETS + 16),
			'ipv6duidllt_time' => $text('DUID-LLT: time', 10),
			'ipv6duidllt_ll' => $text('DUID-LLT: link-layer address', 17),
			'ipv6duiden_en' => $text('DUID-EN: enterprise number', 10),
			'ipv6duiden_id' => $text('DUID-EN: identifier', 4 * Dhcp6Duid::MAX_PAYLOAD_OCTETS),
			'ipv6duidll' => $text('DUID-LL', 17),
			'ipv6duiduuid' => $text('DUID-UUID', 36),
			'ipv6allow' => $flag('ipv6allow'), 'prefer_ipv4' => $flag('prefer_ipv4'), 'ipv6dontcreatelocaldns' => $flag('ipv6dontcreatelocaldns'),
			'sharednet' => $flag('sharednet'), 'ip_change_kill_states' => $flag('ip_change_kill_states')];
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => self::PATH, 'fields' => $fields, 'choiceLabels' => ['ipv6duidtype' => self::DUID_TYPES]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?NetworkingApplier $applier = null): array {
		$applier ??= NetworkingApplier::standard();
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values, $applier): array {
				$authorize($doc);
				$before = NetworkingSettings::fromDocument($doc);
				if (!hash_equals($before->revision(), $values['revision'])) {
					throw new DomainException('The networking settings changed. Refresh before saving.');
				}
				$settings = NetworkingSettings::fromSubmission($values);
				$changed = $applier->apply($settings);
				$settings->applyTo($doc);
				// The firewall policy and the resolver read Allow IPv6 when they are applied next; nothing is reloaded here.
				$ipv6 = $before->flag('ipv6allow') !== $settings->flag('ipv6allow');
				return ['revision' => NetworkingSettings::fromDocument($doc)->revision(), 'changed' => $changed,
					'message' => 'The networking settings were saved.' . ($ipv6 ? ' Apply the firewall policy and the DNS resolver to put the IPv6 change into effect.' : '')];
			});
		} catch (FormError $error) {
			throw $error;
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (RuntimeException) {
			throw new FormError(503, 'apply_failed', 'The change could not be confirmed on the running system, so the previous settings were kept.');
		}
	}
}
