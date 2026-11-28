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
use FreeSense\Network\Gateways\GatewayLoadBalancing;
use FreeSense\System\Misc\MemoryBudget;
use FreeSense\System\Misc\MiscSettings;
use FreeSense\Validation\InvalidField;

/**
 * System > Advanced > Miscellaneous save: proxy, load balancing, schedules, gateway monitoring and RAM disks in one form.
 * Every value is validated before anything is written, no secret is returned, and a blank optional number removes its setting.
 */
enum MiscSettingsForm: string implements SystemCommand {
	case Save = 'saveMiscSettings';

	public const string PAGE = '/system/advanced/miscellaneous';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array RECOVERY_LABELS = [
		'default' => "Don't kill states from the firewall itself", 'all' => 'Kill all states for lower-priority gateways',
		'policy' => 'Only kill policy routing states for lower-priority gateways',
		'addrfamily' => 'Only kill states with the same address family as the gateway group',
	];
	public const array FAILURE_LABELS = [
		'none' => 'Do not kill states on gateway failure', 'down' => 'Kill states for all gateways which are down',
		'all' => 'Flush all states on gateway failure',
	];

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAdvancedMisc;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $label): array => ['type' => 'boolean', 'required' => true, 'label' => $label];
		$number = static fn(string $label, int $min, int $max): array => ['type' => 'integer', 'required' => false, 'label' => $label, 'min' => $min, 'max' => $max];
		$fields = [
			'revision' => ['type' => 'revision', 'required' => true],
			'proxyurl' => ['type' => 'string', 'required' => true, 'label' => 'Proxy URL', 'minBytes' => 0, 'maxBytes' => 253, 'format' => 'networkHostOrEmpty'],
			'proxyport' => $number('Proxy Port', 1, 65535),
			'proxyuser' => ['type' => 'string', 'required' => true, 'label' => 'Proxy Username', 'minBytes' => 0, 'maxBytes' => 128, 'format' => 'printableLine'],
			'proxypass' => ['type' => 'string', 'required' => false, 'label' => 'Proxy Password', 'minBytes' => 0,
				'maxBytes' => MiscSettings::MAX_PASSWORD_BYTES, 'sensitive' => true],
			'lb_use_sticky' => $flag('Use sticky connections'),
			'srctrack' => $number('Source tracking timeout (seconds)', 0, GatewayLoadBalancing::MAX_SOURCE_TRACKING_TIMEOUT),
			'schedule_states' => $flag('Do not kill connections when schedule expires'),
			'remove_failover_states_default' => ['type' => 'enum', 'required' => true, 'label' => 'State Killing on Gateway Recovery',
				'choices' => MiscSettings::KILL_ON_RECOVERY],
			'keep_failover_states' => $flag("Don't kill policy routing states for lower-priority gateways"),
			'gw_down_kill_states' => ['type' => 'enum', 'required' => true, 'label' => 'State Killing on Gateway Failure',
				'choices' => MiscSettings::KILL_ON_FAILURE],
			'skip_rules_gw_down' => $flag('Do not create rules when gateway is down'),
			'dpinger_dont_add_static_routes' => $flag('Do not add static routes for gateway monitor IP addresses'),
			'use_mfs_tmpvar' => $flag('Use memory file system for /tmp and /var'),
			'use_mfs_tmp_size' => $number('/tmp RAM Disk Size (MiB)', MiscSettings::MIN_TMP_MIB, MiscSettings::MAX_SIZE_MIB),
			'use_mfs_var_size' => $number('/var RAM Disk Size (MiB)', MiscSettings::MIN_VAR_MIB, MiscSettings::MAX_SIZE_MIB),
			'rrdbackup' => $number('Periodic RRD Backup (hours)', 0, 24),
			'dhcpbackup' => $number('Periodic DHCP Leases Backup (hours)', 0, 24),
			'logsbackup' => $number('Periodic Logs Backup (hours)', 0, 24),
		];
		$schema = ['method' => 'PUT', 'path' => self::PATH, 'encoding' => 'json', 'fields' => $fields,
			'choiceLabels' => ['remove_failover_states_default' => self::RECOVERY_LABELS, 'gw_down_kill_states' => self::FAILURE_LABELS],
			'checks' => [['kind' => 'forbiddenWhen', 'field' => 'srctrack', 'other' => 'lb_use_sticky', 'equals' => false]]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?MemoryBudget $memory = null): array {
		$available = ($memory ?? new MemoryBudget())->available()['withSwap'] ?? null;
		try {
			return $store->editDocument(static function (DOMDocument $document) use ($authorize, $values, $available): array {
				$authorize($document);
				$fields = $values;
				unset($fields['revision']);
				$result = MiscSettings::replace($document, $values['revision'], $fields, $available);
				return $result['view'] + ['reboot' => $result['reboot'], 'message' => $result['reboot']
					? 'The settings were saved. Reboot the firewall to apply the RAM disk change.' : 'The settings were saved.'];
			});
		} catch (InvalidField $error) {
			throw FormError::validation($error, $this->schema()['fields'], 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		}
	}
}
