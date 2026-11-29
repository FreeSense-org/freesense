<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Firewall\Shaper\Wizard\Applications;
use FreeSense\Firewall\Shaper\Wizard\ShaperWizard;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;

/** Firewall > Traffic Shaper > Wizards: finish one of the 1.2 wizards. */
enum ShaperWizardForm: string implements SystemCommand {
	case Wizard = 'runShaperWizard';

	public const string PAGE = '/firewall/shaper/wizards';

	public function path(): string {
		return '/api/v1' . self::PAGE . '/run';
	}

	public function permission(): ApiPermission {
		return ApiPermission::RunShaperWizard;
	}

	public function schema(?DOMDocument $document = null): array {
		$text = static fn(string $label, int $max = 63, bool $required = false): array
			=> ['type' => 'string', 'required' => $required, 'maxBytes' => $max, 'label' => $label];
		$switch = static fn(string $label): array => ['type' => 'boolean', 'required' => false, 'label' => $label];
		$choice = static fn(string $label, array $choices, bool $required = false): array
			=> ['type' => 'enum', 'required' => $required, 'choices' => $choices, 'label' => $label];
		$records = static fn(string $label, int $max, array $fields): array => ['type' => 'list', 'required' => false, 'label' => $label,
			'minItems' => 0, 'maxItems' => $max, 'items' => ['type' => 'record', 'fields' => $fields]];
		$names = static fn(string $label, array $sections): array => ['type' => 'list', 'required' => false, 'label' => $label, 'minItems' => 0,
			'maxItems' => count(array_merge(...array_values($sections))), 'unique' => true, 'items' => ['type' => 'string', 'maxBytes' => 32]];
		$fields = ['revision' => ['type' => 'revision', 'required' => true]];
		$fields += match ($this) {
			self::Wizard => ['type' => $choice('Wizard', ShaperWizard::TYPES, true),
				'links' => $records('Connections', ShaperWizard::MAX_CONNECTIONS, ['interface' => $text('WAN Interface', 32, true),
					'scheduler' => $choice('Interface Scheduler', ShaperWizard::SCHEDULERS, true), 'upload' => $text('Upload', 9, true),
					'uploadunit' => $choice('Upload unit', ['Kb', 'Mb', 'Gb'], true), 'download' => $text('Download', 9, true),
					'downloadunit' => $choice('Download unit', ['Kb', 'Mb', 'Gb'], true), 'local' => $text('Local Interface', 32),
					'localscheduler' => $text('Local Interface Scheduler', 8)]),
				'locals' => $records('Local interfaces', ShaperWizard::MAX_CONNECTIONS, ['interface' => $text('Interface', 32, true),
					'scheduler' => $choice('Interface Scheduler', ShaperWizard::SCHEDULERS, true)]),
				'voip_enable' => $switch('Prioritize Voice over IP traffic.'),
				'voip_provider' => $choice('Provider', ['Generic', ...array_keys(Applications::VOIP)]),
				'voip_address' => $text('Upstream SIP Server', 128),
				'voip_uploads' => $records('Upload rate', ShaperWizard::MAX_CONNECTIONS, ['bandwidth' => $text('Upload rate', 9),
					'unit' => $choice('Units', ['Kb', 'Mb', 'Gb'])]),
				'voip_downloads' => $records('Download rate', ShaperWizard::MAX_CONNECTIONS, ['bandwidth' => $text('Download rate', 9),
					'unit' => $choice('Units', ['Kb', 'Mb', 'Gb'])]),
				'penalty_enable' => $switch('Penalty Box'), 'penalty_address' => $text('Address', 128), 'penalty_bandwidth' => $text('Bandwidth (%)', 6),
				'p2p_enable' => $switch('Peer to Peer networking'), 'p2p_catchall' => $switch('p2p Catch all'), 'p2p_bandwidth' => $text('Bandwidth (%)', 6),
				'p2p' => $names('P2P protocols', Applications::P2P), 'games_enable' => $switch('Network Games'),
				'games' => $names('Games', Applications::GAMES), 'others_enable' => $switch('Raise or lower other Applications'),
				'others_high' => $names('Higher priority', Applications::OTHERS), 'others_low' => $names('Lower priority', Applications::OTHERS)],
		};
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['confirmation'] = 'Create these queues? The current shaper queues and the rules of earlier wizard runs are replaced.';
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		return (new ShaperTransaction($store))->run($values['revision'], $authorize, $this->schema()['fields'],
			static fn(DOMDocument $document): array => ShaperWizard::apply($store, $document, $values));
	}
}
