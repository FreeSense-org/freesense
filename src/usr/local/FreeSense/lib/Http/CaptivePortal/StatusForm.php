<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Runtime\SessionManager;
use FreeSense\CaptivePortal\Service\PortalRuntime;
use FreeSense\CaptivePortal\Voucher\VoucherLedger;
use FreeSense\CaptivePortal\VoucherSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use Throwable;

/** Status > Captive Portal: disconnect users, and the read models of its five tabs. Vouchers: VoucherTestForm, VoucherExpireForm. */
enum StatusForm: string implements SystemCommand {
	case Disconnect = 'disconnectCaptivePortalSession';
	case DisconnectAll = 'disconnectAllCaptivePortal';

	public const string PAGE = '/status/captive-portal';
	public const string PATH = '/api/v1' . self::PAGE;
	public const int CODE_BYTES = 4096;

	public function path(): string {
		return self::PATH . match ($this) { self::Disconnect => '/disconnect', self::DisconnectAll => '/disconnect-all' };
	}

	public function permission(): ApiPermission {
		return ApiPermission::DisconnectCaptivePortal;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = self::zoneField();
		if ($this === self::Disconnect) {
			$fields['session'] = ['type' => 'string', 'required' => true, 'minBytes' => 16, 'maxBytes' => 16, 'label' => 'Session'];
		}
		return self::shaped($this->path(), $fields);
	}

	public static function zoneField(): array {
		return ['zone' => ['type' => 'string', 'required' => true, 'minBytes' => 2, 'maxBytes' => 32, 'label' => 'Zone']];
	}

	/** The schema of a status command. */
	public static function shaped(string $path, array $fields): array {
		$schema = ['method' => 'PUT', 'path' => $path, 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/**
	 * Run a status command against the running portal of one zone, under the configuration lock.
	 * @param callable(PortalRuntime,DOMDocument,string):array $work
	 */
	public static function inZone(ConfigurationStore $store, array $values, callable $authorize, callable $work): array {
		return PortalChange::run(static fn(): array => $store->withLockedDocument(static function (DOMDocument $doc) use ($store, $values, $authorize, $work): array {
			$authorize($doc);
			$zone = (string)$values['zone'];
			PortalConfig::zone($doc, $zone);
			$runtime = PortalChange::runtime($store) ?? throw new FormError(503, 'service_unavailable', 'The captive portal requires FreeBSD.');
			return $work($runtime, $doc, $zone);
		}));
	}

	public static function requireVouchers(DOMDocument $doc, string $zone): void {
		if (!PortalConfig::has(PortalConfig::voucher($doc, $zone), 'enable')) throw new FormError(422, 'invalid_fields', 'Vouchers are not enabled for this zone.');
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		$command = $this;
		return self::inZone($store, $values, $authorize, static fn(PortalRuntime $runtime, DOMDocument $doc, string $zone): array
			=> $command->run($runtime, $doc, $zone, $values));
	}

	public function run(PortalRuntime $runtime, DOMDocument $doc, string $zone, array $values): array {
		if ($this === self::DisconnectAll) {
			$ended = $runtime->sessions->disconnectAll($doc, $zone, SessionManager::CAUSE_ADMIN, 'DISCONNECT');
			return ['message' => "$ended user(s) disconnected."];
		}
		$row = $runtime->sessions->find($zone, (string)$values['session']) ?? throw new FormError(404, 'not_found', 'The session has already ended.');
		$runtime->sessions->disconnect($doc, $zone, $row, SessionManager::CAUSE_ADMIN);
		$runtime->log->session($zone, (string)$row['username'], (string)$row['mac'], (string)$row['ip'], 'DISCONNECT');
		return ['message' => 'User disconnected.'];
	}

	/** @return array{zones:array<string,string>,zone:?string} */
	private static function zones(DOMDocument $doc, string $wanted): array {
		$zones = [];
		foreach (PortalConfig::zones($doc) as $name => $element) $zones[$name] = PortalConfig::text($element, 'descr');
		$zone = isset($zones[$wanted]) ? $wanted : (array_key_first($zones) === null ? null : (string)array_key_first($zones));
		return ['zones' => (object)$zones, 'zone' => $zone];
	}

	/** Active Users: the sessions of a zone with the 1.2 tiles. Traffic counters are read on the appliance only. */
	public static function users(ConfigurationStore $store, DOMDocument $doc, string $wanted, ?PortalRuntime $runtime = null): ManagementResponse {
		$selection = self::zones($doc, $wanted);
		$zone = $selection['zone'];
		if ($zone === null) return new ManagementResponse(200, ['data' => $selection + ['rows' => []]]);
		$runtime ??= PortalChange::runtime($store);
		$element = PortalConfig::zone($doc, $zone);
		$voucher = PortalConfig::voucher($doc, $zone);
		$timeout = (int)PortalConfig::text($element, 'timeout') * 60;
		$rows = [];
		foreach ($runtime?->sessions->sessions($zone) ?? [] as $row) {
			$hard = PortalConfig::has($element, 'radiussession_timeout') && $row['session_timeout'] ? (int)$row['session_timeout'] : $timeout;
			if ($row['context'] === 'voucher' && $row['session_timeout']) $hard = $hard > 0 ? min($hard, (int)$row['session_timeout']) : (int)$row['session_timeout'];
			$ends = array_filter([$hard > 0 ? (int)$row['allow_time'] + $hard : 0, (int)$row['session_terminate_time']]);
			try {
				$counters = $runtime->sessions->counters($doc, $zone, $row);
			} catch (Throwable) {
				$counters = null;
			}
			$rows[] = ['session' => $row['sessionid'], 'ip' => $row['ip'], 'mac' => $row['mac'], 'user' => $row['username'],
				'method' => $row['authmethod'], 'start' => (int)$row['allow_time'], 'ends' => $ends === [] ? null : min($ends),
				'activity' => max((int)$row['activity'], $counters['last'] ?? 0),
				'bytes' => $counters === null ? null : $counters['in_bytes'] + $counters['out_bytes'] + (int)$row['carried_in'] + (int)$row['carried_out']];
		}
		$tickets = 0;
		$rolls = VoucherSettings::rolls($doc, $zone);
		foreach ($rolls as $roll) $tickets += $roll['count'];
		$vouchers = null;
		if (PortalConfig::has($voucher, 'enable')) {
			$active = 0;
			$used = 0;
			foreach ($rolls as $roll) {
				$counts = $runtime?->ledger->counts($zone, $roll['number'], $roll['count']) ?? ['used' => 0, 'active' => 0];
				$active += $counts['active'];
				$used += max(0, $counts['used'] - $counts['active']);
			}
			$vouchers = ['active' => $active, 'used' => $used, 'rolls' => count($rolls), 'tickets' => $tickets];
		}
		return new ManagementResponse(200, ['data' => $selection + ['rows' => $rows, 'enabled' => PortalConfig::has($element, 'enable'),
			'showMac' => !PortalConfig::has($element, 'nomacfilter'), 'method' => PortalConfig::text($element, 'auth_method'),
			'idletimeout' => PortalConfig::text($element, 'idletimeout'), 'timeout' => PortalConfig::text($element, 'timeout'), 'vouchers' => $vouchers]]);
	}

	/** Active Vouchers and Voucher Rolls. */
	public static function vouchers(ConfigurationStore $store, DOMDocument $doc, string $wanted, bool $rollView, ?VoucherLedger $ledger = null): ManagementResponse {
		$selection = self::zones($doc, $wanted);
		$zone = $selection['zone'];
		$rows = [];
		$enabled = false;
		if ($zone !== null) {
			$enabled = PortalConfig::has(PortalConfig::voucher($doc, $zone), 'enable');
			$ledger ??= PortalChange::runtime($store)?->ledger ?? new VoucherLedger(new PortalDatabase(':memory:'));
			$rolls = VoucherSettings::rolls($doc, $zone);
			if ($rollView) {
				$ledger->rolls($doc, $zone);
				foreach ($rolls as $roll) {
					$counts = $ledger->counts($zone, $roll['number'], $roll['count']);
					$rows[] = ['number' => $roll['number'], 'minutes' => $roll['minutes'], 'count' => $roll['count'], 'descr' => $roll['descr'],
						'used' => max(0, $counts['used'] - $counts['active']), 'active' => $counts['active'], 'ready' => max(0, $roll['count'] - $counts['used'])];
				}
			} else {
				foreach ($ledger->active($doc, $zone, time()) as $row) {
					$rows[] = ['voucher' => $row['voucher'], 'roll' => (int)$row['roll'], 'activated' => (int)$row['activated'],
						'expires' => (int)$row['activated'] + 60 * (int)$row['minutes']];
				}
			}
		}
		return new ManagementResponse(200, ['data' => $selection + ['enabled' => $enabled, 'rows' => $rows]]);
	}

	/** Test and Expire Vouchers: only the zone choice. */
	public static function actions(DOMDocument $doc, string $wanted): ManagementResponse {
		$selection = self::zones($doc, $wanted);
		return new ManagementResponse(200, ['data' => $selection + ['enabled' => $selection['zone'] !== null
			&& PortalConfig::has(PortalConfig::voucher($doc, $selection['zone']), 'enable')]]);
	}
}
