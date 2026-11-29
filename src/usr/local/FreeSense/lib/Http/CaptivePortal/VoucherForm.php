<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\CaptivePortal;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\Voucher\VoucherAuthority;
use FreeSense\CaptivePortal\Voucher\VoucherKeys;
use FreeSense\CaptivePortal\VoucherSettings;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use InvalidArgumentException;

/** The Vouchers tab: settings (with "Generate new keys"), rolls and their CSV export. */
enum VoucherForm: string implements SystemCommand {
	case Settings = 'saveVoucherSettings';
	case Keys = 'generateVoucherKeys';
	case CreateRoll = 'createVoucherRoll';
	case EditRoll = 'editVoucherRoll';
	case RemoveRoll = 'removeVoucherRoll';

	public const string PAGE = '/services/captive-portal/vouchers';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . match ($this) { self::Settings => '', self::Keys => '/keys', self::CreateRoll => '/rolls',
			self::EditRoll => '/rolls/edit', self::RemoveRoll => '/rolls/remove' };
	}

	public function permission(): ApiPermission {
		return match ($this) { self::CreateRoll, self::EditRoll => ApiPermission::EditCaptivePortalRoll, default => ApiPermission::EditCaptivePortalVouchers };
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = PortalChange::identity();
		$text = static fn(string $label, int $max, ?string $format = null): array => ['type' => 'string', 'required' => true, 'maxBytes' => $max,
			'label' => $label] + ($format === null ? [] : ['format' => $format]);
		$number = static fn(string $label): array => $text($label, 18, 'digitsOrEmpty');
		if ($this === self::Settings) {
			$fields += ['enable' => ['type' => 'boolean', 'required' => true, 'label' => 'Enable the creation, generation and activation of rolls with vouchers'],
				'publickey' => $text('Voucher Public Key', 4096),
				'privatekey' => ['type' => 'string', 'required' => false, 'maxBytes' => 4096, 'sensitive' => true, 'label' => 'Voucher Private Key'],
				'charset' => $text('Character set', 255), 'rollbits' => $number('# of Roll bits'), 'ticketbits' => $number('# of Ticket bits'),
				'checksumbits' => $number('# of Checksum bits'), 'magic' => $number('Magic number'),
				'descrmsgnoaccess' => $text('Invalid voucher message', 256), 'descrmsgexpired' => $text('Expired voucher message', 256)];
		}
		if ($this === self::EditRoll || $this === self::RemoveRoll) {
			$fields['index'] = ['type' => 'integer', 'required' => true, 'min' => 0, 'max' => VoucherSettings::MAX_ROLLS - 1, 'label' => 'Roll'];
		}
		if ($this === self::CreateRoll || $this === self::EditRoll) {
			$fields += ['number' => $number('Roll #'), 'minutes' => $number('Minutes per ticket'), 'count' => $number('Count'),
				'descr' => $text('Comment', 255)];
		}
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json', 'fields' => $fields];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize): array {
		if ($this === self::Keys) {
			// The pair is only offered to the form; it is stored when the settings are saved.
			return PortalChange::run(static function () use ($store, $values, $authorize): array {
				return $store->withLockedDocument(static function (DOMDocument $doc) use ($values, $authorize): array {
					$authorize($doc);
					PortalConfig::zone($doc, (string)$values['zone']);
					$exponent = (int)VoucherSettings::read($doc, (string)$values['zone'])['exponent'];
					return VoucherKeys::generate($exponent) + ['message' => 'New keys generated. Save the settings to use them.'];
				});
			});
		}
		$command = $this;
		$ledger = PortalChange::runtime($store)?->ledger;
		return PortalChange::save($store, $values, $authorize, static function (DOMDocument $doc, string $zone) use ($values, $command, $ledger): array {
			if ($command === self::Settings) {
				unset($values['zone'], $values['revision']);
				VoucherSettings::save($doc, $zone, $values);
				return [];
			}
			if ($command === self::RemoveRoll) {
				$number = VoucherSettings::removeRoll($doc, $zone, (int)$values['index']);
				$ledger?->forget($zone, $number);
				return [];
			}
			$index = $command === self::EditRoll ? (int)$values['index'] : null;
			$previous = $index === null ? null : (VoucherSettings::rolls($doc, $zone)[$index]['number'] ?? null);
			$state = $previous === null ? null : $ledger?->state($doc, $zone, $previous);
			$result = VoucherSettings::saveRoll($doc, $zone, $index, $values, $state, time());
			if ($result['reset'] || $previous !== $result['number']) {
				$ledger?->forget($zone, $result['number']);
				if ($previous !== null) $ledger?->forget($zone, $previous);
			}
			return [];
		}, match ($command) { self::Settings => 'Voucher settings saved.', self::RemoveRoll => 'Voucher roll deleted.', default => 'Voucher roll saved.' }, false);
	}

	public static function listing(DOMDocument $doc, string $zone): ManagementResponse {
		$settings = VoucherSettings::read($doc, $zone);
		unset($settings['exponent']);
		return new ManagementResponse(200, ['data' => ['zone' => $zone, 'descr' => PortalConfig::text(PortalConfig::zone($doc, $zone), 'descr'),
			'revision' => PortalConfig::revision($doc, $zone), 'settings' => $settings,
			'rolls' => array_map(static fn(array $roll): array => ['number' => $roll['number'], 'minutes' => $roll['minutes'], 'count' => $roll['count'],
				'descr' => $roll['descr']], VoucherSettings::rolls($doc, $zone))]]);
	}

	/** The CSV download of one roll (needs the private key, as 1.2). */
	public static function export(DOMDocument $doc, string $zone, int $index): ManagementResponse {
		$roll = VoucherSettings::rolls($doc, $zone)[$index] ?? null;
		if ($roll === null) return ManagementResponse::error(404, 'not_found', 'The roll no longer exists.');
		try {
			$text = VoucherAuthority::export($doc, $zone, $roll['number'], min(65535, $roll['count']));
		} catch (InvalidArgumentException $error) {
			return ManagementResponse::error(422, 'no_private_key', $error->getMessage());
		}
		return new ManagementResponse(200, ['data' => ['filename' => "vouchers_{$zone}_roll{$roll['number']}.csv", 'content' => base64_encode($text)]]);
	}
}
