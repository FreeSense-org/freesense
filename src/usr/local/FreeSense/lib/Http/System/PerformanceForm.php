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
use FreeSense\System\Native\SystemInfo;
use FreeSense\System\Performance\CryptoPlan;
use FreeSense\System\Performance\HardwareDetector;
use FreeSense\System\Performance\PerformanceApplier;
use FreeSense\System\Performance\PerformanceSettings;
use FreeSense\Validation\InvalidField;
use RuntimeException;

/**
 * System > Advanced > Performance save. Every choice is checked against the hardware first; boot values go to
 * FreeSense-owned drop-ins, run-time values are set and read back, and the configuration is committed only when all of it held.
 * The receipt lists what needs a reboot.
 */
enum PerformanceForm: string implements SystemCommand {
	case Save = 'saveAdvancedPerformance';

	public const string PAGE = '/system/advanced/performance';
	public const string PATH = '/api/v1' . self::PAGE;
	public const array LABELS = [
		'netisr_threads' => 'Receive threads', 'nmbclusters' => 'Buffer clusters', 'hwpstate' => 'Speed Shift / CPPC',
		'hwpstate_control_level' => 'Control Level', 'hwpstate_epp' => 'Power Preference', 'powerd_enable' => 'PowerD',
		'powerd_ac_mode' => 'AC Power', 'powerd_battery_mode' => 'Battery Power', 'powerd_normal_mode' => 'Unknown Power',
		'crypto_hardware' => 'Cryptographic Hardware', 'crypto_qat' => 'Intel QAT (experimental)', 'crypto_ccp' => 'AMD CCP (experimental)',
		'crypto_ccr' => 'Chelsio crypto (experimental)', 'thermal_hardware' => 'Thermal Sensors', 'microcode_early' => 'CPU Microcode',
		'pti_disabled' => 'Kernel PTI', 'mds_disable' => 'MDS Mode',
	];
	public const array NETISR = ['auto' => 'Automatic: one thread per CPU (recommended)', 'single' => 'Single thread (FreeBSD default)'];
	public const array CRYPTO = ['' => 'Automatic (recommended)', 'aesni' => 'AES-NI CPU-based Acceleration', 'aesni_cryptodev' => 'AES-NI and BSD Crypto Device (aesni, cryptodev)',
		'ossl' => 'OpenSSL CPU-based Acceleration (ossl)', 'ossl_cryptodev' => 'OpenSSL and BSD Crypto Device (ossl, cryptodev)',
		'ipsecmb' => 'Intel IPsec-MB multi-buffer (ipsecmb, experimental)', 'ipsecmb_cryptodev' => 'Intel IPsec-MB and BSD Crypto Device (ipsecmb, cryptodev, experimental)',
		'cryptodev' => 'BSD Crypto Device (cryptodev)', 'none' => 'None'];

	public function path(): string {
		return self::PATH;
	}

	public function permission(): ApiPermission {
		return ApiPermission::EditAdvancedPerformance;
	}

	public function schema(?DOMDocument $document = null): array {
		$flag = static fn(string $name): array => ['type' => 'boolean', 'required' => true, 'label' => self::LABELS[$name]];
		$enum = static fn(string $name, array $choices): array => ['type' => 'enum', 'required' => true, 'label' => self::LABELS[$name],
			'choices' => array_map('strval', array_keys($choices))];
		$text = static fn(string $name, int $bytes): array => ['type' => 'string', 'required' => true, 'minBytes' => 0, 'maxBytes' => $bytes, 'label' => self::LABELS[$name]];
		$fields = ['revision' => ['type' => 'revision', 'required' => true],
			'netisr_threads' => $enum('netisr_threads', self::NETISR), 'nmbclusters' => $text('nmbclusters', 8),
			'hwpstate' => $flag('hwpstate'), 'hwpstate_control_level' => $enum('hwpstate_control_level', PerformanceSettings::CONTROL_LEVELS), 'hwpstate_epp' => $text('hwpstate_epp', 3),
			'powerd_enable' => $flag('powerd_enable'),
			'powerd_ac_mode' => $enum('powerd_ac_mode', PerformanceSettings::POWERD_MODES), 'powerd_battery_mode' => $enum('powerd_battery_mode', PerformanceSettings::POWERD_MODES),
			'powerd_normal_mode' => $enum('powerd_normal_mode', PerformanceSettings::POWERD_MODES),
			'crypto_hardware' => $enum('crypto_hardware', self::CRYPTO), 'crypto_qat' => $flag('crypto_qat'), 'crypto_ccp' => $flag('crypto_ccp'), 'crypto_ccr' => $flag('crypto_ccr'),
			'thermal_hardware' => $enum('thermal_hardware', PerformanceSettings::THERMAL), 'microcode_early' => $flag('microcode_early'),
			'pti_disabled' => $flag('pti_disabled'), 'mds_disable' => $enum('mds_disable', PerformanceSettings::MDS)];
		$schema = ['encoding' => 'json', 'method' => 'PUT', 'path' => self::PATH, 'fields' => $fields,
			'choiceLabels' => ['netisr_threads' => self::NETISR, 'hwpstate_control_level' => PerformanceSettings::CONTROL_LEVELS, 'powerd_ac_mode' => PerformanceSettings::POWERD_MODES,
				'powerd_battery_mode' => PerformanceSettings::POWERD_MODES, 'powerd_normal_mode' => PerformanceSettings::POWERD_MODES, 'crypto_hardware' => self::CRYPTO,
				'thermal_hardware' => PerformanceSettings::THERMAL, 'mds_disable' => PerformanceSettings::MDS]];
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?PerformanceApplier $applier = null, ?HardwareDetector $detector = null): array {
		$applier ??= PerformanceApplier::standard();
		$detector ??= new HardwareDetector(new SystemInfo());
		try {
			return $store->editDocument(function (DOMDocument $doc) use ($authorize, $values, $applier, $detector): array {
				$authorize($doc);
				$current = PerformanceSettings::fromDocument($doc);
				if (!hash_equals($current->revision(), $values['revision'])) {
					throw new DomainException('The performance settings changed. Refresh before saving.');
				}
				$settings = PerformanceSettings::fromSubmission($values);
				$hardware = $detector->detect();
				$settings->validate($hardware, $current);
				$result = $applier->apply($settings, $current, $hardware);
				$settings->applyTo($doc);
				return ['revision' => PerformanceSettings::fromDocument($doc)->revision(), 'applied' => $result['applied'], 'rebootRequired' => $result['rebootRequired'],
					'message' => $result['rebootRequired'] === [] ? 'The performance settings were saved.' : 'The performance settings were saved. Some changes apply after a reboot.'];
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
