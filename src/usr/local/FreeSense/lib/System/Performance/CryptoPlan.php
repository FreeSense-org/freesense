<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\Performance;

/** Pure: which kernel modules a cryptographic hardware choice and the experimental offload flags need. */
final class CryptoPlan {
	public const array VALUES = ['', 'aesni', 'aesni_cryptodev', 'ossl', 'ossl_cryptodev', 'ipsecmb', 'ipsecmb_cryptodev', 'cryptodev', 'none'];
	/** Experimental offload drivers by setting. */
	public const array OFFLOAD = ['crypto_qat' => ['qat', 'qat_c2xxx'], 'crypto_ccp' => ['ccp'], 'crypto_ccr' => ['ccr']];

	/** @return list<string> the modules this choice needs, in load order (empty for Automatic: see modules()) */
	public static function required(string $choice): array {
		if ($choice === '' || $choice === 'none') {
			return [];
		}
		if ($choice === 'cryptodev') {
			return ['cryptodev'];
		}
		return str_ends_with($choice, '_cryptodev') ? [substr($choice, 0, -10), 'cryptodev'] : [$choice];
	}

	/** @return list<string> the choices this machine offers: Automatic and None always, a module choice when its modules exist */
	public static function choices(HardwareFacts $facts): array {
		return array_values(array_filter(self::VALUES, static fn(string $choice): bool => array_all(self::required($choice), $facts->hasModule(...))));
	}

	/** Automatic is ossl when present, else aesni; nothing when neither exists. */
	public static function automatic(HardwareFacts $facts): ?string {
		foreach (['ossl', 'aesni'] as $module) {
			if ($facts->hasModule($module)) {
				return $module;
			}
		}
		return null;
	}

	/**
	 * Every module the saved settings want loaded.
	 * @return list<string>
	 */
	public static function modules(PerformanceSettings $settings, HardwareFacts $facts): array {
		$modules = $settings->cryptoHardware === '' ? array_filter([self::automatic($facts)]) : self::required($settings->cryptoHardware);
		foreach (self::OFFLOAD as $flag => $needed) {
			if ($settings->flag($flag)) {
				array_push($modules, ...$needed);
			}
		}
		if ($settings->thermalHardware !== '' && $settings->thermalHardware !== 'none') {
			$modules[] = $settings->thermalHardware === 'auto' ? ($facts->thermalRecommendation() ?? '') : $settings->thermalHardware;
		}
		return array_values(array_unique(array_filter($modules, static fn(string $module): bool => in_array($module, HardwareDetector::MODULES, true))));
	}
}
