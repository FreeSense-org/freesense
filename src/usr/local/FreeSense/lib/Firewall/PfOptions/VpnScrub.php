<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\PfOptions;

use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/**
 * VPN packet processing of the pinned Firewall & NAT page (`maxmss_enable`/`maxmss`, `vpn_scrubnodf`, `vpn_fragment_reassemble`).
 * The pinned rules addressed a `<vpn_networks>` table; 2.0 scopes them to the assigned tunnel interfaces of the compiled
 * configuration instead (WireGuard today, and OpenVPN or IPsec assignments an imported configuration may carry), one
 * `scrub on <device>` rule each, so no rule names an interface group or table that may not exist. Pure value object.
 */
final readonly class VpnScrub {
	/** Device names of the tunnel types that can be assigned in 2.0 or arrive with an imported 1.2 configuration. */
	public const string DEVICE_PATTERN = '/\A(?:tun_wg|wg|ovpn[cs]|ipsec)[0-9]{1,5}\z/';
	public const int MAX_DEVICES = 64;

	/** @param list<string> $devices assigned tunnel devices in configuration order */
	public function __construct(public array $devices, public ?int $maxMss = null, public bool $noDontFragment = false, public bool $reassemble = false) {
		if ($devices === [] || !array_is_list($devices) || count($devices) > self::MAX_DEVICES || count(array_unique($devices)) !== count($devices)
			|| !array_all($devices, static fn(mixed $device): bool => is_string($device) && preg_match(self::DEVICE_PATTERN, $device) === 1)) {
			throw new InvalidArgumentException('VPN packet processing needs distinct assigned tunnel devices.');
		}
		if ($maxMss !== null && ($maxMss < PfOptionsConfig::MSS_MIN || $maxMss > PfOptionsConfig::MSS_MAX)) {
			throw new InvalidField('maxmss', 'Enter a whole number from ' . PfOptionsConfig::MSS_MIN . ' to ' . PfOptionsConfig::MSS_MAX . '.');
		}
		if ($maxMss === null && !$noDontFragment && !$reassemble) {
			throw new InvalidArgumentException('VPN packet processing needs at least one option.');
		}
	}

	/** The rule set for the given tunnel devices, or null when there is no tunnel or no option (the default text stays unchanged). */
	public static function forDevices(array $devices, ?int $maxMss, bool $noDontFragment, bool $reassemble): ?self {
		if ($devices === [] || ($maxMss === null && !$noDontFragment && !$reassemble)) {
			return null;
		}
		return new self($devices, $maxMss, $noDontFragment, $reassemble);
	}

	/** One scrub rule per tunnel device, options in the pinned order; reassembly off is explicit as on the pinned system. */
	public function lines(): string {
		$options = ($this->maxMss === null ? '' : ' max-mss ' . $this->maxMss) . ($this->noDontFragment ? ' no-df' : '')
			. ($this->reassemble ? ' fragment reassemble' : ' fragment no reassemble');
		$text = '';
		foreach ($this->devices as $device) {
			$text .= 'scrub on ' . $device . ' all' . $options . "\n";
		}
		return $text;
	}

	public function input(): array {
		$input = ['devices' => $this->devices];
		if ($this->maxMss !== null) $input['max_mss'] = $this->maxMss;
		if ($this->noDontFragment) $input['no_df'] = true;
		if ($this->reassemble) $input['reassemble'] = true;
		return $input;
	}

	public static function fromInput(mixed $input): self {
		$invalid = new InvalidArgumentException('Invalid saved VPN packet processing.');
		if (!is_array($input) || !is_array($input['devices'] ?? null) || array_diff(array_keys($input), ['devices', 'max_mss', 'no_df', 'reassemble']) !== []
			|| (array_key_exists('max_mss', $input) && !is_int($input['max_mss']))
			|| (array_key_exists('no_df', $input) && $input['no_df'] !== true) || (array_key_exists('reassemble', $input) && $input['reassemble'] !== true)) {
			throw $invalid;
		}
		try {
			return new self($input['devices'], $input['max_mss'] ?? null, isset($input['no_df']), isset($input['reassemble']));
		} catch (InvalidField) {
			throw $invalid;
		}
	}
}
