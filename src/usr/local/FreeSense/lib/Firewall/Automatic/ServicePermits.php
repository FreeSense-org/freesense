<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Automatic;

use DOMDocument;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\System\Igmpproxy\IgmpProxySettings;
use FreeSense\System\Upnp\UpnpSettings;
use InvalidArgumentException;

/**
 * The firewall parts of Services > UPnP IGD & PCP and Services > IGMP Proxy, compiled into the confirmed policy. Both are
 * absent unless the service is enabled and resolves, so other generations keep their journal form.
 *
 * UPnP (pinned filter.inc PFCONFIG_*_UPNP): the `miniupnpd` redirect, translation and filter anchors the daemon fills, the
 * SSDP multicast pass from each internal network, and one outgoing pass for the connections the daemon's rules tagged
 * (FS_UPNP; the 2.0 policy passes forwarded packets out only with such a proof).
 *
 * IGMP proxy: the IGMP messages (they carry the router alert option) on each upstream and downstream interface, nothing
 * else. As in 1.2, the multicast streams themselves need an operator rule.
 */
final readonly class ServicePermits {
	public const string UPNP_ANCHOR = 'miniupnpd';
	public const string UPNP_TAG = 'FS_UPNP';
	private const string NAME = '/\A[a-z][a-z0-9_.]{0,14}\z/';

	/** @param array{upnp?: list<array{device:string,network:string}>, igmp?: list<string>} $input */
	private function __construct(public array $input) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$input = [];
		$upnp = UpnpSettings::fromDocument($doc);
		if ($upnp->enabled) {
			$sources = [];
			foreach ($upnp->internalBindings($doc) as $binding) {
				try {
					$sources[] = ['device' => $binding->device, 'network' => $binding->configuredIpv4Network()];
				} catch (InvalidArgumentException) {
					// An interface without a static IPv4 network sends no SSDP the daemon answers.
				}
			}
			if ($sources !== []) {
				$input['upnp'] = $sources;
			}
		}
		$devices = IgmpProxySettings::fromDocument($doc)->activeDevices($doc);
		if ($devices !== []) {
			$input['igmp'] = $devices;
		}
		return $input === [] ? null : self::fromInput($input);
	}

	public static function fromInput(mixed $input): self {
		$invalid = static fn(): InvalidArgumentException => new InvalidArgumentException('Invalid saved service permits.');
		if (!is_array($input) || $input === [] || array_diff(array_keys($input), ['upnp', 'igmp']) !== []) {
			throw $invalid();
		}
		if (array_key_exists('upnp', $input)) {
			if (!is_array($input['upnp']) || !array_is_list($input['upnp']) || $input['upnp'] === [] || count($input['upnp']) > 64) {
				throw $invalid();
			}
			foreach ($input['upnp'] as $source) {
				$parts = is_array($source) && is_string($source['network'] ?? null) ? explode('/', $source['network']) : [];
				if (!is_array($source) || array_keys($source) !== ['device', 'network'] || !self::device($source['device']) || count($parts) !== 2
					|| filter_var($parts[0], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false || preg_match('/\A(?:[0-9]|[12][0-9]|3[0-2])\z/', $parts[1]) !== 1) {
					throw $invalid();
				}
			}
		}
		if (array_key_exists('igmp', $input)
			&& (!is_array($input['igmp']) || !array_is_list($input['igmp']) || $input['igmp'] === [] || count($input['igmp']) > 64
				|| !array_all($input['igmp'], self::device(...)))) {
			throw $invalid();
		}
		return new self($input);
	}

	private static function device(mixed $device): bool {
		return is_string($device) && InterfaceBinding::validDevice($device) && preg_match(self::NAME, $device) === 1;
	}

	public function upnp(): bool {
		return isset($this->input['upnp']);
	}

	/** Translation anchor ahead of every outbound NAT rule, so a mapping of the daemon wins (pinned order). */
	public function natAnchor(): string {
		return $this->upnp() ? 'nat-anchor "' . self::UPNP_ANCHOR . "\"\n" : '';
	}

	/** Redirect anchor after the configured port forwards, which therefore win (pinned order). */
	public function redirectAnchor(): string {
		return $this->upnp() ? 'rdr-anchor "' . self::UPNP_ANCHOR . "\"\n" : '';
	}

	/** Filter lines after the operator's rules; a quick rule of the operator still decides first. */
	public function filter(DefaultRuleLogging $logging): string {
		$log = $logging->passModifier();
		$lines = '';
		if ($this->upnp()) {
			$lines .= 'anchor "' . self::UPNP_ANCHOR . "\"\n";
			$lines .= "pass out$log quick inet all tagged " . self::UPNP_TAG . " keep state (if-bound) label \"fs:upnp-forward\"\n";
			foreach ($this->input['upnp'] as $source) {
				$lines .= "pass in$log on {$source['device']} inet proto udp from {$source['network']} to 239.255.255.250 port 1900 keep state (if-bound) label \"fs:upnp-ssdp\"\n";
			}
		}
		foreach ($this->input['igmp'] ?? [] as $device) {
			$lines .= "pass in$log on $device inet proto igmp from any to 224.0.0.0/4 no state allow-opts label \"fs:igmpproxy-in\"\n";
			$lines .= "pass out$log on $device inet proto igmp from any to 224.0.0.0/4 no state allow-opts label \"fs:igmpproxy-out\"\n";
		}
		return $lines;
	}
}
