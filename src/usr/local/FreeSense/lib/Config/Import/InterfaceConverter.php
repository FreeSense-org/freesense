<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Config\Import;

use DOMElement;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\WanAddress;
use InvalidArgumentException;

/**
 * 1.2 interfaces name their gateway; 2.0 records the next hop on the interface (`upstream4`, `upstream6`). Also check that
 * every enabled assignment is usable and carry the web interface port.
 */
final class InterfaceConverter implements SectionConverter {
	private const string VIRTUAL = '/\A(?:bridge|lagg|gif|gre|vxlan|wlan|vlan|qinq)|\./';

	public function sections(): array {
		return [];
	}

	public function convert(ImportContext $context): void {
		$items = [];
		foreach ($context->entries('gateways/gateway_item') as $item) {
			$items[ImportContext::text($item, 'name')] = $item;
		}
		$this->interfaces($context, $items);
		$this->management($context);
	}

	private function interfaces(ImportContext $context, array $items): void {
		$section = ImportContext::children($context->target->documentElement, 'interfaces')[0] ?? null;
		foreach ($section === null ? [] : ImportContext::children($section) as $interface) {
			$role = $interface->tagName;
			if (!ImportContext::has($interface, 'enable')) {
				continue;
			}
			$name = $context->interfaceName($role);
			$mode = ImportContext::text($interface, 'ipaddr');
			foreach (['gateway' => 'upstream4', 'gatewayv6' => 'upstream6'] as $legacy => $field) {
				$node = ImportContext::children($interface, $legacy)[0] ?? null;
				$gateway = trim($node?->textContent ?? '');
				if ($gateway === '' || ($legacy === 'gateway' && !preg_match('/\A[0-9.]+\z/', $mode))
					|| ($legacy === 'gatewayv6' && !str_contains(ImportContext::text($interface, 'ipaddrv6'), ':'))) {
					continue;
				}
				$item = $items[$gateway] ?? null;
				$address = ImportContext::text($item, 'gateway');
				try {
					if (filter_var($address, FILTER_VALIDATE_IP, $legacy === 'gateway' ? FILTER_FLAG_IPV4 : FILTER_FLAG_IPV6) === false
						|| ImportContext::has($item, 'disabled')) {
						throw new InvalidArgumentException('no usable address');
					}
					if ($legacy === 'gateway') {
						WanAddress::checkGateway(ImportContext::text($interface, 'ipaddr'), ImportContext::text($interface, 'subnet'), $address);
					}
					$context->element($interface, $field, $address);
				} catch (InvalidArgumentException) {
					$context->unsupported("$name: its gateway \"$gateway\" cannot be set as the next hop; the interface gets no gateway.");
				}
				$node->remove();
			}
			if ($role === 'wan' && $mode === 'dhcp' && !ImportContext::has($interface, 'upstream4')) {
				$context->element($interface, 'upstream4', 'dhcp');
			}
			$device = ImportContext::text($interface, 'if');
			if (preg_match(self::VIRTUAL, $device) === 1 && !$context->providesDevice($device)) {
				$context->unsupported("$name uses the device $device, which 2.0 does not create from the imported settings; the interface will not come up.");
				continue;
			}
			try {
				InterfaceBinding::forRole($context->target, $role);
			} catch (InvalidArgumentException $error) {
				$context->unsupported("$name ($device) cannot be used: " . $error->getMessage());
			}
		}
		// A WAN that 2.0 cannot reconcile as saved must be named now, not at the next startup.
		try {
			WanAddress::validatedSettings(ConfigurationDocument::parse((string)$context->target->saveXML()));
		} catch (InvalidArgumentException $error) {
			$upstream = ImportContext::find($section, 'wan/upstream4');
			$upstream?->remove();
			$context->unsupported($context->interfaceName('wan') . ': the IPv4 settings cannot be applied as saved: ' . $error->getMessage());
		}
	}

	private function management(ImportContext $context): void {
		$webgui = $context->section('system/webgui');
		if (ImportContext::text($webgui, 'protocol') === 'http') {
			$context->note('The WebUI is served over HTTPS only; the HTTP setting is not carried over.');
		}
		$port = ImportContext::text($webgui, 'port');
		if ($port !== '' && $port !== (string)WebUiSettings::DEFAULT_PORT && ctype_digit($port) && (int)$port > 0 && (int)$port <= 65535
			&& !ImportContext::has($context->target->documentElement, WebUiSettings::SECTION)) {
			$context->element($context->targetSection(WebUiSettings::SECTION), 'port', (string)(int)$port);
		}
	}
}
