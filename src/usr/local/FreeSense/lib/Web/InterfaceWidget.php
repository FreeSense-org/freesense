<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

namespace FreeSense\Web;

use FreeSense\Http\Interfaces\NicStatusRoutes;

/* Server-rendered interface status for the dashboard. Only render authorized route results. */
final readonly class InterfaceWidget {
	public function __construct(private NicStatusRoutes $routes) {}

	public function listing(array $names = [], bool $showDown = true): string {
		[$status, $body] = $this->routes->handle('GET', NicStatusRoutes::LIST_PATH, ['if' => implode(',', $names)]);
		if ($status !== 200) {
			return '';
		}
		$items = [];
		foreach ($body['data'] as $entry) {
			if ($showDown || $entry['link']['state'] === 'up') {
				$items[] = '<li>' . self::heading($entry) . '</li>';
			}
		}
		return $items === [] ? '<p>' . self::text(self::translate('No interfaces to show.')) . '</p>'
			: '<ul>' . implode('', $items) . '</ul>';
	}

	public function detail(string $name): string {
		[$status, $body] = $this->routes->handle('GET', NicStatusRoutes::LIST_PATH . '/' . rawurlencode($name));
		if ($status === 404) {
			return '<p>' . self::text(self::translate('The interface is not assigned.')) . '</p>';
		}
		if ($status !== 200) {
			return '';
		}
		$entry = $body['data'];
		$fields = [
			self::translate('Device') => $entry['device'],
			self::translate('MAC') => $entry['mac'],
			self::translate('MTU') => $entry['mtu'],
			self::translate('Media') => $entry['link']['media'],
			self::translate('IPv4') => self::addresses($entry['ipv4']),
			self::translate('IPv6') => self::addresses($entry['ipv6']),
		];
		$html = '<section><h3>' . self::heading($entry) . '</h3><dl>';
		foreach ($fields as $label => $value) {
			if ($value !== '' && $value !== null) {
				$html .= '<dt>' . self::text($label) . '</dt><dd>' . self::text((string)$value) . '</dd>';
			}
		}
		return $html . '</dl></section>';
	}

	private static function addresses(array $values): string {
		return implode(', ', array_map(static fn(array $address): string => $address['address']
			. ($address['prefix'] === null ? '' : '/' . $address['prefix']), $values));
	}

	private static function heading(array $entry): string {
		$state = match ($entry['link']['state']) {
			'up' => self::translate('Up'), 'admin_down' => self::translate('Disabled'), default => self::translate('No carrier'),
		};
		return self::text($entry['description']) . ' (' . self::text($state) . ')';
	}

	private static function translate(string $text): string {
		return function_exists('gettext') ? gettext($text) : $text;
	}

	private static function text(string $text): string {
		return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
	}
}
