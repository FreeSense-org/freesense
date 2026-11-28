<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Ppp;

use FreeSense\Network\Interfaces\InterfaceAssignments;
use FreeSense\Network\Interfaces\InterfaceBinding;
use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Validation\InvalidField;

/**
 * The PPP section of the per-interface page (pinned interfaces.php "PPP/PPPoE/PPTP-L2TP Configuration"). Choosing a PPP
 * type links the interface to a `ppps/ppp` record as 1.2 does: the interface's `if` becomes the PPP device (pppoe0), the
 * record's `ports` keeps the network port, `ipaddr` names the type. Leaving a PPP type puts the port back in `if` and keeps
 * the record (Interfaces > PPPs can delete it). Advanced and MLPPP options stay in the PPP editor and are preserved here.
 */
final readonly class PppInterface {
	public const array MEMBERS = ['port', 'username', 'password', 'secret', 'provider', 'hostuniq', 'ondemand', 'idletimeout',
		'localip', 'subnet', 'gateway', 'phone', 'apn', 'country', 'providerplan'];

	/** The page fields of the interface's PPP record, or null when the interface does not use one. Secrets are never returned. */
	public static function read(DOMDocument $doc, DOMElement $element): ?array {
		$device = PppLinks::text($element, 'if') ?? '';
		$row = self::row($doc, $device);
		if ($row === null) {
			return null;
		}
		$link = $row['links'][0] ?? [];
		return ['id' => $row['id'], 'device' => $row['device'], 'type' => $row['type'], 'port' => $link['port'] ?? '', 'username' => $row['username'],
			'hasPassword' => $row['hasPassword'], 'hasSecret' => $row['hasSecret'], 'provider' => $row['provider'], 'hostuniq' => $row['hostuniq'],
			'ondemand' => $row['ondemand'], 'idletimeout' => $row['idletimeout'], 'localip' => $link['localip'] ?? '', 'subnet' => $link['subnet'] ?? '',
			'gateway' => $link['gateway'] ?? '', 'phone' => $row['phone'], 'apn' => $row['apn'], 'country' => $row['country'], 'providerplan' => $row['providerplan'],
			'multilink' => count($row['links']) > 1, 'resetType' => $row['resetType'], 'resetHour' => $row['resetHour'],
			'resetMinute' => $row['resetMinute'], 'resetDate' => $row['resetDate'], 'resetPreset' => $row['resetPreset']];
	}

	/** The network port behind the interface's PPP device (for the presence check when leaving PPP). */
	public static function port(DOMDocument $doc, DOMElement $element): ?string {
		$stored = PppLinks::forDevice($doc, PppLinks::text($element, 'if') ?? '');
		$port = $stored === null ? '' : explode(',', $stored['ports'] ?? '')[0];
		return $port !== '' ? $port : null;
	}

	/** Leave a PPP type: put the first link port back into `if`. Returns that port, or null when the interface was not PPP. */
	public static function detach(DOMDocument $doc, DOMElement $element): ?string {
		$port = self::port($doc, $element);
		if ($port === null || ($stored = PppLinks::forDevice($doc, PppLinks::text($element, 'if') ?? '')) === null || ($stored['type'] ?? '') === 'ppp') {
			return null;
		}
		InterfaceAssignments::put($element, 'if', $port);
		return $port;
	}

	/** Choose a PPP type with the page's fields. Validation errors name the page field (`ppp`). */
	public static function attach(DOMDocument $doc, DOMElement $element, string $type, array $ppp, array $reset): void {
		$current = PppLinks::text($element, 'if') ?? '';
		$row = self::row($doc, $current);
		if ($row === null) {
			// A new link on the interface's present port (a modem for PPP).
			if ($type !== 'ppp' && !InterfaceBinding::validDevice($current)) {
				throw new InvalidField('ppp', 'Assign a network port to this interface before choosing a PPP type.');
			}
			$values = ['links' => [['port' => $type === 'ppp' ? (string)($ppp['port'] ?? '') : $current]]];
		} else {
			$values = $row;
			if ($row['type'] !== $type) {
				// Free the old device first so the record may change its type (PppLinks refuses that while it is in use).
				self::detach($doc, $element);
			}
		}
		$values['type'] = $type;
		$first = $values['links'][0] ?? [];
		if ($type === 'ppp' && ($ppp['port'] ?? '') !== '') {
			$first['port'] = (string)$ppp['port'];
		}
		foreach (['localip', 'subnet', 'gateway'] as $name) {
			if (array_key_exists($name, $ppp)) {
				$first[$name] = (string)$ppp[$name];
			}
		}
		$values['links'][0] = $first;
		foreach (['username', 'password', 'secret', 'provider', 'hostuniq', 'idletimeout', 'phone', 'apn', 'country', 'providerplan'] as $name) {
			if (array_key_exists($name, $ppp)) {
				$values[$name] = (string)$ppp[$name];
			}
		}
		if (array_key_exists('ondemand', $ppp)) {
			$values['ondemand'] = $ppp['ondemand'] === true;
		}
		$map = ['type' => 'resetType', 'hour' => 'resetHour', 'minute' => 'resetMinute', 'date' => 'resetDate', 'preset' => 'resetPreset'];
		foreach ($map as $from => $to) {
			if (array_key_exists($from, $reset)) {
				$values[$to] = (string)$reset[$from];
			}
		}
		unset($values['id'], $values['typeLabel'], $values['device'], $values['ports'], $values['hasPassword'], $values['hasSecret'], $values['usedBy']);
		if (($values['descr'] ?? '') === '') {
			$values['descr'] = (string)(PppLinks::text($element, 'descr') ?? '');
		}
		try {
			$result = PppLinks::save($doc, PppLinks::revision($doc), $row['id'] ?? null, $values);
		} catch (InvalidField $error) {
			throw new InvalidField('ppp', $error->getMessage());
		}
		InterfaceAssignments::put($element, 'if', $type . $result['id']);
		InterfaceAssignments::put($element, 'ipaddr', $type);
		foreach (['subnet', 'upstream4', 'gateway'] as $name) {
			InterfaceAssignments::put($element, $name, null);
		}
	}

	/** The interface page edits a staged copy; carry its PPP records and reset items back with the interface record. */
	public static function copySections(DOMDocument $from, DOMDocument $to): void {
		foreach (['ppps', 'cron'] as $name) {
			$source = (new DOMXPath($from))->query('/freesense/' . $name)->item(0);
			$target = (new DOMXPath($to))->query('/freesense/' . $name)->item(0);
			if ($source === null || ($target !== null && $source->C14N() === $target->C14N())) {
				continue;
			}
			$copy = $to->importNode($source, true);
			$target === null ? $to->documentElement->appendChild($copy) : $target->parentNode->replaceChild($copy, $target);
		}
	}

	private static function row(DOMDocument $doc, string $device): ?array {
		foreach (PppLinks::all($doc) as $row) {
			if ($row['device'] === $device && $device !== '') {
				return $row;
			}
		}
		return null;
	}
}
