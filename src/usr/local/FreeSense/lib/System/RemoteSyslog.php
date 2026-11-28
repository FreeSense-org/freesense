<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System;

use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\XmlFields;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;

/** Own only the remote forwarding fields within the shared System logging configuration. */
final readonly class RemoteSyslog {
	public const array CATEGORIES = ['system','filter','resolver','dhcp','ppp','auth','portalauth','vpn','dpinger','hostapd','routing','ntpd'];
	private const array SERVER_FIELDS = ['remoteserver','remoteserver2','remoteserver3'];
	private const array OWNED = ['enable','sourceip','ipproto','logall',...self::SERVER_FIELDS,...self::CATEGORIES];

	private function __construct(public bool $enable, public array $servers, public string $sourceip, public string $ipproto, public array $contents) {}

	private static function section(DOMDocument $doc): ?DOMElement {
		$sections = (new DOMXPath($doc))->query('/freesense/*[local-name()="syslog"]');
		$section = $sections->item(0);
		if ($sections->length > 1 || ($section !== null && ($section->namespaceURI !== null || $section->hasAttributes()))) {
			throw new InvalidArgumentException('Ambiguous System logging configuration.');
		}
		return $section;
	}

	public static function fromDocument(DOMDocument $doc): self {
		$fields = [];
		foreach (self::section($doc)?->childNodes ?? [] as $node) {
			if (!$node instanceof DOMElement || !in_array($node->localName, self::OWNED, true)) continue;
			$key = $node->localName;
			if (array_key_exists($key,$fields)) throw new InvalidArgumentException('Repeated remote logging setting.');
			$value = XmlFields::text($node);
			if (in_array($key,['enable','logall',...self::CATEGORIES],true) && $value !== '') throw new InvalidArgumentException('Invalid remote logging flag.');
			$fields[$key] = $value;
		}
		$servers = [];
		foreach (self::SERVER_FIELDS as $key) if (($fields[$key] ?? '') !== '') $servers[] = $fields[$key];
		$categories = array_values(array_intersect(self::CATEGORIES, array_keys($fields)));
		return self::fromFields(['enable'=>isset($fields['enable']), 'servers'=>$servers, 'sourceip'=>$fields['sourceip'] ?? '',
			'ipproto'=>$fields['ipproto'] ?? 'ipv4', 'contents'=>isset($fields['logall']) ? ['all'] : $categories]);
	}

	public static function draft(DOMDocument $doc): array {
		$values = get_object_vars(self::fromDocument($doc));
		return ['revision'=>hash('sha256',json_encode($values,JSON_THROW_ON_ERROR))] + $values;
	}

	public static function fromFields(array $fields): self {
		$expected = ['enable','servers','sourceip','ipproto','contents'];
		if (array_diff(array_keys($fields),$expected) || array_diff($expected,array_keys($fields))) throw new InvalidArgumentException('Supply the remote logging settings.');
		if (!is_bool($fields['enable'])) throw new InvalidField('enable','Choose whether to enable remote logging.');
		if (!is_array($fields['servers']) || !array_is_list($fields['servers']) || count($fields['servers'])>3) throw new InvalidField('servers',
			'Choose up to three remote log servers.');
		$servers = [];
		foreach ($fields['servers'] as $value) {
			$target = is_string($value) ? SyslogTarget::parse($value) : null;
			if ($target === null) throw new InvalidField('servers','Enter a server hostname or IP address with an optional UDP port.');
			$key = $target->value();
			if (isset($servers[$key])) throw new InvalidField('servers','Choose each remote log server once.');
			$servers[$key] = true;
		}
		if ($fields['enable'] && !$servers) throw new InvalidField('servers','Enabled remote logging needs at least one server.');
		$source = $fields['sourceip'];
		if (!is_string($source)) throw new InvalidField('sourceip','Select a local source address.');
		if ($source !== '' && $source !== 'lo0' && !InterfaceBinding::validRole($source)) {
			$ip = IpLiteral::parse($source);
			if (!$ip?->isBindHost()) throw new InvalidField('sourceip','Select an assigned interface or one of its addresses.');
			$source = $ip->selector();
		}
		if (!in_array($fields['ipproto'],['ipv4','ipv6'],true)) throw new InvalidField('ipproto','Choose IPv4 or IPv6.');
		$contents = $fields['contents'];
		if (!is_array($contents) || !array_is_list($contents) || count($contents)>count(self::CATEGORIES)) throw new InvalidField('contents','Select logging categories.');
		if ($contents !== ['all']) {
			$seen = [];
			foreach ($contents as $category) {
				if (!in_array($category,self::CATEGORIES,true) || isset($seen[$category])) throw new InvalidField('contents','Select each known category once, or choose Everything alone.');
				$seen[$category] = true;
			}
			$contents = array_values(array_intersect(self::CATEGORIES,array_keys($seen)));
		}
		return new self($fields['enable'],array_keys($servers),$source,$fields['ipproto'],$contents);
	}

	/** These are the same live assignment records used by the diagnostics source picker. */
	public static function sourceChoices(array $bindings): array {
		$choices = [''=>'Default (any)'];
		foreach ($bindings as $entries) {
			foreach ($entries as $id=>$row) {
				[$role] = explode('/',$id,2);
				if (($role !== 'lo0' && !InterfaceBinding::validRole($role)) || !IpLiteral::parse($row['address'])?->isBindHost()) continue;
				$choices[$role] = $role === 'lo0' ? 'Localhost' : strtoupper($role);
				$choices[$row['address']] = $row['label'];
			}
		}
		return $choices;
	}

	public function sourceAddress(array $bindings): ?string {
		if ($this->sourceip === '') return null;
		$address = $this->boundAddress($bindings);
		$family = str_contains($address,':') ? 6 : 4;
		foreach ($this->servers as $server) {
			$target = SyslogTarget::parse($server);
			if ($target->family !== null && $target->family !== $family) {
				throw new InvalidField('servers','Use servers of the selected source address family, or choose Default (any) for both families.');
			}
		}
		return $address;
	}

	/** Resolve the preferred family on a role, or keep the family of an explicitly selected local address. */
	private function boundAddress(array $bindings): string {
		foreach ([$this->ipproto,$this->ipproto === 'ipv4' ? 'ipv6' : 'ipv4'] as $family) {
			$first = null;
			foreach ($bindings[$family] ?? [] as $id=>$row) {
				[$role] = explode('/',$id,2);
				$address = IpLiteral::parse($row['address']);
				if (($role !== 'lo0' && !InterfaceBinding::validRole($role)) || !$address?->isBindHost() || $family !== 'ipv'.$address->version()) continue;
				$value = $address->selector();
				if ($this->sourceip === $value) return $value;
				if ($this->sourceip === $role) {
					if ($row['primary'] ?? false) return $value;
					$first ??= $value;
				}
			}
			if ($first !== null) return $first;
		}
		throw new InvalidField('sourceip','The selected source has no usable address on an assigned interface.');
	}

	public static function replace(DOMDocument $doc, string $revision, array $fields, array $bindings): array {
		$current = self::draft($doc);
		if (!hash_equals($current['revision'], $revision)) throw new DomainException('Remote logging settings changed. Refresh before saving.');
		$settings = self::fromFields($fields);
		if ($settings->enable) $settings->sourceAddress($bindings);
		$values = [];
		if ($settings->enable) {
			$values['enable'] = '';
			foreach ($settings->servers as $i=>$value) $values[self::SERVER_FIELDS[$i]] = $value;
		}
		if ($settings->sourceip !== '') $values['sourceip'] = $settings->sourceip;
		if ($settings->ipproto !== 'ipv4') $values['ipproto'] = $settings->ipproto;
		foreach ($settings->contents as $category) $values[$category === 'all' ? 'logall' : $category] = '';
		$section = self::section($doc);
		if ($section === null && !$values) return $current;
		$section ??= $doc->documentElement->appendChild($doc->createElement('syslog'));
		foreach (iterator_to_array($section->childNodes) as $node) {
			if ($node instanceof DOMElement && in_array($node->tagName,self::OWNED,true)) $section->removeChild($node);
		}
		foreach ($values as $key=>$value) {
			$node = $section->appendChild($doc->createElement($key));
			if ($value !== '') $node->appendChild($doc->createTextNode($value));
		}
		return self::draft($doc);
	}
}
