<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Dhcp;

use DOMElement;
use FreeSense\Config\XmlFields;
use FreeSense\Dns\DhcpRegistration;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** One client identity on an interface and its optional address and host label. */
final readonly class StaticMapping implements \JsonSerializable {
	public const int MAX_ROWS = 128;
	public const array FIELDS = [
		'mac'=>['format'=>'dhcpMac', 'maxBytes'=>17, 'label'=>'MAC address'],
		'clientId'=>['format'=>'dhcpClientId', 'maxBytes'=>764, 'label'=>'Client identifier'],
		'address'=>['format'=>'ipv4Unicast', 'maxBytes'=>15, 'label'=>'IP address'],
		'hostname'=>['format'=>'dnsLabel', 'maxBytes'=>63, 'label'=>'Hostname'],
		'description'=>['format'=>'printableLine', 'maxBytes'=>255, 'label'=>'Description'],
		'registrationDomain'=>['format'=>'dnsDomain', 'maxBytes'=>253, 'label'=>'DNS registration domain'],
	];

	private function __construct(public string $id, public ?string $mac, public ?string $clientId, public ?string $address,
		public ?string $hostname, public ?string $description, public ?string $registrationDomain, public ?string $registrationPolicy,
		public array $options = []) {}

	public static function mac(string $value): ?string {
		$mac = strtolower(str_replace('-', ':', $value));
		return TextFormat::Mac->accepts($mac) && (hexdec(substr($mac, 0, 2)) & 1) === 0 && $mac !== '00:00:00:00:00:00' ? $mac : null;
	}

	/** Convert Kea-style hex input or printable ASCII to canonical option 61 bytes, preserving text case. */
	public static function clientId(string $value): ?string {
		if (str_starts_with(strtolower($value), '0x')) {
			$hex = substr($value, 2);
			if (strlen($hex) % 2 !== 0 || !ctype_xdigit($hex)) { return null; }
		} elseif (preg_match('/\A[0-9a-f]{1,2}(?:([: ])[0-9a-f]{1,2})(?:\1[0-9a-f]{1,2})*\z/iD', $value, $match)) {
			$hex = implode('', array_map(static fn(string $byte): string => str_pad($byte, 2, '0', STR_PAD_LEFT), explode($match[1], $value)));
		} else {
			if (!preg_match('/\A[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?\z/D', $value) || str_contains($value, ':')) { return null; }
			$hex = bin2hex($value);
		}
		return strlen($hex) >= 4 && strlen($hex) <= 510 ? implode(':', str_split(strtolower($hex), 2)) : null;
	}

	public static function fromFields(string $id, array $fields): self {
		if (!TextFormat::Identifier128->accepts($id)) { throw new InvalidField('id', 'Choose a saved static mapping.'); }
		$values = [];
		foreach (self::FIELDS as $name=>$spec) {
			$value = array_key_exists($name, $fields) ? $fields[$name] : '';
			if (!is_string($value) || strlen($value) > $spec['maxBytes'] || ($value !== '' && !TextFormat::from($spec['format'])->accepts($value))) {
				throw new InvalidField($name, 'Enter a valid ' . $spec['label'] . '.');
			}
			$values[$name] = $value === '' ? null : $value;
		}
		if ($values['mac'] === null && $values['clientId'] === null) { throw new InvalidField('mac', 'Enter a MAC address or client identifier.'); }
		$policy = $fields['registrationPolicy'] ?? 'default';
		if (!is_string($policy)) { throw new InvalidField('registrationPolicy', 'Choose an early DNS registration policy.'); }
		DhcpRegistration::policy($policy);
		$domain = $values['registrationDomain'] === null ? null : DhcpRegistration::domain($values['registrationDomain']);
		if ($domain !== null && $values['hostname'] !== null) {
			DhcpRegistration::name($values['hostname'], $domain);
		}
		$row = new self($id, $values['mac'] === null ? null : self::mac($values['mac']),
			$values['clientId'] === null ? null : self::clientId($values['clientId']), $values['address'],
			$values['hostname'] === null ? null : strtolower($values['hostname']), $values['description'], $domain, $policy === 'default' ? null : $policy,
			array_filter(ScopeOptions::validate($fields, ScopeOptions::MAPPING), static fn(mixed $value): bool => $value !== '' && $value !== [] && $value !== false));
		if (isset($row->options['staticArpEntry']) && ($row->mac === null || $row->address === null)) {
			throw new InvalidField($row->mac === null ? 'mac' : 'address', 'A static ARP table entry needs both a MAC address and an IP address.');
		}
		return $row;
	}

	public static function fromXml(DOMElement $element): self {
		$fields = [];
		foreach (XmlFields::elements($element) as $node) {
			$key = $node->tagName;
			if (ScopeOptions::element($key, ScopeOptions::MAPPING) !== null) {
				continue;
			}
			if (($key !== 'id' && $key !== 'registrationPolicy' && !isset(self::FIELDS[$key])) || array_key_exists($key, $fields)) {
				throw new InvalidField('id', 'Unexpected or repeated static mapping field.');
			}
			$fields[$key] = XmlFields::text($node);
		}
		return self::fromFields($fields['id'] ?? '', $fields + ScopeOptions::read($element, ScopeOptions::MAPPING));
	}

	public function jsonSerialize(): array {
		$values = get_object_vars($this);
		foreach (['registrationDomain', 'registrationPolicy'] as $field) {
			if ($values[$field] === null) { unset($values[$field]); }
		}
		if ($values['options'] === []) { unset($values['options']); }
		return $values;
	}

	/** Every set field by its command name. */
	public function fields(): array {
		$values = get_object_vars($this);
		unset($values['options']);
		return array_filter($values, static fn($value): bool => $value !== null) + $this->options;
	}

	/** Write this mapping into an empty `staticmap` element: the 2.0 identity names, then the pinned option names. */
	public function writeTo(DOMElement $node): void {
		foreach (array_diff_key($this->fields(), $this->options) as $key => $value) {
			$node->appendChild($node->ownerDocument->createElement($key))->textContent = $value;
		}
		ScopeOptions::write(new XmlEdit($node), $this->options);
	}

	public function kea(): array {
		$identity = $this->mac !== null ? ['hw-address'=>$this->mac] : ['client-id'=>$this->clientId];
		$entry = $identity + array_filter(['ip-address'=>$this->address, 'hostname'=>$this->hostname], static fn($v): bool => $v !== null);
		$data = ScopeOptions::kea($this->options);
		if ($this->description !== null && $this->description !== '') { $entry['user-context'] = ['description' => $this->description]; }
		if ($data !== []) { $entry['option-data'] = $data; }
		if (isset($this->options['netboot'], $this->options['filename'])) { $entry['boot-file-name'] = $this->options['filename']; }
		return KeaCustomConfig::merge($entry, KeaCustomConfig::decode($this->options['customKeaConfig'] ?? '', 'customKeaConfig'));
	}
}
