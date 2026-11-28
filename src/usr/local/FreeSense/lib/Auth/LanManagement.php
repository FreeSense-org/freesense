<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Auth;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use FreeSense\Firewall\Aliases\PortRange;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\LanAddress;
use InvalidArgumentException;

/** The physical operator's saved HTTPS endpoint, source boundary and credential reference. */
final readonly class LanManagement implements \FreeSense\Live\LiveEndpoint {
	public const string SECTION = 'lan_management';

	private function __construct(public string $device, public string $address, public int $prefix,
		public string $client, public int $port, public string $keyId, public string $fingerprint, public int $expires) {
		self::validateNetwork($device, $address, $prefix, $client, $port);
		if (!preg_match('/\A[a-f0-9]{12}\z/', $keyId) || !preg_match('/\A[a-f0-9]{64}\z/', $fingerprint) || $expires < 1) {
			throw new InvalidArgumentException('Invalid paired key identifier, certificate fingerprint or expiry.');
		}
	}

	public static function validateNetwork(string $device, string $address, int $prefix, string $client, int $port): void {
		if (!InterfaceBinding::validDevice($device) || !PortRange::validPort($port)) {
			throw new InvalidArgumentException('Select a physical LAN interface and a TCP port from 1 to 65535.');
		}
		$network = LanAddress::network("$address/$prefix");
		$ip = IpLiteral::parse($client);
		if ($ip?->version() !== 4 || !$ip->isIpv4Unicast()) {
			throw new InvalidArgumentException('Enter a permitted IPv4 LAN peer or an aligned LAN subnet.');
		}
		[$base] = explode('/', $client, 2);
		if ($ip->prefix === null || $ip->prefix === 32) {
			if ($base !== $address && LanAddress::isHostOnNetwork($base, $network)) {
				return;
			}
		} elseif ($ip->prefix >= $prefix && $ip->isNetwork() && self::within($base, $address, $prefix)) {
			return;
		}
		throw new InvalidArgumentException('The permitted client must be a usable LAN peer or an aligned subnet inside this LAN.');
	}

	private static function within(string $peer, string $network, int $prefix): bool {
		return ((ip2long($peer) ^ ip2long($network)) & (-1 << (32 - $prefix))) === 0;
	}

	public static function binding(DOMDocument $doc): array {
		InterfaceBinding::internalDevices($doc, ['lan']);
		$lan = InterfaceBinding::forRole($doc, 'lan');
		[$address, $prefix] = $lan->configuredStaticIpv4();
		return [$lan->device, $address, (int)$prefix];
	}

	public static function propose(DOMDocument $doc, string $client, int $port, string $keyId, string $fingerprint, int $expires): self {
		[$device, $address, $prefix] = self::binding($doc);
		return new self($device, $address, $prefix, $client, $port, $keyId, $fingerprint, $expires);
	}

	public function withKey(string $id, int $expires): self {
		return new self($this->device, $this->address, $this->prefix, $this->client, $this->port, $id, $this->fingerprint, $expires);
	}

	public function liveListener(): array {
		return [$this->address, $this->port];
	}

	public function liveApproval(): string {
		return hash('sha256', json_encode(get_object_vars($this), JSON_THROW_ON_ERROR));
	}

	/** The paired console key only, until the pairing expires. */
	public function liveAllows(DOMDocument $doc, string $binding, int $now): bool {
		return $this->expires > $now && str_starts_with($binding, $this->keyId . '.')
			&& ApiIdentity::resume($doc, $binding, $now)?->allows(ApiPermission::Interfaces) === true;
	}

	public function sameApproval(?self $other): bool {
		return $other !== null && get_object_vars($this) === get_object_vars($other);
	}

	public function requireBinding(DOMDocument $doc): void {
		if (self::binding($doc) !== [$this->device, $this->address, $this->prefix]) {
			throw new InvalidArgumentException('The saved management LAN assignment changed. Review pairing on the physical console.');
		}
	}

	public function allowsClient(string $peer): bool {
		if ($peer === $this->address || !LanAddress::isHostOnNetwork($peer, LanAddress::network("$this->address/$this->prefix"))) {
			return false;
		}
		[$base, $prefix] = array_pad(explode('/', $this->client, 2), 2, 32);
		return self::within($peer, $base, (int)$prefix);
	}

	/** Read the saved approval independently of present interfaces, token expiry and listener state for console recovery. */
	public static function fromDocument(DOMDocument $doc): ?self {
		$nodes = (new DOMXPath($doc))->query('/freesense/*[local-name()="lan_management"]');
		if (!$nodes->length) {
			return null;
		}
		if ($nodes->length !== 1) {
			throw new InvalidArgumentException('Ambiguous LAN management approval.');
		}
		$fields = [];
		foreach (XmlFields::elements($nodes->item(0)) as $field) {
			if (isset($fields[$field->tagName])) {
				throw new InvalidArgumentException('Repeated LAN management setting.');
			}
			$fields[$field->tagName] = XmlFields::text($field);
		}
		$keys = ['device', 'address', 'prefix', 'client', 'port', 'keyId', 'fingerprint', 'expires'];
		if (count($fields) !== count($keys) || array_diff($keys, array_keys($fields))) {
			throw new InvalidArgumentException('Invalid LAN management settings.');
		}
		foreach (['prefix', 'port', 'expires'] as $key) {
			if (!ctype_digit($fields[$key]) || (string)(int)$fields[$key] !== $fields[$key]) {
				throw new InvalidArgumentException('Invalid numeric LAN management setting.');
			}
			$fields[$key] = (int)$fields[$key];
		}
		return new self(...$fields);
	}

	public function element(DOMDocument $doc): DOMElement {
		$node = $doc->createElement(self::SECTION);
		foreach (get_object_vars($this) as $key => $value) {
			$node->appendChild($doc->createElement($key, (string)$value));
		}
		return $node;
	}

	public function authenticate(DOMDocument $doc, string $header, int $now): ?ApiIdentity {
		try {
			if (!$this->sameApproval(self::fromDocument($doc)) || $this->expires <= $now ||
				!PairedStatusKey::present($doc, $this->keyId, $this->expires)) {
				return null;
			}
			$this->requireBinding($doc);
			$identity = ApiIdentity::authenticate($doc, $header, $now);
			return $identity !== null && $identity->usesKey($this->keyId)
				&& $identity->allows(ApiPermission::Interfaces) ? $identity : null;
		} catch (InvalidArgumentException) {
			return null;
		}
	}
}
