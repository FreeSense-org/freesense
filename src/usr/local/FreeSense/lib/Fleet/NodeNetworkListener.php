<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DOMXPath;
use FreeSense\Firewall\Activation\SavedCandidate;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\InterfaceSnapshot;
use FreeSense\Network\IpLiteral;
use InvalidArgumentException;
use RuntimeException;

/** An optional node endpoint admits a single controller address on one named interface. */
final readonly class NodeNetworkListener {
	private function __construct(public string $method, public string $device, public string $address, public string $peer, public bool $managed) {}

	public static function host(string $method, string $address): string {
		$ip = IpLiteral::parse($address);
		if (!in_array($method,['direct','tailscale'],true) || $ip === null || $ip->prefix !== null || !$ip->isIpv4Unicast()
			|| $ip->overlaps(IpLiteral::parse('169.254.0.0/16'))
			|| ($method === 'tailscale' && !$ip->overlaps(IpLiteral::parse('100.64.0.0/10')))) throw new InvalidArgumentException('Choose a unicast IPv4 address for the selected network.');
		return $ip->selector();
	}

	private static function fromFields(string $method, string $device, string $address, string $peer, bool $managed): self {
		$address = self::host($method,$address);
		$peer = self::host($method,$peer);
		if ($address === $peer || !InterfaceBinding::validDevice($device)
			|| (($method === 'tailscale') !== ($device === 'tailscale0'))) throw new InvalidArgumentException('Invalid Fleet listener interface or controller address.');
		return new self($method,$device,$address,$peer,$managed);
	}

	public static function configure(DOMDocument $doc, string $method, string $address, string $peer, bool $managed): void {
		$member = MonitorAccess::membership($doc);
		if ($member === null || NodeCallback::fromDocument($doc) === null || ($managed && $member['public']['role'] !== 'managed')) throw new InvalidArgumentException('Choose an active enrollment with the required Fleet role.');
		$device = 'tailscale0';
		if ($method === 'direct') {
			$lan = InterfaceBinding::forRole($doc,'lan');
			if ($lan->configuredStaticIpv4()[0] !== $address) throw new InvalidArgumentException('Choose the enrolled firewall\'s configured static LAN IPv4 address.');
			$device = $lan->device;
		}
		$settings = self::fromFields($method,$device,$address,$peer,$managed);
		self::remove($doc);
		$node = $doc->documentElement->appendChild($doc->createElement('fleetnetwork'));
		foreach (['credential'=>$member['id'],'node'=>$member['public']['node'],'method'=>$method,'device'=>$device,'address'=>$settings->address,
			'peer'=>$settings->peer,'scope'=>$managed ? 'managed' : 'monitor'] as $name=>$value) $node->setAttribute($name,$value);
	}

	public static function remove(DOMDocument $doc): void {
		$nodes = (new DOMXPath($doc))->query('/freesense/fleetnetwork');
		if ($nodes->length > 1) throw new InvalidArgumentException('Ambiguous Fleet listener configuration.');
		$nodes->item(0)?->remove();
	}

	public static function fromDocument(DOMDocument $doc): ?self {
		$nodes = (new DOMXPath($doc))->query('/freesense/fleetnetwork');
		if (!$nodes->length) return null;
		$node = $nodes->item(0);
		$member = MonitorAccess::membership($doc);
		if ($nodes->length !== 1 || $member === null || $node->attributes->length !== 7 || $node->hasChildNodes()
			|| $node->getAttribute('credential') !== $member['id'] || $node->getAttribute('node') !== $member['public']['node']) return null;
		$scope = $node->getAttribute('scope');
		if (!in_array($scope,['monitor','managed'],true) || ($scope === 'managed' && $member['public']['role'] !== 'managed')) return null;
		$listener = self::fromFields($node->getAttribute('method'),$node->getAttribute('device'),$node->getAttribute('address'),$node->getAttribute('peer'),$scope === 'managed');
		if ($listener->method === 'direct') {
			try {
				$lan = InterfaceBinding::forRole($doc,'lan');
				if ($lan->device !== $listener->device || $lan->configuredStaticIpv4()[0] !== $listener->address) return null;
			} catch (InvalidArgumentException) {
				return null;
			}
		}
		return $listener;
	}

	public static function revision(DOMDocument $doc): string {
		$xp = new DOMXPath($doc);
		$member = MonitorAccess::membership($doc);
		$node = $xp->query('/freesense/fleetnetwork')->item(0);
		return hash('sha256',json_encode([$member['id'] ?? null,$member['public']['node'] ?? null,$node === null ? null : $doc->saveXML($node)],JSON_THROW_ON_ERROR));
	}

	public function verifyAddresses(array $rows): void {
		$hosts = [];
		foreach (InterfaceSnapshot::fromRows($rows)->devices as $name=>$device) {
			foreach ($device['inet'] as $address) {
				if ($address['address'] === $this->peer) throw new RuntimeException('The enrolled controller must be a remote peer.');
				if ($address['address'] === $this->address) $hosts[] = $name;
			}
		}
		if ($hosts !== [$this->device]) throw new RuntimeException('The selected Fleet address is unavailable on the approved interface.');
	}

	public function permit(): array {
		return ['id'=>'fleet-' . $this->method,'device'=>$this->device,'port'=>NodeCallback::PORT,'to'=>['inet'=>$this->address],'sources'=>[$this->peer . '/32']];
	}

	public static function requireExactPermit(array $permit): void {
		$source = $permit['sources'][0] ?? null;
		if (!is_string($source) || !str_ends_with($source,'/32') || self::fromFields(substr($permit['id'],6),$permit['device'] ?? '',
			$permit['to']['inet'] ?? '',substr($source,0,-3),false)->permit() !== $permit) throw new InvalidArgumentException('Invalid Fleet network permit.');
	}

	public function requirePermit(SavedCandidate $active): void {
		if ($active->pfOptions->filterDisabled || !in_array($this->permit(),$active->apiListeners?->input ?? [],true)) throw new RuntimeException('Confirm the exact Fleet network permit before enabling the listener.');
	}
}
