<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DomainException;
use FreeSense\Network\IpLiteral;
use FreeSense\Validation\TextFormat;

/** A membership grants one ULA host to each WireGuard identity. */
final readonly class OverlayPlan {
	public const string NODE = 'wgfleet0';
	public const string CONTROLLER = 'wgfctl0';
	public const int DEFAULT_PORT = 51830;

	private function __construct(public string $device, public string $address, public int $port,
		#[\SensitiveParameter] private string $privateKey, public array $peers) {}

	private static function key(mixed $value): string {
		if (!is_string($value) || !TextFormat::Key32->accepts($value) || base64_decode($value, true) === str_repeat("\0", 32)) {
			throw new DomainException('Invalid Fleet WireGuard identity.');
		}
		return $value;
	}

	private static function host(mixed $address): string {
		$packed = is_string($address) ? @inet_pton($address) : false;
		if ($packed === false || strlen($packed) !== 16 || $packed[0] !== "\xfd") {
			throw new DomainException('Invalid Fleet overlay address.');
		}
		return inet_ntop($packed);
	}

	public static function node(#[\SensitiveParameter] array $identity): self {
		if ($identity['retiring'] ?? false) throw new DomainException('Fleet membership has been retired.');
		$membership = $identity['membership'] ?? [];
		$local = self::host($membership['overlay'] ?? null);
		$allowed = $membership['allowed_ip'] ?? '';
		if (!is_string($allowed) || !str_ends_with($allowed, '/128')) throw new DomainException('Fleet requires one controller host.');
		$remote = self::host(substr($allowed, 0, -4));
		if ($remote === $local || substr(inet_pton($remote), 0, 8) !== substr(inet_pton($local), 0, 8)) {
			throw new DomainException('Invalid Fleet controller host.');
		}
		$endpoint = $membership['endpoint'] ?? '';
		if (!is_string($endpoint) || !preg_match('/\A(\[[a-fA-F0-9:]+\]|[a-zA-Z0-9.-]{1,253}):([1-9][0-9]{0,4})\z/', $endpoint, $parts)
			|| (int)$parts[2] > 65535) throw new DomainException('Invalid Fleet controller endpoint.');
		$address = trim($parts[1], '[]');
		$literal = IpLiteral::parse($address);
		if ($literal === null ? (!TextFormat::Hostname->accepts($address) || str_starts_with($parts[1], '['))
			: (!$literal->isBindHost() || (($literal->version() === 6) !== str_starts_with($parts[1], '[')))) {
			throw new DomainException('Invalid Fleet controller endpoint.');
		}
		$key = self::key($membership['controller_key'] ?? null);
		$plan = new self(self::NODE, $local, 0, self::key($identity['local_private_key'] ?? null), [$key=>['host'=>$remote, 'endpoint'=>$endpoint]]);
		if ($key === $plan->publicKey()) throw new DomainException('Fleet peer uses the local identity.');
		return $plan;
	}

	public static function controller(#[\SensitiveParameter] array $db, int $port): self {
		if ($port < 1 || $port > 65535) throw new DomainException('Invalid Fleet tunnel port.');
		$identity = $db['identity'] ?? [];
		$prefix = $identity['prefix'] ?? '';
		if (!is_string($prefix) || !preg_match('/\Afd[a-f0-9]{14}\z/', $prefix)) throw new DomainException('Invalid Fleet overlay allocation.');
		$network = hex2bin($prefix) . str_repeat("\0", 6);
		$hosts = [];
		$peers = [];
		$localKey = self::key($identity['public'] ?? null);
		foreach ($db['nodes'] as $node) {
			$host = $node['host'] ?? null;
			$key = self::key($node['public'] ?? null);
			if (!is_int($host) || $host < 2 || $host > 65535 || isset($hosts[$host]) || isset($peers[$key]) || $key === $localKey) {
				throw new DomainException('Fleet peer identities and hosts must be unique.');
			}
			$hosts[$host] = true;
			$peers[$key] = ['host'=>inet_ntop($network . pack('n', $host)), 'endpoint'=>null];
		}
		$plan = new self(self::CONTROLLER, inet_ntop($network . pack('n', 1)), $port, self::key($identity['private'] ?? null), $peers);
		if ($plan->publicKey() !== $localKey) throw new DomainException('Fleet controller identity mismatch.');
		return $plan;
	}

	public function publicKey(): string {
		return base64_encode(sodium_crypto_scalarmult_base(base64_decode($this->privateKey, true)));
	}

	public function receipt(): array {
		return ['device'=>$this->device,'address'=>$this->address,'port'=>$this->port,'public'=>$this->publicKey(),'peers'=>$this->peers];
	}

	/** Restore only peers whose exact membership is still authorized after a failed addition. */
	public function previous(array $receipt): ?self {
		$peers = $receipt['peers'] ?? null;
		if (!is_array($peers) || count($peers) >= count($this->peers)) return null;
		foreach ($peers as $key=>$peer) if (($this->peers[$key] ?? null) !== $peer) return null;
		$previous = new self($this->device, $this->address, $this->port, $this->privateKey, $peers);
		return $previous->receipt() === $receipt ? $previous : null;
	}

	/** Only written inside the protected runtime directory for wg syncconf. */
	public function configuration(): string {
		$config = "[Interface]\nPrivateKey = " . $this->privateKey . "\n";
		if ($this->port !== 0) $config .= "ListenPort = " . $this->port . "\n";
		foreach ($this->peers as $public=>$peer) {
			$config .= "\n[Peer]\nPublicKey = $public\nAllowedIPs = " . $peer['host'] . "/128\n";
			if ($peer['endpoint'] !== null) $config .= "Endpoint = " . $peer['endpoint'] . "\nPersistentKeepalive = 25\n";
		}
		return $config;
	}
}
