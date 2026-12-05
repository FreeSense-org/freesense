<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DOMXPath;
use FreeSense\Auth\ApiIdentity;
use FreeSense\Auth\ApiPermission;
use FreeSense\Firewall\Activation\SavedCandidate;
use InvalidArgumentException;
use RuntimeException;

/** The public callback tuple shared by the firewall, TLS listener and credential checks. */
final readonly class NodeCallback {
	public const string ID = 'fleet-node';
	public const string USERS_PREVIEW = '/api/v1/packages/fleet-users/preview';
	public const string USERS_APPLY = '/api/v1/packages/fleet-users/apply';
	public const string BACKUP_PATH = '/api/v1/packages/fleet-backup';
	public const string TIME_PATH = '/api/v1/packages/fleet-time';
	public const string DNS_PATH = '/api/v1/packages/fleet-dns';
	public const string SNMP_PATH = '/api/v1/packages/fleet-snmp';
	public const string SYSLOG_PATH = '/api/v1/packages/fleet-syslog';
	public const string VAULT_PATH = '/api/v1/packages/fleet-vault';
	public const int PORT = 8444;
	public const string PATH = '/api/v1/packages/fleet-heartbeat';

	/** Every request resolves the actual enrolled principal, then applies the narrower Fleet operation grant. */
	public static function authorizes(DOMDocument $doc, #[\SensitiveParameter] string $auth, bool $dns): bool {
		$identity = ApiIdentity::authenticate($doc,$auth,time());
		if ($identity?->username !== 'fleet-controller' || !$identity->allows(ApiPermission::Interfaces)) return false;
		$member = MonitorAccess::membership($doc);
		return $member !== null && $identity->usesKey($member['id']) && (!$dns || $member['public']['role'] === 'managed');
	}

	private function __construct(public string $address, public string $peer) {}

	public static function fromDocument(DOMDocument $doc): ?self {
		$xp = new DOMXPath($doc);
		if ((int)$xp->evaluate('count(/freesense/fleet)') !== 1 || !$xp->evaluate('boolean(/freesense/fleet[managed="fleet-monitor-v1" or managed="fleet-managed-v1"])')) return null;
		$address = (string)$xp->evaluate('string(/freesense/fleet/overlay_address)');
		$peer = (string)$xp->evaluate('string(/freesense/fleet/controller_overlay)');
		if ($address === '' && $peer === '') return null;
		return self::fromHosts($address,$peer);
	}

	private static function fromHosts(string $address, string $peer): self {
		foreach ([$address, $peer] as $host) {
			$packed = @inet_pton($host);
			if ($packed === false || strlen($packed) !== 16 || $packed[0] !== "\xfd") {
				throw new InvalidArgumentException('Invalid Fleet overlay address.');
			}
		}
		if (inet_pton($peer) === inet_pton($address) || substr(inet_pton($peer), 0, 8) !== substr(inet_pton($address), 0, 8)) {
			throw new InvalidArgumentException('Invalid Fleet overlay peer.');
		}
		return new self(inet_ntop(inet_pton($address)), inet_ntop(inet_pton($peer)));
	}

	public static function requireExactPermit(array $target): void {
		$source = $target['sources'][0] ?? null;
		$to = $target['to']['inet6'] ?? null;
		if (!is_string($to) || !is_string($source) || !str_ends_with($source,'/128')
			|| self::fromHosts($to,substr($source,0,-4))->permit() !== $target) {
			throw new InvalidArgumentException('Invalid confirmed Fleet callback permit.');
		}
	}

	public function permit(): array {
		return ['id'=>self::ID, 'device'=>OverlayPlan::NODE, 'port'=>self::PORT,
			'to'=>['inet6'=>$this->address], 'sources'=>[$this->peer . '/128']];
	}

	public function requirePermit(SavedCandidate $active): void {
		if ($active->pfOptions->filterDisabled || !in_array($this->permit(), $active->apiListeners?->input ?? [], true)) {
			throw new RuntimeException('Review and confirm the System firewall policy for this Fleet callback.');
		}
	}
}
