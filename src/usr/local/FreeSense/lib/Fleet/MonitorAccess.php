<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DOMElement;
use DOMXPath;
use FreeSense\Config\XmlFields;
use RuntimeException;

/** Own only the Fleet monitor's passwordless owner, read-only token and membership receipt. */
final class MonitorAccess {
	private const string NAME = 'fleet-controller';
	private const string MARK = 'fleet-monitor-v1';
	private const string MANAGED = 'fleet-managed-v1';
	private const string CONSOLE = 'physical-lan-pairing';
	/* Stored API keys. A browser session (as ApiIdentity reads it) is served without the REST API switch, so enrolling
	 * enables nothing for it, and signing in to the join page must not block the join. */
	private const string STORED_KEYS = '/freesense/restapi/apitoken[not(session and string-length(expires) > 0)]';

	private static function one(DOMXPath $xp, string $path): ?DOMElement {
		$nodes = $xp->query($path);
		if ($nodes->length > 1) throw new RuntimeException('Ambiguous Fleet configuration.');
		return $nodes->item(0);
	}

	private static function append(DOMElement $parent, string $name, array $fields): DOMElement {
		$doc = $parent->ownerDocument;
		$row = $parent->appendChild($doc->createElement($name));
		foreach ($fields as $tag => $values) {
			foreach ((array)$values as $value) $row->appendChild($doc->createElement($tag))->appendChild($doc->createTextNode($value));
		}
		return $row;
	}

	private static function owner(): array {
		return ['name'=>self::NAME,'managed'=>self::MARK,'scope'=>'user','priv'=>['page-system-restapi-keys','api-status-read']];
	}

	private static function token(string $id, string $hash): array {
		return ['id'=>$id,'managed'=>self::MARK,'username'=>self::NAME,'hash'=>$hash,'scopes'=>'status:read','readonly'=>''];
	}

	private static function matches(DOMElement $node, array $fields): bool {
		$expected = array_map(static fn($values): array => (array)$values, $fields);
		$actual = [];
		foreach (XmlFields::elements($node) as $child) $actual[$child->tagName][] = XmlFields::text($child);
		ksort($actual); ksort($expected);
		return $node->attributes->length === 0 && $actual === $expected;
	}

	public static function preflight(DOMDocument $doc, string $id): void {
		if (!preg_match('/\A[a-f0-9]{12}\z/', $id)) throw new RuntimeException('Invalid Fleet key identifier.');
		$xp = new DOMXPath($doc);
		self::one($xp, '/freesense/system');
		self::one($xp, '/freesense/restapi');
		$enable = self::one($xp, '/freesense/restapi/enable');
		if (self::one($xp, '/freesense/fleet') !== null || self::one($xp, '/freesense/system/user[name="fleet-controller"]') !== null
			|| $xp->query('/freesense/restapi/apitoken[username="fleet-controller" or translate(id,"ABCDEF","abcdef")=' . DOMXPath::quote($id) . ']')->length
			|| ($enable === null && $xp->query(self::STORED_KEYS)->length)
			|| ($enable?->getAttribute('managed') === self::CONSOLE && $xp->query(self::STORED_KEYS . '[not(managed="physical-lan-pairing")]')->length)) {
			throw new RuntimeException('An existing Fleet identity or disabled API configuration conflicts with enrollment.');
		}
	}

	public static function install(DOMDocument $doc, array $public, string $id, string $hash): void {
		if (!preg_match('/\A[a-f0-9]{64}\z/', $hash)) throw new RuntimeException('Invalid Fleet key verifier.');
		self::preflight($doc, $id);
		$xp = new DOMXPath($doc);
		$api = self::one($xp, '/freesense/restapi') ?? self::append($doc->documentElement, 'restapi', []);
		$enable = self::one($xp, '/freesense/restapi/enable');
		if ($enable === null || $enable->getAttribute('managed') === self::CONSOLE) {
			($enable ?? self::append($api, 'enable', []))->setAttribute('managed', self::MARK);
		}
		self::append(self::one($xp, '/freesense/system') ?? self::append($doc->documentElement, 'system', []), 'user', self::owner());
		self::append($api, 'apitoken', self::token($id, $hash));
		self::append($doc->documentElement, 'fleet', ['managed'=>$public['role'] === 'managed' ? self::MANAGED : self::MARK,'credential'=>$id,...$public]);
	}

	public static function membership(DOMDocument $doc): ?array {
		$xp = new DOMXPath($doc);
		$member = self::one($xp, '/freesense/fleet');
		if ($member === null) return null;
		$mark = XmlFields::optionalText($member, 'managed');
		if (!in_array($mark,[self::MARK,self::MANAGED],true)) throw new RuntimeException('Fleet membership belongs to another owner.');
		$read = static fn(string $key): ?string => XmlFields::optionalText($member, $key);
		$id = $read('credential');
		$public = ['node'=>$read('node'), 'controller'=>$read('controller'), 'role'=>$read('role'), 'transport'=>$read('transport')];
		if (NodeCallback::fromDocument($doc) !== null) {
			$public['overlay_address'] = $read('overlay_address');
			$public['controller_overlay'] = $read('controller_overlay');
		}
		if (!is_string($id) || !preg_match('/\A[a-f0-9]{12}\z/', $id) || !is_string($public['node']) || !preg_match('/\Anode-[a-f0-9]{16}\z/', $public['node'])
			|| $public['role'] !== ($mark === self::MANAGED ? 'managed' : 'monitor') || !in_array($public['transport'], ['direct','tunnel'], true)
			|| !is_string($public['controller']) || !preg_match('~\Ahttps://[A-Za-z0-9.\[\]:-]{1,265}\z~', $public['controller'])
			|| !self::matches($member, ['managed'=>$mark,'credential'=>$id,...$public])) throw new RuntimeException('Invalid Fleet membership.');
		return ['public'=>$public,'id'=>$id];
	}

	public static function requireCredential(DOMDocument $doc, string $id, string $hash): void {
		$xp = new DOMXPath($doc);
		$user = self::one($xp, '/freesense/system/user[name="fleet-controller"]');
		$key = self::one($xp, '/freesense/restapi/apitoken[translate(id,"ABCDEF","abcdef")=' . DOMXPath::quote($id) . ']');
		if ($user === null || $key === null || !self::matches($user, self::owner()) || !self::matches($key, self::token($id, $hash))
			|| $xp->query('/freesense/restapi/apitoken[username="fleet-controller"]')->length !== 1 || self::one($xp, '/freesense/restapi/enable') === null) {
			throw new RuntimeException('The enrolled Fleet monitor credential has changed.');
		}
	}

	public static function active(DOMDocument $doc, string $id, string $hash): bool {
		try {
			$files = new NodeFiles(getenv('FREESENSE_CONFIG_DIR') ?: '/cf/conf/freesense');
			$identity = $files->identity();
			$member = self::membership($doc);
			if ($identity === null || ($identity['retiring'] ?? false) || $member === null
				|| $member['id'] !== $id || $identity['key_id'] !== $id || !hash_equals($identity['verifier'],$hash)
				|| $member['public']['role'] !== ($identity['membership']['role'] ?? 'monitor') || $member['public']['node'] !== $identity['membership']['node']) return false;
			self::requireCredential($doc,$id,$hash);
			return true;
		} catch (\Throwable) {
			return false;
		}
	}

	public static function retire(DOMDocument $doc, string $id, string $hash): void {
		self::requireCredential($doc, $id, $hash);
		$xp = new DOMXPath($doc);
		self::one($xp, '/freesense/restapi/apitoken[username="fleet-controller"]')->remove();
		self::one($xp, '/freesense/system/user[name="fleet-controller"]')->remove();
		self::one($xp, '/freesense/fleet')->remove();
		NodeDnsTemplate::release($doc);
		NodeTimeTemplate::release($doc);
		NodeSnmpTemplate::release($doc);
		NodeSyslogTemplate::release($doc);
		NodeNetworkListener::remove($doc);
		NodeUsers::release($doc);
		$enable = self::one($xp, '/freesense/restapi/enable');
		if ($enable->getAttribute('managed') === self::MARK) {
			if ($xp->query('/freesense/restapi/apitoken[managed="physical-lan-pairing" and username="freesense-console-status"]')->length) {
				$enable->setAttribute('managed',self::CONSOLE);
			} elseif (!$xp->query(self::STORED_KEYS)->length) {
				$enable->remove();
			}
		}
	}
}
