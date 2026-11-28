<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Interfaces;

use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;

/** The operator-facing group name, membership and stable firewall reference. */
final readonly class InterfaceGroup {
	public const array RESERVED_NAMES = [
		'_loopback4_', '_loopback6_', 'all', 'allowopts', 'altq', 'anchor', 'antispoof', 'any', 'arrow',
		'bandwidth', 'binat', 'binatanchor', 'bitmask', 'block', 'blockpolicy', 'bogons', 'buckets', 'cbq',
		'code', 'codel', 'codelq', 'crop', 'debug', 'divertreply', 'divertto', 'dnpipe', 'dnqueue', 'drop',
		'dropovl', 'duptoicmptype', 'egress', 'error', 'ether', 'failpolicy', 'fairq', 'fastroute', 'file',
		'filename', 'fingerprints', 'flags', 'floating', 'flush', 'for', 'fragcrop', 'fragdrop', 'fragment',
		'from', 'global', 'group', 'hfsc', 'hogs', 'hostid', 'icmp6type', 'ifboundmaxmss', 'in', 'include',
		'inet', 'interval', 'ipsec', 'keep', 'keepcounters', 'l2tp', 'label', 'lan', 'limit', 'linkshare',
		'lo', 'load', 'log', 'loginterface', 'mapeportset', 'match', 'max', 'maximummin', 'maxsrcconn',
		'maxsrcconnrate', 'maxsrcnodes', 'maxsrcstates', 'minttl', 'modulate', 'nat', 'natanchornodf',
		'negate_networks', 'no', 'noroute', 'nosync', 'on', 'openvpn', 'optimization', 'os', 'out',
		'overload', 'pass', 'port', 'pppoe', 'pptp', 'prio', 'priority', 'priq', 'probability', 'proto',
		'qlimit', 'queue', 'quick', 'random', 'rdr', 'realtime', 'reassemble', 'replyto', 'return',
		'ridentifier', 'route', 'rtable', 'rule', 'scrub', 'set', 'settos', 'skip', 'sloppy', 'snort2c',
		'sourcehash', 'sshguard', 'state', 'statepolicy', 'staticport', 'stickyaddress', 'syncookies',
		'synproxy', 'table', 'tag', 'tagged', 'target', 'tbrsize', 'timeout', 'to', 'tonatsubnets', 'tos',
		'ttl', 'upperlimit', 'urpffailed', 'user', 'virusprot', 'vpn_networks', 'wan'
	];

	public static function validName(string $name): bool {
		$folded = strtolower($name);
		return preg_match('/\A[A-Za-z_](?:[A-Za-z0-9_]{0,13}[A-Za-z_])?\z/', $name) === 1
			&& !str_starts_with($folded, 'pkg_') && !str_starts_with($folded, 'fs_')
			&& !in_array($folded, self::RESERVED_NAMES, true);
	}

	public function __construct(public string $id, public string $name, public string $description, public array $members) {
		if (!TextFormat::Identifier128->accepts($id)) {
			throw new InvalidField('id', 'Select a valid interface group.');
		}
		if (!self::validName($name)) {
			throw new InvalidField('name', 'Choose an available group name of up to 15 letters, digits or underscores. Start and end with a letter or underscore.');
		}
		if (strlen($description) > 255 || !TextFormat::PrintableLine->accepts($description)) {
			throw new InvalidField('description', 'Use a single line of up to 255 bytes.');
		}
		if (!array_is_list($members) || count($members) > 128) {
			throw new InvalidField('members', 'Choose an ordered list of up to 128 assigned interfaces.');
		}
		$seen = [];
		foreach ($members as $role) {
			if (!is_string($role) || !InterfaceBinding::validRole($role) || isset($seen[$role])) {
				throw new InvalidField('members', 'Choose each assigned interface once.');
			}
			$seen[$role] = true;
		}
	}

	public function record(): array {
		return ['id' => $this->id, 'name' => $this->name, 'description' => $this->description, 'members' => $this->members];
	}
}
