<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Routing;

use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\Network\IpLiteral;
use Closure;
use FreeSense\System\Native\NetworkFacts;
use FreeSense\System\Native\SystemInfo;
use RuntimeException;

/** Project live FIB 0 records for an authenticated operator independently of ownership or boot receipts. */
final readonly class KernelRouteTable {
	public function __construct(private ?Closure $entries = null, private RouteNameLookup $names = new RouteNameLookup(), private NetworkFacts $facts = new SystemInfo()) {}

	private static function literal(string $text, int $family): ?IpLiteral {
		[$host,$bits] = array_pad(explode('/',$text,2),2,null);
		[$host,$zone] = array_pad(explode('%',$host,2),2,null);
		$ip = IpLiteral::parse($host . ($bits === null ? '' : '/'.$bits));
		if ($ip === null || $ip->version()!==$family || ($zone !== null && ($family!==6 || !SnapshotCollector::validDevice($zone)))) return null;
		return $ip;
	}

	private static function project(array $raw, int $family): array {
		$destination = $raw['destination'] ?? null;
		$gateway = $raw['gateway'] ?? null;
		$device = $raw['interface-name'] ?? null;
		$flags = $raw['flags'] ?? null;
		if (!is_string($destination) || strlen($destination)>68 || !is_string($gateway) || strlen($gateway)>68
			|| !is_string($device) || !SnapshotCollector::validDevice($device) || !is_string($flags) || !preg_match('/\A[A-Za-z0-9!]{0,32}\z/',$flags)) {
			throw new RuntimeException('Unrecognized routing table entry.');
		}
		$isDefault = in_array($destination, ['default',$family === 4 ? '0.0.0.0/0':'::/0'],true);
		$ip = self::literal($isDefault ? ($family===4 ? '0.0.0.0/0':'::/0') : $destination, $family);
		if ($ip === null || (self::literal($gateway,$family)===null && !preg_match('/\A(?:link#[0-9]{1,10}|(?:[a-f0-9]{2}:){5}[a-f0-9]{2})\z/i',$gateway))) {
			throw new RuntimeException('Unrecognized numeric route address.');
		}
		$metrics=[];
		foreach (['nhop-kidx'=>'nextHop','metric'=>'metric','weight'=>'weight','mtu'=>'mtu'] as $key=>$label) {
			$value=$raw[$key]??null;
			if ($value!==null && (!is_int($value) || $value<0)) throw new RuntimeException('Unrecognized route metric.');
			$metrics[$label]=$value;
		}
		return [['destination'=>$isDefault ? 'default' : $destination,'gateway'=>$gateway,'device'=>$device,'flags'=>$flags]+$metrics,$ip];
	}

	public function read(RouteTableFilter $filter): array {
		$entries = $this->entries === null ? (new IpRouteTable($filter->family, $this->facts))->entries(0, wide:true) : ($this->entries)($filter->family);
		$rows=$defaults=$devices=[];
		$matched=0;
		foreach ($entries as $entry) {
			if (!is_array($entry)) throw new RuntimeException('Unrecognized routing table entry.');
			[$row,$destination]=self::project($entry,$filter->family);
			$devices[$row['device']]=true;
			if ($row['destination']==='default') $defaults[$row['gateway']]=true;
			if (!$filter->matches($row,$destination)) continue;
			++$matched;
			if (count($rows)<$filter->limit) $rows[]=$row;
		}
		return ($filter->resolve ? $this->names->annotate($rows) : ['rows'=>$rows]) +
			['family'=>$filter->family,'fib'=>0,'total'=>count($entries),'matched'=>$matched,
			'devices'=>array_keys($devices),'defaults'=>array_keys($defaults),'truncated'=>$matched>count($rows)];
	}
}
