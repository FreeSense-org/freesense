<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Network\Gateways;

use DomainException;
use FreeSense\Config\PrivateFile;
use RuntimeException;

/** A single private rename switches the approved catalog and one rollback slot. Caller holds the config lock. */
final readonly class GatewayGroupJournal {
	private const int MAX_BYTES = 2097152;
	private string $path;

	public function __construct(string $directory) {
		$this->path = $directory.'/gateway-group-approval.json';
	}

	private static function revision(int $sequence, GatewayGroupGeneration $approved, ?GatewayGroupGeneration $previous): string {
		return hash('sha256',"freesense-gateway-group-journal-v1\n".$sequence."\n".$approved->digest."\n".($previous?->digest ?? ''));
	}

	public function read(): array {
		$bytes = PrivateFile::read($this->path,self::MAX_BYTES);
		if ($bytes === null) {
			$approved = GatewayGroupGeneration::empty();
			return ['sequence'=>0,'approved'=>$approved,'previous'=>null,'revision'=>self::revision(0,$approved,null)];
		}
		$data = json_decode($bytes,true,16,JSON_THROW_ON_ERROR);
		if (!is_array($data) || array_keys($data) !== ['sequence','approved','previous','revision']
			|| !is_int($data['sequence']) || $data['sequence'] < 1 || !is_string($data['revision'])) throw new RuntimeException('Invalid gateway group approval journal.');
		$approved = GatewayGroupGeneration::fromInput($data['approved']);
		$previous = GatewayGroupGeneration::fromInput($data['previous']);
		$revision = self::revision($data['sequence'],$approved,$previous);
		if ($approved->digest === $previous->digest || !hash_equals($data['revision'],$revision)) throw new RuntimeException('Gateway group approval checksum mismatch.');
		return ['sequence'=>$data['sequence'],'approved'=>$approved,'previous'=>$previous,'revision'=>$revision];
	}

	/** Read and compare the current record before computing the next generation inside the caller's transaction. */
	public function update(string $expected, callable $select): array {
		$record = $this->read();
		if (!hash_equals($record['revision'],$expected)) throw new DomainException('The approved gateway group catalog changed. Refresh before continuing.');
		$target = $select($record['approved'],$record['previous']);
		if (!$target instanceof GatewayGroupGeneration) throw new RuntimeException('A gateway group approval needs a validated generation.');
		if ($record['approved']->digest === $target->digest) return $record;
		if ($record['sequence'] === PHP_INT_MAX) throw new RuntimeException('The gateway group journal sequence is exhausted.');
		$sequence = $record['sequence'] + 1;
		$previous = $record['approved'];
		$revision = self::revision($sequence,$target,$previous);
		$data = ['sequence'=>$sequence,'approved'=>$target->input(),'previous'=>$previous->input(),'revision'=>$revision];
		$bytes = json_encode($data,JSON_THROW_ON_ERROR);
		if (strlen($bytes) > self::MAX_BYTES) throw new RuntimeException('Gateway group approval exceeds the durable size limit.');
		PrivateFile::replace($this->path,$bytes);
		return ['sequence'=>$sequence,'approved'=>$target,'previous'=>$previous,'revision'=>$revision];
	}
}
