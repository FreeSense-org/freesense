<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DomainException;
use FreeSense\Config\PrivateFile;
use FreeSense\Validation\InvalidField;
use FreeSense\Validation\TextFormat;
use RuntimeException;

/** Local emergency control. Call status and change with the current configuration locked. The enrollment binding is never exported. */
final class NodeChangePause {
	public const string FILE = '/change-pause.json';

	public static function status(NodeFiles $files,DOMDocument $doc,?int $now=null): array {
		$now ??= time();
		$binding=$files->managedBinding($doc);
		$active=false; $fault=false; $until=null; $reason=null; $by=null; $raw=null;
		try {
			$raw=$files->read($files->directory.self::FILE);
			if ($raw!==null) {
				$row=json_decode($raw,true,5,JSON_THROW_ON_ERROR);
				if (!is_array($row) || !is_string($row['binding'] ?? null) || !preg_match('/\A[a-f0-9]{64}\z/',$row['binding'])
					|| !is_string($row['nonce'] ?? null) || !preg_match('/\A[a-f0-9]{32}\z/',$row['nonce'])
					|| !is_int($row['since'] ?? null) || !is_int($row['until'] ?? null) || $row['since']<1 || !is_string($row['by'] ?? null)
					|| !is_string($row['reason'] ?? null) || strlen($row['reason'])>200 || !TextFormat::PrintableLine->accepts($row['by'])
					|| ($row['until']!==0 && ($row['until'] <= $row['since'] || $row['until']-$row['since']>86400 || strlen($row['reason'])<3
						|| !TextFormat::PrintableLine->accepts($row['reason'])))) throw new RuntimeException('Invalid local suspension record.');
				if ($binding!==null && hash_equals($binding,$row['binding']) && $row['until']>$now) {
					$active=true; $until=$row['until']; $reason=$row['reason']; $by=$row['by'];
				}
			}
		} catch (RuntimeException|\JsonException) {
			// A damaged private record must keep writes closed. A local full administrator can reset it after review.
			$fault=$binding!==null; $active=$fault;
		}
		return ['active'=>$active,'fault'=>$fault,'until'=>$until,'remaining'=>$until===null?0:max(0,$until-$now),'reason'=>$reason,'by'=>$by,
			'revision'=>hash('sha256',json_encode([$binding,hash('sha256',$raw ?? ''),$active,$fault],JSON_THROW_ON_ERROR))];
	}

	public static function detach(NodeFiles $files): void {
		$path=$files->directory.self::FILE;
		try { $files->remove($path); }
		catch (RuntimeException $error) {
			if (!is_file($path) && !is_link($path)) throw $error;
			\FreeSense\System\PrivateServiceState::requireDirectory($files->directory);
			// Replace only this fixed directory entry, without following a damaged link or reading its contents.
			PrivateFile::replace($path,'retired');
			$files->remove($path);
		}
	}

	public static function change(NodeFiles $files,DOMDocument $doc,string $revision,string $actor,?int $hours,string $reason='',?int $now=null): array {
		$now ??= time();
		$binding=$files->managedBinding($doc) ?? throw new DomainException('A current managed enrollment is required.');
		$current=self::status($files,$doc,$now);
		if (!hash_equals($current['revision'],$revision) || ($hours===null)!==$current['active']) throw new DomainException('The local suspension changed. Review it again.');
		$reason=trim($reason);
		if ($hours!==null) {
			if ($hours<1 || $hours>24) throw new InvalidField('hours','Choose a suspension of 1 to 24 hours.');
			if (strlen($reason)<3 || strlen($reason)>200 || !TextFormat::PrintableLine->accepts($reason)) throw new InvalidField('reason','Enter a reason of 3 to 200 bytes on one line.');
		}
		$until=$hours===null ? 0 : $now+$hours*3600;
		PrivateFile::replace($files->directory.self::FILE,json_encode(['binding'=>$binding,'nonce'=>bin2hex(random_bytes(16)),'since'=>$now,
			'until'=>$until,'by'=>$actor,'reason'=>$hours===null?'':$reason],JSON_THROW_ON_ERROR));
		syslog(LOG_AUTH|LOG_NOTICE,$hours===null ? 'FreeSense Fleet: controller changes resumed by '.$actor : 'FreeSense Fleet: controller changes suspended by '.$actor.' until '.gmdate('c',$until));
		return ['active'=>$until!==0,'until'=>$until ?: null];
	}
}
