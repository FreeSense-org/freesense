<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use DOMDocument;
use DOMXPath;
use FreeSense\Config\Backup\BackupBuilder;
use FreeSense\Config\ConfigurationDocument;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Config\PrivateFile;
use InvalidArgumentException;
use LengthException;
use RuntimeException;

/** Local consent to export the configuration, including credentials, is bound to the private managed enrollment. */
final class NodeBackup {
	public const int MAX_BYTES = 4194304;
	public const int RESPONSE_LIMIT = 5600256;

	public static function enabled(NodeFiles $files, DOMDocument $doc): bool {
		$consent = $files->read($files->directory . '/backup-consent');
		return $consent !== null && hash_equals($consent,$files->managedBinding($doc) ?? '');
	}

	public static function status(NodeFiles $files, DOMDocument $doc): ?array {
		$binding = $files->managedBinding($doc);
		if ($binding === null) return null;
		$member = MonitorAccess::membership($doc);
		$enabled = hash_equals($binding,$files->read($files->directory . '/backup-consent') ?? '');
		return ['controller'=>$member['public']['controller'],'node'=>$member['public']['node'],'enabled'=>$enabled,
			'revision'=>hash('sha256',$binding . ($enabled ? '.1' : '.0'))];
	}

	public static function enable(NodeFiles $files, DOMDocument $doc): void {
		$binding = $files->managedBinding($doc) ?? throw new InvalidArgumentException('Backup export requires the current managed Fleet enrollment.');
		PrivateFile::replace($files->directory . '/backup-consent',$binding);
	}

	public static function disable(NodeFiles $files): void {
		$files->remove($files->directory . '/backup-consent');
	}

	public static function requireFull(DOMDocument $doc, string $expectedNode): void {
		$member = MonitorAccess::membership($doc);
		if ($doc->documentElement->hasAttribute('area') || (new DOMXPath($doc))->query('/freesense/backupdata')->length
			|| $member === null || $member['public']['role'] !== 'managed' || $member['public']['node'] !== $expectedNode) {
			throw new InvalidArgumentException('Invalid Fleet configuration backup or node identity.');
		}
	}

	/** The caller holds the writer lock while authorizing and reading the exact committed XML. */
	public static function export(ConfigurationStore $store, DOMDocument $doc, string $expectedNode): array {
		if (!self::enabled(new NodeFiles($store->directory),$doc)) throw new RuntimeException('Fleet backup export consent is required.');
		self::requireFull($doc,$expectedNode);
		$xml = $store->read();
		if (strlen($xml) > self::MAX_BYTES) throw new LengthException('The Fleet backup exceeds the configured transfer limit.');
		$file = (new BackupBuilder())->build($xml,null,[],time());
		return ['node'=>$expectedNode,'format'=>ConfigurationDocument::FORMAT,'bytes'=>strlen($file['content']),
			'sha256'=>hash('sha256',$file['content']),'content'=>base64_encode($file['content'])];
	}

	public static function unpack(#[\SensitiveParameter] object $values, string $expectedNode): string {
		$keys = array_keys(get_object_vars($values));
		sort($keys);
		if ($keys !== ['bytes','content','format','node','sha256'] || $values->node !== $expectedNode || $values->format !== ConfigurationDocument::FORMAT
			|| !is_int($values->bytes) || $values->bytes < 1 || $values->bytes > self::MAX_BYTES
			|| !is_string($values->sha256) || !preg_match('/\A[a-f0-9]{64}\z/',$values->sha256)
			|| !is_string($values->content) || strlen($values->content) !== intdiv($values->bytes + 2,3) * 4) throw new InvalidArgumentException('Invalid Fleet backup envelope.');
		$xml = base64_decode($values->content,true);
		if ($xml === false || strlen($xml) !== $values->bytes || !hash_equals($values->sha256,hash('sha256',$xml))
			|| base64_encode($xml) !== $values->content) throw new InvalidArgumentException('Fleet backup integrity check failed.');
		self::requireFull(ConfigurationDocument::parse($xml),$expectedNode);
		return $xml;
	}
}
