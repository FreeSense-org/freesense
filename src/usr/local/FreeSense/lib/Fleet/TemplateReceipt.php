<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use DOMDocument;
use DOMElement;
use DOMXPath;
use DomainException;
use FreeSense\Config\ConfigurationDocument;
use InvalidArgumentException;
use RuntimeException;

/** Ownership of selected fields follows their exact XML and enrollment; apply and runtime rollback use the node writer lock. */
final class TemplateReceipt {
	private static function digest(array $value): string {
		return hash('sha256',json_encode($value,JSON_THROW_ON_ERROR));
	}

	private static function receipt(DOMDocument $doc,string $tag): ?DOMElement {
		$claims=(new DOMXPath($doc))->query('/freesense/'.$tag);
		if ($claims->length>1) throw new DomainException('Ambiguous Fleet template ownership.');
		return $claims->item(0);
	}

	public static function release(DOMDocument $doc,string $tag): void { self::receipt($doc,$tag)?->remove(); }

	public static function observation(DOMDocument $doc,string $node,string $tag,array $fields,bool $conflict): array {
		$hash=self::digest(array_map($doc->saveXML(...),$fields));
		$receipt=self::receipt($doc,$tag);
		$owner=$receipt?->getAttribute('template');
		if ($receipt!==null && ($receipt->attributes->length!==5 || $receipt->hasChildNodes() || $receipt->getAttribute('node')!==$node
			|| !preg_match('/\A[a-f0-9]{64}\z/',$receipt->getAttribute('request')) || !preg_match('/\A[a-f0-9]{32}\z/',$receipt->getAttribute('operation'))
			|| !preg_match('/\A[a-f0-9]{32}\z/',$owner) || !hash_equals($receipt->getAttribute('applied'),$hash))) $conflict=true;
		return ['revision'=>self::digest([$node,$hash,$receipt===null?null:$doc->saveXML($receipt)]),'owner'=>$owner,'conflict'=>$conflict];
	}

	public static function authorize(DOMDocument $doc,string $tag,array $before,array $body): ?string {
		foreach (['revision'=>64,'template'=>32,'operation'=>32] as $key=>$size) {
			if (!is_string($body[$key] ?? null) || strlen($body[$key])!==$size || !preg_match('/\A[a-f0-9]+\z/',$body[$key])) throw new InvalidArgumentException('Invalid Fleet template identifier.');
		}
		if ($before['conflict'] || ($before['owner']!==null && $before['owner']!==$body['template'])) throw new DomainException('Template settings require local review.');
		ksort($body);$request=self::digest($body);
		$receipt=self::receipt($doc,$tag);
		if ($receipt?->getAttribute('operation')===$body['operation']) {
			if (!hash_equals($receipt->getAttribute('request'),$request)) throw new DomainException('The operation has changed.');
			return null;
		}
		if ($before['revision']!==$body['revision']) throw new DomainException('Preview the current template settings.');
		return $request;
	}

	public static function record(DOMDocument $doc,string $node,string $tag,array $fields,array $body,string $request): void {
		$receipt=self::receipt($doc,$tag) ?? $doc->documentElement->appendChild($doc->createElement($tag));
		$hash=self::digest(array_map($doc->saveXML(...),$fields));
		foreach (['node'=>$node,'template'=>$body['template'],'operation'=>$body['operation'],'request'=>$request,'applied'=>$hash] as $key=>$value) $receipt->setAttribute($key,$value);
	}

	public static function commit(DOMDocument $doc,string $before,Closure $save,Closure $edit,Closure $runtime,bool $verifyBeforeSave=false): array {
		$old=$doc->saveXML();
		$values=$edit();
		$next=$doc->saveXML();
		$changed=$old!==$next;
		if ($verifyBeforeSave && !$changed) return $values;
		if (!$verifyBeforeSave && $changed) $save($next);
		try {
			if (!$runtime($doc)) throw new RuntimeException('Runtime settings did not confirm the requested configuration.');
			// A persisted time receipt must also prove that the local service accepted the change.
			if ($verifyBeforeSave && $changed) $save($next);
		} catch (\Throwable $error) {
			try {
				if ($changed) $save($before);
			} finally {
				if (!$runtime(ConfigurationDocument::parse($before))) throw new RuntimeException('Local configuration recovery requires attention.',previous:$error);
			}
			throw $error;
		}
		return $values;
	}
}
