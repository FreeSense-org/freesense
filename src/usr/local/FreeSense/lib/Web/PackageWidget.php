<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Web;

use FreeSense\Auth\{ApiIdentity,ApiPermission};
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;

/** An optional widget uses exactly its registered page's read grant, provider, path and browser module. */
final class PackageWidget {
	public const array SIZES=['sm','md','lg','xl','full'];

	public static function storedType(mixed $type): bool {
		return is_string($type) && preg_match('/\Apkg-[a-z][a-z0-9-]{0,47}\z/',$type)===1;
	}

	public static function parse(mixed $widget,?string $module): ?array {
		if ($widget===null) return null;
		if (!$widget instanceof \stdClass || $module===null || array_diff(array_keys(get_object_vars($widget)),['title','description','category','size','sizes','every'])) {
			throw new InvalidArgumentException('A dashboard widget needs a registered package page and module.');
		}
		foreach (['title'=>48,'description'=>160] as $key=>$limit) {
			$text=$widget->$key??null;
			if (!is_string($text) || trim($text)==='' || strlen($text)>$limit || !TextFormat::PrintableLine->accepts($text)) {
				throw new InvalidArgumentException('Invalid package widget label.');
			}
		}
		$sizes=$widget->sizes??null;
		if (!is_array($sizes) || !array_is_list($sizes) || count($sizes)<1 || count($sizes)>count(self::SIZES)
			|| !array_all($sizes,static fn(mixed $size):bool=>in_array($size,self::SIZES,true)) || count(array_unique($sizes))!==count($sizes)
			|| !in_array($widget->size??null,$sizes,true) || !in_array($widget->category??null,['System','Network','Services','Security','VPN'],true)
			|| !is_int($widget->every??null) || $widget->every<5 || $widget->every>3600) {
			throw new InvalidArgumentException('Invalid package widget size, category or refresh interval.');
		}
		return ['title'=>$widget->title,'description'=>$widget->description,'category'=>$widget->category,'sizes'=>$sizes,
			'size'=>$widget->size,'copies'=>false,'every'=>$widget->every];
	}

	/** @param array<string,PackageRegistration> $packages */
	public static function visible(array $packages,ApiIdentity $identity): array {
		if (!$identity->allows(ApiPermission::Dashboard)) return [];
		$result=[];
		foreach ($packages as $package) {
			if ($package->widget!==null && $package->allowed($identity)) {
				$result['pkg-'.$package->id]=$package->widget + ['package'=>$package->id,'module'=>$package->module,'page'=>$package->pagePath];
			}
		}
		return $result;
	}
}
