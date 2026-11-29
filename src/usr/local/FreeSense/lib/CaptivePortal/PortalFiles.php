<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal;

use DOMDocument;
use DOMElement;
use DomainException;
use FreeSense\Validation\InvalidField;

/**
 * The File Manager files, the logo and background images and the three custom pages of a zone. Everything is kept in the
 * configuration (`element[]` with base64 `content`, `page/*text`); unlike 1.2, which kept the two images outside it, the
 * images are stored too, so a backup restores a working login page.
 */
final class PortalFiles {
	/** The 1.2 File Manager budget for all its files together. */
	public const int TOTAL_BYTES = 1048576;
	public const int PAGE_BYTES = 1048576;
	public const int IMAGE_BYTES = 1048576;
	public const array PAGES = ['html' => 'htmltext', 'err' => 'errtext', 'logout' => 'logouttext'];
	public const array IMAGES = ['logo' => 'captiveportal-logo', 'background' => 'captiveportal-background'];
	private const array IMAGE_TYPES = [IMAGETYPE_PNG => 'png', IMAGETYPE_JPEG => 'jpeg', IMAGETYPE_GIF => 'gif', IMAGETYPE_BMP => 'bmp', IMAGETYPE_WEBP => 'webp'];

	public static function validName(string $name): bool {
		return strlen($name) <= 255 && preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]*\z/D', $name) === 1;
	}

	/** The File Manager stores every file with the `captiveportal-` prefix, except favicon.ico (1.2). */
	public static function storedName(string $name): string {
		return str_starts_with($name, 'captiveportal-') || $name === 'favicon.ico' ? $name : 'captiveportal-' . $name;
	}

	private static function image(string $name): bool {
		return array_any(self::IMAGES, static fn(string $prefix): bool => str_starts_with($name, $prefix . '.'));
	}

	/** @return list<array{name:string,size:int,managed:bool}> `managed` files count against the File Manager budget */
	public static function listing(DOMDocument $doc, string $zone): array {
		return array_map(static fn(array $row): array => ['name' => $row['name'] ?? '', 'size' => (int)($row['size'] ?? 0),
			'managed' => !self::image($row['name'] ?? '')], PortalConfig::records(PortalConfig::zone($doc, $zone), 'element'));
	}

	public static function content(DOMDocument $doc, string $zone, string $name): ?string {
		foreach (PortalConfig::records(PortalConfig::zone($doc, $zone), 'element') as $row) {
			if (($row['name'] ?? '') !== $name || !isset($row['content'])) continue;
			$bytes = base64_decode($row['content'], true);
			return $bytes === false ? null : $bytes;
		}
		return null;
	}

	/** Bytes the File Manager may still take. */
	public static function remaining(DOMDocument $doc, string $zone): int {
		$used = 0;
		foreach (self::listing($doc, $zone) as $row) {
			if ($row['managed']) $used += $row['size'];
		}
		return max(0, self::TOTAL_BYTES - $used);
	}

	public static function add(DOMDocument $doc, string $zone, string $name, string $bytes): string {
		if (!self::validName($name)) throw new InvalidField('file', 'The file name must start with a letter or digit and may only contain letters, digits, dots, hyphens and underscores.');
		$name = self::storedName($name);
		if (!self::validName($name)) throw new InvalidField('file', 'The file name is too long.');
		if (array_any(self::listing($doc, $zone), static fn(array $row): bool => $row['name'] === $name)) {
			throw new InvalidField('file', "A file named $name already exists.");
		}
		if (!self::image($name) && strlen($bytes) > self::remaining($doc, $zone)) {
			throw new InvalidField('file', 'The total size of all files uploaded may not exceed 1 MiB.');
		}
		self::append($doc, $zone, $name, $bytes);
		return $name;
	}

	public static function remove(DOMDocument $doc, string $zone, string $name): void {
		if (!self::drop($doc, $zone, static fn(string $stored): bool => $stored === $name)) throw new DomainException('The file no longer exists.');
	}

	/** Replace the logo or background image; the content decides the type and extension. */
	public static function saveImage(DOMDocument $doc, string $zone, string $kind, string $bytes, string $field): void {
		$info = $bytes === '' || strlen($bytes) > self::IMAGE_BYTES ? false : @getimagesizefromstring($bytes);
		$extension = $info === false ? null : (self::IMAGE_TYPES[$info[2]] ?? null);
		if ($extension === null) {
			throw new InvalidField($field, 'Unsupported ' . ($kind === 'logo' ? 'logo' : 'background') . ' image type. Use a PNG, JPEG, GIF, BMP or WebP image.');
		}
		$prefix = self::IMAGES[$kind];
		self::drop($doc, $zone, static fn(string $stored): bool => str_starts_with($stored, $prefix . '.'));
		self::append($doc, $zone, "$prefix.$extension", $bytes);
	}

	public static function page(DOMDocument $doc, string $zone, string $kind): ?string {
		$page = PortalConfig::child(PortalConfig::zone($doc, $zone), 'page');
		$stored = PortalConfig::text($page, self::PAGES[$kind]);
		$bytes = $stored === '' ? false : base64_decode($stored, true);
		return $bytes === false ? null : $bytes;
	}

	/** Store an uploaded page, or restore the default with null. Uploaded text is served as text and never executed. */
	public static function savePage(DOMDocument $doc, string $zone, string $kind, ?string $bytes): void {
		$element = PortalConfig::zone($doc, $zone);
		$page = PortalConfig::child($element, 'page');
		if ($bytes !== null && ($bytes === '' || strlen($bytes) > self::PAGE_BYTES)) {
			throw new InvalidField($kind . 'file', 'Upload a page of at most 1 MiB.');
		}
		if ($page === null) {
			if ($bytes === null) return;
			PortalConfig::set($element, 'page', '');
			$page = PortalConfig::child($element, 'page');
		}
		PortalConfig::set($page, self::PAGES[$kind], $bytes === null ? null : base64_encode($bytes));
	}

	/** 1.2 ran uploaded pages as PHP. 2.0 never does; the page says so when a stored page contains code. */
	public static function containsPhp(DOMDocument $doc, string $zone): bool {
		return array_any(array_keys(self::PAGES), static fn(string $kind): bool => str_contains(self::page($doc, $zone, $kind) ?? '', '<?'));
	}

	private static function append(DOMDocument $doc, string $zone, string $name, string $bytes): void {
		$element = PortalConfig::zone($doc, $zone);
		$records = PortalConfig::records($element, 'element');
		$records[] = ['name' => $name, 'size' => (string)strlen($bytes), 'content' => base64_encode($bytes)];
		PortalConfig::replaceRecords($element, 'element', $records);
	}

	/** @param callable(string):bool $matches */
	private static function drop(DOMDocument $doc, string $zone, callable $matches): bool {
		$element = PortalConfig::zone($doc, $zone);
		$records = PortalConfig::records($element, 'element');
		$kept = array_values(array_filter($records, static fn(array $row): bool => !$matches($row['name'] ?? '')));
		if (count($kept) === count($records)) return false;
		PortalConfig::replaceRecords($element, 'element', $kept);
		return true;
	}
}
