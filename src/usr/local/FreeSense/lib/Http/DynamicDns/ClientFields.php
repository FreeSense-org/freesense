<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\DynamicDns;

use Closure;
use DOMDocument;
use DomainException;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** Field descriptors and the error envelope shared by the three Dynamic DNS forms. */
final class ClientFields {
	public static function text(string $label, int $bytes = 255, bool $sensitive = false): array {
		return ['type' => 'string', 'required' => true, 'label' => $label, 'minBytes' => 0, 'maxBytes' => $bytes]
			+ ($sensitive ? ['sensitive' => true] : []);
	}

	public static function flag(string $label): array {
		return ['type' => 'boolean', 'required' => true, 'label' => $label];
	}

	public static function position(string $label, bool $required): array {
		return ['type' => 'integer', 'required' => $required, 'label' => $label, 'min' => 0, 'max' => 127];
	}

	/** An enumeration of the offered values, or bounded text while the choices are unknown. @param array<string,string> $choices */
	public static function choice(string $label, array $choices): array {
		return $choices === [] ? ['type' => 'string', 'required' => true, 'label' => $label, 'maxBytes' => 64]
			: ['type' => 'enum', 'required' => true, 'label' => $label, 'choices' => array_map('strval', array_keys($choices))];
	}

	/** @param array<string,array> $fields @param array<string,array<string,string>> $labels */
	public static function schema(string $path, array $fields, array $labels = []): array {
		$schema = ['method' => 'PUT', 'path' => $path, 'encoding' => 'json', 'fields' => $fields];
		$labels = array_filter($labels);
		if ($labels !== []) $schema['choiceLabels'] = $labels;
		return $schema + ['maxRequestBytes' => FormInput::limits($schema)[0]];
	}

	/** Run one command under the configuration lock and answer domain errors in the shared envelope. */
	public static function edit(ConfigurationStore $store, array $fields, callable $authorize, Closure $change, ?Closure $after = null): array {
		try {
			return $store->editDocument(static function (DOMDocument $document) use ($authorize, $change): mixed {
				$authorize($document);
				return $change($document);
			}, $after === null ? null : static fn(DOMDocument $document, mixed $result): array => $after($document, $result));
		} catch (InvalidField $error) {
			throw FormError::validation($error, $fields, 'Check the highlighted fields.');
		} catch (DomainException $error) {
			throw new FormError(409, 'revision_conflict', $error->getMessage());
		} catch (InvalidArgumentException $error) {
			throw new FormError(422, 'invalid_fields', $error->getMessage());
		} catch (RuntimeException $error) {
			if ($error instanceof FormError) throw $error;
			throw new FormError(503, 'save_failed', 'The settings could not be saved.');
		}
	}
}
