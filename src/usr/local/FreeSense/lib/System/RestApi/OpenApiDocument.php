<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

/**
 * The OpenAPI 3.1 description of the REST API, built from the endpoint list of the API Explorer: so it names exactly the
 * operations the caller may use. Only names, types and requirements appear, never a stored value.
 */
final class OpenApiDocument {
	public const string PATH = '/api/v1/openapi.json';
	private const array TYPES = ['int' => 'integer', 'integer' => 'integer', 'number' => 'number', 'float' => 'number', 'bool' => 'boolean', 'boolean' => 'boolean',
		'array' => 'array', 'list' => 'array', 'rules' => 'array', 'object' => 'object', 'record' => 'object'];

	/**
	 * @param list<array<string,mixed>> $endpoints the result of RestApiExplorer::endpoints()
	 * @return array<string,mixed>
	 */
	public static function build(array $endpoints, string $title = 'FreeSense REST API', string $version = '2.0'): array {
		$paths = [];
		foreach ($endpoints as $endpoint) {
			$method = strtolower((string)$endpoint['method']);
			$operation = ['operationId' => (string)$endpoint['id'] . ($method === 'get' ? 'Read' : ''), 'summary' => (string)$endpoint['summary'],
				'tags' => [(string)$endpoint['group']], 'x-grant' => (string)$endpoint['grant'],
				'responses' => ['200' => ['description' => 'Success'], '401' => ['description' => 'Not signed in'], '403' => ['description' => 'The credential cannot use this operation']]];
			if ($method === 'get') {
				$operation['parameters'] = array_map(static fn(string $name): array => ['name' => $name, 'in' => 'query', 'required' => false,
					'schema' => ['type' => 'string']], array_values(array_map('strval', (array)($endpoint['query'] ?? []))));
			} else {
				$properties = [];
				$required = [];
				foreach ((array)($endpoint['fields'] ?? []) as $field) {
					$property = ['type' => self::TYPES[(string)$field['type']] ?? 'string'];
					if ($field['type'] === 'file') {
						$property = ['type' => 'string', 'format' => 'binary'];
						if ($field['multiple'] ?? false) $property = ['type' => 'array', 'items' => $property];
					}
					$properties[(string)$field['name']] = $property;
					if (!empty($field['required'])) {
						$required[] = (string)$field['name'];
					}
				}
				$schema = ['type' => 'object', 'properties' => (object)$properties];
				if ($required !== []) {
					$schema['required'] = $required;
				}
				$media = ($endpoint['encoding'] ?? 'json') === 'multipart' ? 'multipart/form-data' : 'application/json';
				$operation['requestBody'] = ['required' => true, 'content' => [$media => ['schema' => $schema]]];
				$operation['parameters'] = [['name' => 'X-FreeSense-Command', 'in' => 'header', 'required' => true,
					'schema' => ['type' => 'string', 'enum' => [(string)$endpoint['id']]]]];
			}
			$paths[(string)$endpoint['path']][$method] = $operation;
		}
		ksort($paths);
		return ['openapi' => '3.1.0', 'info' => ['title' => $title, 'version' => $version],
			'servers' => [['url' => '/']],
			'components' => ['securitySchemes' => ['apiKey' => ['type' => 'http', 'scheme' => 'bearer'], 'session' => ['type' => 'http', 'scheme' => 'bearer']]],
			'security' => [['apiKey' => []], ['session' => []]],
			'paths' => (object)$paths];
	}
}
