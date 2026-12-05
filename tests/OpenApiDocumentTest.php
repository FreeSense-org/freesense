<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
use FreeSense\System\RestApi\OpenApiDocument;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

function oaCheck(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

$document = OpenApiDocument::build([
	['id' => 'status-nics', 'group' => 'Status', 'method' => 'GET', 'path' => '/api/v1/status/nics', 'summary' => 'NICs', 'grant' => 'status.nics:read', 'query' => ['name'], 'fields' => []],
	['id' => 'saveThing', 'group' => 'Commands', 'method' => 'PUT', 'path' => '/api/v1/thing', 'summary' => 'saveThing', 'grant' => 'thing:write',
		'fields' => [['name' => 'revision', 'type' => 'int', 'required' => true], ['name' => 'label', 'type' => 'string', 'required' => false]]],
	['id' => 'status-nics-b', 'group' => 'Status', 'method' => 'GET', 'path' => '/api/v1/a', 'summary' => 'A', 'grant' => 'a:read', 'query' => [], 'fields' => []],
]);
oaCheck($document['openapi'] === '3.1.0' && $document['info']['title'] === 'FreeSense REST API', 'The header is wrong.');
$paths = (array)$document['paths'];
oaCheck(array_keys($paths) === ['/api/v1/a', '/api/v1/status/nics', '/api/v1/thing'], 'Paths are sorted.');
oaCheck($paths['/api/v1/status/nics']['get']['parameters'][0]['name'] === 'name' && $paths['/api/v1/status/nics']['get']['parameters'][0]['in'] === 'query', 'Query parameters.');
$body = $paths['/api/v1/thing']['put']['requestBody']['content']['application/json']['schema'];
oaCheck($body['required'] === ['revision'] && $body['properties']->revision['type'] === 'integer' && $body['properties']->label['type'] === 'string', 'Command schema.');
oaCheck($paths['/api/v1/thing']['put']['x-grant'] === 'thing:write', 'The grant is named.');
oaCheck(json_decode(json_encode($document), true) !== null && json_encode(OpenApiDocument::build([])) !== false, 'The document must be JSON clean, also when empty.');
oaCheck(str_contains(json_encode(OpenApiDocument::build([])), '"paths":{}'), 'Empty paths encode as an object.');
$upload = (array)OpenApiDocument::build([['id' => 'uploadFile', 'group' => 'Commands', 'method' => 'PUT', 'path' => '/files',
	'summary' => 'uploadFile', 'grant' => 'files:write', 'encoding' => 'multipart', 'fields' => [['name' => 'files', 'type' => 'file', 'multiple' => true, 'required' => true]]]])['paths'];
$command = $upload['/files']['put'];
$fileSchema = $command['requestBody']['content']['multipart/form-data']['schema']['properties']->files;
oaCheck($command['parameters'][0] === ['name' => 'X-FreeSense-Command', 'in' => 'header', 'required' => true, 'schema' => ['type' => 'string', 'enum' => ['uploadFile']]]
	&& $fileSchema === ['type' => 'array', 'items' => ['type' => 'string', 'format' => 'binary']], 'Required command header and multipart uploads.');
echo "OpenApiDocumentTest: ok\n";
