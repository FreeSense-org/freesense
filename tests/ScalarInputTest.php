<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

use FreeSense\Http\FormError;
use FreeSense\Http\FormConditions;
use FreeSense\Http\FormInput;
use FreeSense\Http\Packages\PackageRegistration;
use FreeSense\Http\ScalarInput;
use FreeSense\Http\UploadField;

require dirname(__DIR__) . '/src/usr/local/FreeSense/autoload.php';

$integer = ['type' => 'integer', 'min' => PHP_INT_MIN, 'max' => PHP_INT_MAX];
$string = ['type' => 'string', 'maxBytes' => 16, 'minChars' => 1, 'maxChars' => 3];
$choices = ['type' => 'enum', 'choices' => ['01', '1', 'lan']];
$fields = [
	'comment' => ['type' => 'string', 'required' => true, 'maxBytes' => 12],
	'enabled' => ['type' => 'boolean', 'required' => true],
	'count' => $integer + ['required' => true],
	'limits' => ['type' => 'list', 'required' => true, 'minItems' => 2, 'maxItems' => 3, 'items' => $integer],
	'ports' => ['type' => 'list', 'required' => true, 'minItems' => 1, 'maxItems' => 3, 'unique' => true, 'items' => (object)$choices],
	'names' => ['type' => 'list', 'required' => true, 'maxItems' => 4, 'unique' => true, 'items' => $string],
	'labels' => ['type' => 'list', 'required' => false, 'maxItems' => 3, 'items' => $string],
	'note' => ['type' => 'string', 'required' => false, 'minBytes' => 3, 'maxBytes' => 5, 'maxChars' => 2],
	'text' => ['type' => 'string', 'required' => false, 'maxBytes' => 82000],
	'file' => ['type' => 'string', 'required' => false, 'format' => 'filename', 'maxBytes' => 128],
	'revision' => ['type' => 'revision', 'required' => false],
];
$fields = array_map(ScalarInput::validateDescriptor(...), $fields);
$conditions = json_decode(file_get_contents(__DIR__ . '/fixtures/form-conditions.json'), true, flags: JSON_THROW_ON_ERROR);
$networkSchema = ['fields' => array_map(ScalarInput::validateDescriptor(...), $conditions['fields'])];
$networkSchema['checks'] = FormConditions::register($conditions['checks'], $networkSchema['fields']);
if (PHP_SAPI === 'cli-server') {
	try {
		if (str_starts_with($_SERVER['REQUEST_URI'], '/conditions/')) {
			$data = FormInput::read($_SERVER, ['encoding' => basename($_SERVER['REQUEST_URI'])] + $networkSchema);
		} elseif ($_SERVER['REQUEST_URI'] === '/uploads') {
			$schema = ['encoding' => 'multipart', 'maxUploadBytes' => 6, 'fields' => [
				'primary' => ['type' => 'file', 'required' => true, 'maxBytes' => 5, 'maxNameBytes' => 6],
				'extras' => ['type' => 'file', 'multiple' => true, 'minFiles' => 1, 'maxFiles' => 2, 'maxBytes' => 4]]];
			$files = FormInput::read($_SERVER, $schema);
			$data = [];
			foreach ($files as $name => $value) {
				foreach (is_array($value) ? $value : [$value] as $file) {
					$stream = $file->open();
					$data[$name][] = [$file->filename, base64_encode(stream_get_contents($stream))];
					fclose($stream);
				}
			}
		} else {
			$data = FormInput::read($_SERVER, ['encoding' => trim($_SERVER['REQUEST_URI'], '/'), 'fields' => $fields]);
		}
	} catch (FormError $error) {
		http_response_code($error->status);
		$data = ['reason' => $error->reason, 'fields' => array_keys($error->fields)];
	}
	header('Content-Type: application/json');
	echo json_encode($data, JSON_THROW_ON_ERROR);
	return;
}

function scalarExpect(bool $ok, string $message): void {
	if (!$ok) {
		throw new RuntimeException($message);
	}
}

function scalarRejects(Closure $operation): void {
	try {
		$operation();
	} catch (InvalidArgumentException) {
		return;
	}
	throw new RuntimeException('Invalid form descriptor or submitted value was accepted.');
}

foreach ([
	['type' => true],
	['type' => 'string', 'maxBytes' => 48, 'maxChar' => 2], ['type' => 'integer', 'min' => 1, 'max' => 2, 'label' => []],
	['type' => 'string', 'maxBytes' => 44, 'sensitive' => 'true'], ['type' => 'boolean', 'sensitive' => true],
	['type' => 'list', 'maxItems' => 8, 'items' => ['type' => 'string', 'maxBytes' => 44, 'sensitive' => true]],
	['type' => 'boolean', 'required' => null], ['type' => 'enum', 'choices' => ['lan', 'lan']],
	['type' => 'enum', 'choices' => [false]], ['type' => 'string', 'maxBytes' => '10'],
	['type' => 'string', 'maxBytes' => 4, 'minBytes' => 5], ['type' => 'string', 'maxBytes' => 3, 'minChars' => 4],
	['type' => 'string', 'maxBytes' => 8, 'minChars' => 3, 'maxChars' => 2], ['type' => 'string', 'maxBytes' => 8, 'format' => 'other'],
	['type' => 'integer', 'min' => 4, 'max' => 3], ['type' => 'list', 'maxItems' => 5001, 'items' => $integer],
	['type' => 'list', 'maxItems' => 3, 'unique' => 1, 'items' => $integer],
	['type' => 'list', 'maxItems' => 3, 'items' => ['type' => 'list', 'maxItems' => 2, 'items' => $integer]],
] as $invalid) {
	scalarRejects(static fn() => ScalarInput::validateDescriptor($invalid));
}
scalarExpect(is_array($fields['ports']['items']), 'Nested package manifest descriptor was not normalized.');
$formats = json_decode(file_get_contents(__DIR__ . '/fixtures/formats.json'), true, flags: JSON_THROW_ON_ERROR);
foreach ($formats as $format => $examples) {
	$field = ScalarInput::validateDescriptor(['type' => 'string', 'format' => $format, 'maxBytes' => 512]);
	foreach ($examples['valid'] as $example) {
		scalarExpect(ScalarInput::normalize($example, $field, false) === $example, "Changed a valid $format value.");
	}
	foreach ($examples['invalid'] as $example) {
		scalarRejects(static fn() => ScalarInput::normalize($example, $field, false));
	}
}
foreach ([
	['kind' => 'unknown', 'field' => 'first', 'other' => 'last'],
	['kind' => 'ordered', 'field' => 'first', 'other' => 'first'],
	['kind' => 'ordered', 'field' => 'last', 'other' => 'gateway'],
	['kind' => 'ipv4GatewayFor', 'field' => 'first', 'other' => 'gateway'],
	['kind' => 'requiredWhen', 'field' => 'port', 'other' => 'mode', 'equals' => 'auto'],
	['kind' => 'requiredWhen', 'field' => 'first', 'other' => 'mode', 'equals' => 'invalid-mode'],
	['kind' => 'requiredWhen', 'field' => 'first', 'other' => 'confirm', 'equals' => 0],
	['kind' => 'requiredWhen', 'field' => 'first', 'other' => 'mode', 'equals' => 'auto', 'extra' => true],
] as $invalid) {
	scalarRejects(static fn() => FormConditions::register([$invalid], $networkSchema['fields']));
}
$fileField = ['type' => 'file', 'required' => true, 'maxBytes' => 67108864];
$tooLarge = ['a' => $fileField, 'b' => $fileField];
scalarRejects(static fn() => FormInput::limits(['encoding' => 'multipart', 'fields' => $tooLarge]));
scalarRejects(static fn() => new UploadField($fileField + ['allowEmpty' => 'false']));
scalarRejects(static fn() => new UploadField($fileField + ['uniqueNames' => 0]));
scalarRejects(static fn() => new UploadField($fileField + ['format' => 'unknown']));
$root = realpath(sys_get_temp_dir()) . '/freesense-reg-' . bin2hex(random_bytes(8));
$registry = "$root/share/FreeSense/web-packages";
mkdir($registry, 0700, true);
try {
	foreach (['small' => ['file' => $fileField], 'oversized' => $tooLarge, 'typo' => ['file' => $fileField + ['maxNameByte' => 8]]] as $name => $descriptors) {
		$manifest = ['id' => $name, 'title' => $name, 'provider' => 'FreeSense\\Packages\\Test\\TestPage',
			'pageGrant' => 'page-test', 'area' => 'packages.test', 'operations' => ['upload' => ['path' => 'send',
				'label' => 'Upload', 'encoding' => 'multipart', 'fields' => $descriptors]]];
		file_put_contents("$registry/$name.json", json_encode($manifest, JSON_THROW_ON_ERROR));
	}
	$manifest['id'] = 'network';
	$manifest['operations'] = ['configure' => ['path' => 'configure', 'label' => 'Configure', 'encoding' => 'json'] + $networkSchema];
	file_put_contents("$registry/network.json", json_encode($manifest, JSON_THROW_ON_ERROR));
	$service = ['menu' => 'Services'];
	foreach (['orphan-title' => ['menuTitle' => 'Example'], 'long-title' => $service + ['menuTitle' => str_repeat('x', 49)],
		'blank-title' => $service + ['menuTitle' => "\u{00a0}"], 'line-title' => $service + ['menuTitle' => "Two\nlines"],
		'null-title' => $service + ['menuTitle' => null]] as $name => $properties) {
		file_put_contents("$registry/$name.json", json_encode(['id' => $name] + $properties + $manifest, JSON_THROW_ON_ERROR));
	}
	$managers = PackageRegistration::installed($root);
	scalarExpect(array_keys($managers) === ['network', 'small'], 'An invalid package affected valid registrations.');
	scalarExpect($managers['network']->commands['package.network.configure']['checks'] === $conditions['checks'],
		'The package discarded its declared field relationships.');
} finally {
	foreach (glob("$registry/*.json") as $file) {
		unlink($file);
	}
	foreach ([$registry, dirname($registry), "$root/share", $root] as $directory) {
		rmdir($directory);
	}
}
scalarRejects(static fn() => ScalarInput::normalize("\xFF", $string, true));
scalarRejects(static fn() => ScalarInput::normalize([0 => 'lan', 2 => '1'], $fields['ports'], true));
scalarExpect(ScalarInput::normalize(['false', 'true'], ['type' => 'list', 'maxItems' => 2,
	'items' => ['type' => 'boolean']], true) === [false, true], 'Repeated multipart booleans lost their type.');

function scalarRequest(string $address, string $transport, array $values, array $files = []): array {
	if (basename($transport) === 'json') {
		$contentType = 'application/json';
		$body = json_encode((object)$values, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
	} else {
		$boundary = 'FreeSense' . bin2hex(random_bytes(8));
		$contentType = 'multipart/form-data; boundary=' . $boundary;
		$body = '';
		foreach ($values as $name => $value) {
			// Spell the empty marker explicitly so an omitted optional field remains distinguishable.
			$parts = is_array($value) ? $value : [$value];
			if ($parts === []) {
				$parts = ['[]'];
			} elseif (is_array($value)) {
				$name .= '[]';
			}
			foreach ($parts as $part) {
				$text = is_bool($part) ? ($part ? 'true' : 'false') : (string)$part;
				$body .= "--$boundary\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$text\r\n";
			}
		}
		foreach ($files as [$input, $name, $bytes]) {
			$body .= "--$boundary\r\nContent-Disposition: form-data; name=\"$input\"; filename=\"$name\"\r\n"
				. "Content-Type: application/octet-stream\r\n\r\n$bytes\r\n";
		}
		$body .= "--$boundary--\r\n";
	}
	$ctx = stream_context_create(['http' => ['method' => 'PUT', 'header' => "Content-Type: $contentType",
		'content' => $body, 'ignore_errors' => true, 'follow_location' => 0, 'timeout' => 10]]);
	$response = file_get_contents("http://$address/$transport", context: $ctx);
	$status = (int)explode(' ', http_get_last_response_headers()[0])[1];
	return [$status, json_decode($response, true, flags: JSON_THROW_ON_ERROR)];
}

$socket = stream_socket_server('tcp://127.0.0.1:0');
$address = stream_socket_get_name($socket, false);
fclose($socket);
$server = proc_open([PHP_BINARY, '-S', $address, __FILE__],
	[1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
try {
	for ($i = 0; $i < 100; $i++) {
		$ready = @stream_socket_client('tcp://' . $address, timeout: 0.1);
		if ($ready !== false) {
			fclose($ready);
			break;
		}
		usleep(20000);
	}
	$base = ['comment' => '', 'enabled' => false, 'count' => 0, 'limits' => [PHP_INT_MIN, PHP_INT_MAX],
		'ports' => ['01', '1'], 'names' => ["\u{1F33F}", "e\u{0301}", '[]']];
	$name = "\u{1F33F}\u{00e9}";
	$single = ['primary', $name, "\0\xff"];
	scalarExpect(scalarRequest($address, 'uploads', [], [$single]) === [200, ['primary' => [[$name, 'AP8=']]]],
		'Optional file field could not be omitted or UTF-8 filename length was miscounted.');
	$pair = [['extras[]', 'a.bin', 'abcd'], ['extras[]', 'b.bin', '']];
	scalarExpect(scalarRequest($address, 'uploads', [], [$single, ...$pair]) === [200, [
		'primary' => [[$name, 'AP8=']], 'extras' => [['a.bin', 'YWJjZA=='], ['b.bin', '']]]],
		'The mixed single and multiple fields lost data at the exact combined byte limit.');
	foreach ([
		['extras', [['primary', $name, 'xyz'], ...$pair]],
		['primary', [['primary', $name . 'a', 'a']]],
		['extras', [$single, ['extras[]', 'a', 'abc'], ['extras[]', 'b', 'de']]],
		['extras', [$single, ['extras[]', 'a', 'x'], ['extras[]', 'a', '']]],
	] as [$field, $invalid]) {
		[$status, $error] = scalarRequest($address, 'uploads', [], $invalid);
		scalarExpect($status === 422 && $error['fields'] === [$field], "Incorrect rejection for file field $field.");
	}
	foreach (['json', 'multipart'] as $transport) {
		foreach ($conditions['cases'] as $case) {
			[$status, $reply] = scalarRequest($address, "conditions/$transport", $case['values']);
			if ($case['errors'] === []) {
				scalarExpect($status === 200 && $case['values'] == $reply, "$transport refused a valid field combination.");
			} else {
				scalarExpect($status === 422 && $reply['fields'] === $case['errors'], "$transport missed a conditional field error.");
			}
		}
		$text = str_repeat("\0", 82000);
		[$status, $entry] = scalarRequest($address, $transport, $base + ['text' => $text]);
		scalarExpect($status === 200 && $entry['text'] === $text, "$transport rejected text at its declared byte limit.");
		foreach ([$base, ['names' => []] + $base, $base + ['labels' => [], 'note' => "\u{1F33F}x",
			'file' => 'lan.json', 'revision' => str_repeat('a', 64)]] as $valid) {
			[$status, $actual] = scalarRequest($address, $transport, $valid);
			ksort($valid);
			ksort($actual);
			scalarExpect($status === 200 && $actual === $valid, "$transport changed submitted types, order, or presence.");
		}
		$missing = $base;
		unset($missing['enabled']);
		foreach ([
			['enabled', $missing], ['ports', ['ports' => []] + $base], ['ports', ['ports' => ['lan', 'lan']] + $base],
			['ports', ['ports' => ['wan']] + $base], ['ports', ['ports' => 'lan'] + $base],
			['limits', ['limits' => [1, 2, 3, 4]] + $base], ['names', ['names' => ['four']] + $base],
			['note', $base + ['note' => 'ok']], ['note', $base + ['note' => "\u{1F33F}\u{1F33F}"]],
			['note', $base + ['note' => 'abc']], ['file', $base + ['file' => '../lan']], ['revision', $base + ['revision' => 'a']],
		] as [$name, $invalid]) {
			[$status, $error] = scalarRequest($address, $transport, $invalid);
			scalarExpect($status === 422 && $error['fields'] === [$name], "$transport did not identify the invalid $name field.");
		}
	}
	foreach (['count' => '0', 'enabled' => 'false', 'ports' => (object)['0' => 'lan'], 'labels' => null] as $name => $invalid) {
		scalarExpect(scalarRequest($address, 'json', [$name => $invalid] + $base)[0] === 422, "JSON coerced $name.");
	}
	scalarExpect(scalarRequest($address, 'json', ['count' => 0.0] + $base)[0] === 422, 'JSON coerced a floating-point zero.');
	foreach (['+1', '-0', '01', '2.0', ' 2', (string)PHP_INT_MAX . '0'] as $invalid) {
		scalarExpect(scalarRequest($address, 'multipart', ['count' => $invalid] + $base)[0] === 422, 'Noncanonical or overflowing multipart integer was coerced.');
	}
	scalarExpect(scalarRequest($address, 'multipart', ['enabled' => '0'] + $base)[0] === 422, 'Multipart coerced an invalid Boolean.');
} finally {
	proc_terminate($server);
	proc_close($server);
}
echo "ScalarInputTest OK\n";
