<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use Closure;
use FreeSense\Config\JsonInput;
use FreeSense\Config\PrivateFile;
use FreeSense\System\PrivateServiceState;
use FreeSense\Validation\TextFormat;
use InvalidArgumentException;
use RuntimeException;

/** Authenticate the Fleet origin on the same connection that carries each credential. */
final readonly class PinnedConnection {
	private function __construct(private string $authority, private string $fingerprint, private string $destination, public string $method, private ?self $fallback = null) {}

	private static function profile(string $configDir, string $authority, string $fingerprint): string {
		if (!preg_match('/\A(?:\[([a-fA-F0-9:.]+)\]|([A-Za-z0-9.-]{1,253}))(?::([1-9][0-9]{0,4}))?\z/', $authority, $parts)
			|| (isset($parts[3]) && (int)$parts[3] > 65535)
			|| ($parts[1] !== '' ? !filter_var($parts[1], FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)
				: !TextFormat::Hostname->accepts($parts[2]) && !filter_var($parts[2], FILTER_VALIDATE_IP, FILTER_FLAG_IPV4))
			|| !preg_match('/\A[a-f0-9]{64}\z/', $fingerprint)) {
			throw new InvalidArgumentException('Invalid Fleet origin or certificate fingerprint.');
		}
		return dirname($configDir) . '/fleet-connections/' . hash('sha256', strtolower($authority) . "\n" . $fingerprint);
	}

	public static function route(string $method, ?string $address = null, ?int $port = null, string $fallback = 'none'): array {
		if ($fallback !== 'none' && ($fallback !== 'wireguard' || $method === 'wireguard')) {
			throw new InvalidArgumentException('Choose a different primary method to use WireGuard as the fallback.');
		}
		if ($method === 'cloudflare' && $address === null && $port !== null && $port >= 1024 && $port <= 65535) return compact('method','address','port','fallback');
		if ($method === 'wireguard' && $address === null && $port === null) return compact('method','address','port','fallback');
		if (in_array($method,['direct','tailscale'],true) && $port === null && $address !== null) {
			$address = NodeNetworkListener::host($method,$address);
			return compact('method','address','port','fallback');
		}
		throw new InvalidArgumentException('Choose the address or loopback port appropriate for the Fleet connection method.');
	}

	private static function readRoute(string $path): array {
		$default = self::route('wireguard');
		if (PrivateServiceState::absent(dirname($path))) return $default;
		PrivateServiceState::requireDirectory(dirname($path));
		$text = PrivateFile::read($path,256);
		if ($text === null) return $default;
		if (ctype_digit($text)) return self::route('cloudflare',port:(int)$text);
		$row = json_decode($text,true,4,JSON_THROW_ON_ERROR);
		if (!is_array($row) || !in_array(array_keys($row),[['method','address','port'],['method','address','port','fallback']],true)) throw new RuntimeException('Invalid Fleet connection profile.');
		return self::route($row['method'],$row['address'],$row['port'],$row['fallback'] ?? 'none');
	}

	public static function configured(string $configDir, string $authority, string $fingerprint): array {
		return self::readRoute(self::profile($configDir,$authority,$fingerprint));
	}

	public static function save(string $configDir, string $authority, string $fingerprint, array $route, ?array $expected = null): void {
		$path = self::profile($configDir,$authority,$fingerprint);
		$route = self::route($route['method'],$route['address'],$route['port'],$route['fallback'] ?? 'none');
		if ((in_array($route['method'],['direct','tailscale'],true) || $route['fallback'] === 'wireguard') && !preg_match('/\A\[fd[a-f0-9:]+\]:8444\z/i',$authority)) throw new InvalidArgumentException('Select an enrolled Fleet callback identity.');
		if ($expected === null && $route['method'] === 'wireguard' && PrivateServiceState::absent(dirname($path))) return;
		(new PrivateServiceState(dirname($path)))->exclusive(static function () use ($path,$route,$expected): void {
			if ($expected !== null && self::readRoute($path) !== ($expected + ['fallback'=>'none'])) throw new \DomainException('The connection changed. Refresh first.');
			if ($route['method'] === 'wireguard') {
				if (PrivateFile::read($path,256) !== null && !unlink($path)) throw new RuntimeException('Could not remove the Fleet connection preference.');
			} else {
				PrivateFile::replace($path,json_encode($route,JSON_THROW_ON_ERROR));
			}
		});
	}

	public static function forget(string $configDir, string $authority, string $fingerprint): void {
		self::save($configDir,$authority,$fingerprint,self::route('wireguard'));
	}

	public static function cloudflare(string $configDir, string $authority, string $fingerprint, ?int $port, ?int $expectedPort = null): void {
		$route = static fn(?int $p): array => $p === null ? self::route('wireguard') : self::route('cloudflare',port:$p);
		self::save($configDir,$authority,$fingerprint,$route($port),func_num_args() === 5 ? $route($expectedPort) : null);
	}

	public static function cloudflarePort(string $configDir, string $authority, string $fingerprint): ?int {
		return self::configured($configDir,$authority,$fingerprint)['port'];
	}

	public static function forPeer(string $configDir, string $authority, string $fingerprint): self {
		$route = self::configured($configDir,$authority,$fingerprint);
		$uri = parse_url('https://' . $authority);
		$target = match ($route['method']) {
			'cloudflare' => '127.0.0.1:' . $route['port'],
			'direct','tailscale' => $route['address'] . ':' . NodeCallback::PORT,
			default => $uri['host'] . ':' . ($uri['port'] ?? 443),
		};
		$fallback = $route['fallback'] === 'wireguard' ? new self($authority,$fingerprint,$uri['host'].':'.NodeCallback::PORT,'wireguard') : null;
		return new self($authority,$fingerprint,$target,$route['method'],$fallback);
	}

	/** Return the actual authenticated route with the reply. A write is sent at most once, after selecting a ready peer. */
	public function nodeRequest(string $node,string $role,string $method,string $path,#[\SensitiveParameter] string $bearer,
		#[\SensitiveParameter] ?array $body,bool $overlay = true,?Closure $exchange = null): array {
		$routes = $this->fallback !== null && $overlay ? [$this,$this->fallback] : [$this];
		if ($this->method === 'wireguard' && !$overlay) throw new RuntimeException('The Fleet overlay is unavailable.');
		$read = ($method === 'GET' && $body === null && in_array($path,[NodeCallback::PATH,NodeCallback::DNS_PATH,NodeCallback::TIME_PATH,NodeCallback::SNMP_PATH,NodeCallback::SYSLOG_PATH,NodeCallback::BACKUP_PATH,NodeCallback::VAULT_PATH],true))
			|| ($method === 'POST' && $path === NodeCallback::USERS_PREVIEW);
		$send = $exchange ?? static fn(self $route,string $verb,string $endpoint,#[\SensitiveParameter] ?array $payload): array => $route->request($verb,$endpoint,$bearer,$payload);
		foreach ($routes as $index=>$route) {
			$probe = !$read && count($routes)>1;
			try {
				if (!$read && !$probe) break;
				[$code,$reply] = $probe ? $send($route,'GET',NodeCallback::PATH,null) : $send($route,$method,$path,$body);
			} catch (RuntimeException $error) {
				if ($index === array_key_last($routes)) throw $error;
				continue;
			}
			// A peer's authenticated HTTP refusal is final, even when another route was configured.
			if (!$probe || $code !== 200) return [$code,$reply,$route->method];
			$values = $reply->data->values ?? null;
			if (($values->node ?? null) !== $node || ($values->role ?? null) !== $role) throw new RuntimeException('The Fleet heartbeat does not match the enrollment.');
			break;
		}
		// Once the first byte of this operation could have left, a timeout is an ambiguous result, never a retry.
		[$code,$reply] = $send($route,$method,$path,$body);
		return [$code,$reply,$route->method];
	}

	/** @return array{int,\stdClass} */
	public function request(string $method, string $path, #[\SensitiveParameter] string $bearer, #[\SensitiveParameter] ?array $body): array {
		if (!in_array($method, ['GET','POST'], true) || !preg_match('~\A/[a-zA-Z0-9/_.-]{1,255}\z~', $path)
			|| !preg_match('/\A[A-Za-z0-9_-]{1,128}\z/', $bearer)) throw new InvalidArgumentException('Invalid Fleet request.');
		if ($this->method === 'tailscale') {
			$address = explode(':',$this->destination,2)[0];
			$route = \FreeSense\System\CommandOutput::read(['/sbin/route','-n','get',$address],4096);
			if ($route->exitCode !== 0 || !preg_match('/^\s*interface:\s*tailscale0\s*$/m',$route->stdout)) throw new RuntimeException('The selected node requires a route on tailscale0.');
		}
		$uri = parse_url('https://' . $this->authority);
		$host = trim($uri['host'], '[]');
		$literal = filter_var($host, FILTER_VALIDATE_IP) !== false;
		$args = ['/usr/bin/timeout','8','/usr/bin/openssl','s_client','-quiet','-ign_eof','-ignore_unexpected_eof','-min_protocol','TLSv1.2',
			'-verify_return_error','-no-CAfile','-no-CApath','-no-CAstore','-dane_ee_no_namechecks',
			'-dane_tlsa_domain', $literal ? 'fleet.invalid' : $host, '-dane_tlsa_rrdata','3 0 1 ' . $this->fingerprint,
			'-connect', $this->destination];
		$json = $body === null ? '' : json_encode($body, JSON_THROW_ON_ERROR);
		$request = "$method $path HTTP/1.0\r\nHost: {$this->authority}\r\nAuthorization: Bearer $bearer\r\nConnection: close\r\n"
			. 'Content-Type: application/json' . "\r\nContent-Length: " . strlen($json) . "\r\n\r\n" . $json;
		// Keep the complete bounded request out of argv, environment, temporary files and native diagnostics.
		$limit = $method === 'GET' && $path === NodeCallback::BACKUP_PATH && $body === null ? NodeBackup::RESPONSE_LIMIT : 65536;
		$proc = proc_open($args, [0=>['pipe','r'],1=>['pipe','w'],2=>['file','/dev/null','w']], $pipes);
		if (!is_resource($proc)) throw new RuntimeException('Could not start the pinned Fleet connection.');
		try {
			if (strlen($request) > 8192 || fwrite($pipes[0], $request) !== strlen($request)) {
				throw new RuntimeException('Could not send a complete Fleet request.');
			}
			fclose($pipes[0]);
			$response = stream_get_contents($pipes[1], $limit + 1);
		} finally {
			foreach ($pipes as $pipe) if (is_resource($pipe)) fclose($pipe);
			$exit = proc_close($proc);
		}
		if ($exit !== 0 || !is_string($response) || strlen($response) > $limit || !str_contains($response, "\r\n\r\n")) {
			throw new RuntimeException('The pinned Fleet controller is unavailable.');
		}
		[$headers,$payload] = explode("\r\n\r\n", $response, 2);
		$lines = explode("\r\n", $headers);
		$length = null;
		if (!preg_match('~\AHTTP/1\.[01] ([1-5][0-9]{2}) [^\r\n]*\z~', array_shift($lines), $status) || strlen($headers) > 8192) {
			throw new RuntimeException('The Fleet controller sent an invalid response.');
		}
		foreach ($lines as $line) {
			if (!preg_match('/\A([A-Za-z0-9-]+):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*)\z/', $line, $field)
				|| in_array(strtolower($field[1]),['transfer-encoding','content-encoding'],true)) {
				throw new RuntimeException('Invalid Fleet HTTP header.');
			}
			if (strtolower($field[1]) !== 'content-length') continue;
			if ($length !== null || !preg_match('/\A[0-9]{1,7}\z/',trim($field[2]))) throw new RuntimeException('Invalid Fleet response length.');
			$length = (int)trim($field[2]);
		}
		if ($length !== null && $length !== strlen($payload)) throw new RuntimeException('Incomplete Fleet response.');
		$data = JsonInput::decode($payload, $limit);
		if (!$data instanceof \stdClass) throw new RuntimeException('The Fleet controller sent an invalid reply.');
		return [(int)$status[1], $data];
	}
}
