<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\System\RestApi;

use DOMDocument;
use FreeSense\Config\PrivateFile;
use FreeSense\Management\WebUiBackend;
use FreeSense\Management\WebUiSettings;
use FreeSense\Network\Diagnostics\SnapshotCollector;
use FreeSense\System\Certificates\PkiSection;
use FreeSense\System\PrivateServiceState;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Serves the REST API listeners (1.2 restapi_listeners_configure): each enabled one gets its own TLS web server on the addresses
 * of its interface or virtual IP. It serves only /api/ and forwards to the same front controller as the WebUI, naming the listener
 * so that its read-only switch and allowed networks apply there. reconcile() is idempotent: it restarts a listener only when its
 * configuration, address or certificate changed or it is not running, and stops the ones that are no longer wanted.
 */
final class RestApiListenerService {
	public const string RUN = '/var/run/freesense-rest-api';
	public const array STATES = ['running' => 'Running', 'no_address' => 'Waiting for address', 'no_certificate' => 'No certificate',
		'error' => 'Error', 'stopped' => 'Stopped', 'disabled' => 'Disabled', 'api_disabled' => 'API disabled', 'webui_off' => 'WebUI is off',
		'not_started' => 'Not started'];
	private const string CIPHERS = 'EECDH+AESGCM:EDH+AESGCM:AES256+EECDH:AES256+EDH:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305';

	public function __construct(private readonly string $run = self::RUN, private ?RestApiListenerRuntime $runtime = null,
		private readonly ?SnapshotCollector $interfaces = null) {
		$this->runtime ??= new NativeRestApiListenerRuntime($run);
	}

	/** @return array<string,array<string,mixed>> live interface snapshot */
	public function devices(): array {
		return ($this->interfaces ?? new SnapshotCollector())->collect()->devices;
	}

	/**
	 * The nginx configuration of one listener (pure). `$networks` are its allowed networks (else the general ones); the front
	 * controller checks them again. The firewall rules do not restrict who reaches the port beyond what the operator wrote.
	 * @param list<string> $addresses
	 * @param list<string> $networks
	 */
	public static function render(RestApiListener $listener, array $addresses, string $directory, array $networks = [], bool $hsts = true): string {
		$allowed = array_map(static fn(string $network): string => "allow $network; ", array_filter($networks, RestApiNetworks::valid(...)));
		$access = $allowed === [] ? '' : implode('', $allowed) . 'deny all;';
		$control = $directory . '/control';
		$backend = 'http://127.0.0.1:' . WebUiBackend::PORT;
		$authority = '127.0.0.1:' . WebUiBackend::PORT;
		$listen = '';
		foreach ($addresses as $address) {
			$listen .= "\t\tlisten " . (str_contains($address, ':') ? "[$address]" : $address) . ":{$listener->port}" . ($listener->tls ? ' ssl' : '') . ";\n";
		}
		$zone = $listener->ratelimit > 0 ? "\tlimit_req_zone \$binary_remote_addr zone=api:2m rate={$listener->ratelimit}r/s;\n" : '';
		$limit = $listener->ratelimit > 0 ? "\t\t\tlimit_req zone=api burst=" . ($listener->ratelimit * 2) . " nodelay;\n" : '';
		$missing = '{"error":{"code":"not_found","message":"Only the REST API (/api/) is served on this port."}}';
		$ciphers = self::CIPHERS;
		$transport = !$listener->tls ? "# Plain HTTP (Allow HTTP): API keys and data are not encrypted." : implode("\n\t\t", ['http2 on;',
			"ssl_certificate $control/server.crt;", "ssl_certificate_key $control/server.key;", 'ssl_protocols TLSv1.2 TLSv1.3;',
			"ssl_ciphers \"$ciphers\";", 'ssl_prefer_server_ciphers on;', 'ssl_session_timeout 10m;', 'ssl_session_tickets off;',
			// HSTS is per host name, so "Disable HSTS" of Admin Access covers the listeners too.
			...($hsts ? ['add_header Strict-Transport-Security "max-age=31536000" always;'] : [])]);
		return <<<NGINX
		# REST API listener {$listener->id}: generated, serves only /api/.
		user www www;
		worker_processes 1;
		daemon off;
		pid $control/native.pid;
		error_log /dev/null crit;
		events { worker_connections 512; }
		http {
			access_log off;
			server_tokens off;
			default_type application/json;
			keepalive_timeout 30;
			client_header_timeout 10;
			client_body_timeout 30;
			client_max_body_size 64m;
			client_body_temp_path $directory/body;
			proxy_temp_path $directory/proxy;
			limit_req_status 429;
		$zone	server {
		$listen		$transport
				add_header X-Content-Type-Options nosniff always;
		$access		location ^~ /api/v1/auth/ { return 404 '$missing'; }
			location = /api/v1/session/sign-in { return 404 '$missing'; }
				location ^~ /api/ {
		$limit			proxy_pass $backend;
					proxy_http_version 1.1;
					proxy_pass_request_headers off;
					proxy_set_header Host $authority;
					proxy_set_header Connection close;
					proxy_set_header Authorization \$http_authorization;
					# A key is the only credential here, so there is nothing a foreign page could ride on.
					proxy_set_header Origin $backend;
					proxy_set_header Content-Type \$http_content_type;
					proxy_set_header Content-Length \$content_length;
					proxy_set_header User-Agent \$http_user_agent;
					proxy_set_header X-FreeSense-Command \$http_x_freesense_command;
					proxy_set_header X-FreeSense-Peer \$remote_addr;
					proxy_set_header X-FreeSense-Listener {$listener->id};
					proxy_hide_header X-Powered-By;
					proxy_redirect off;
					proxy_read_timeout 300s;
					proxy_buffering off;
				}
				location / { return 404 '$missing'; }
			}
		}

		NGINX;
	}

	/** Certificate and chain of a certificate reference, or null without a private key. @return array{crt:string,key:string}|null */
	private static function certificate(DOMDocument $document, string $refid): ?array {
		$record = (new PkiSection($document, 'cert'))->find($refid);
		if ($record === null || PkiSection::pem($record, 'crt') === '' || PkiSection::pem($record, 'prv') === '') {
			return null;
		}
		$chain = str_replace("\r", '', PkiSection::pem($record, 'crt'));
		$authorities = new PkiSection($document, 'ca');
		$parent = (string)($record['caref'] ?? '');
		for ($depth = 0; $parent !== '' && $depth < 8; $depth++) {
			$authority = $authorities->find($parent);
			if ($authority === null) {
				break;
			}
			$chain = rtrim($chain) . "\n" . str_replace("\r", '', PkiSection::pem($authority, 'crt'));
			$parent = (string)($authority['caref'] ?? '');
		}
		return ['crt' => $chain, 'key' => str_replace("\r", '', PkiSection::pem($record, 'prv'))];
	}

	private function directory(string $path, int $mode): void {
		if (!is_dir($path) && !@mkdir($path, $mode) && !is_dir($path)) {
			throw new RuntimeException('Could not create the listener directory.');
		}
		chmod($path, $mode);
	}

	/** Write when the contents differ; returns whether they did. */
	private static function write(string $path, string $contents): bool {
		if (is_file($path) && file_get_contents($path) === $contents) {
			return false;
		}
		PrivateFile::replace($path, $contents);
		return true;
	}

	/** Start, restart or stop each listener to match the configuration. False when an enabled listener could not start. */
	public function reconcile(DOMDocument $document, ?array $devices = null, bool $force = false): bool {
		if (RestApiListeners::served($document) === [] && !is_dir($this->run)) {
			return true;
		}
		$this->directory($this->run, 0755);
		return (new PrivateServiceState($this->run . '/control'))->exclusive(function () use ($document, $devices, $force): bool {
			$settings = RestApiSettings::read($document);
			try {
				$web = WebUiSettings::resolve($document)->active();
			} catch (InvalidArgumentException) {
				$web = false;
			}
			$states = [];
			$wanted = [];
			$ok = true;
			$listeners = RestApiListeners::served($document);
			if ($listeners !== []) {
				$devices ??= $this->devices();
			}
			foreach ($listeners as $listener) {
				$state = !$listener->enable ? 'disabled' : (!$settings->enabled ? 'api_disabled' : (!$web ? 'webui_off' : null));
				$where = RestApiListeners::resolve($document, $listener->address, $devices ?? []);
				$certificate = $listener->tls ? self::certificate($document, $listener->certref) : [];
				$state ??= $where['addresses'] === [] ? 'no_address' : ($certificate === null ? 'no_certificate' : null);
				if ($state !== null) {
					$states[$listener->id] = ['state' => $state, 'addresses' => $state === 'no_certificate' ? $where['addresses'] : []];
					continue;
				}
				$wanted[$listener->id] = true;
				try {
					$this->start($listener, $where['addresses'], $certificate, $listener->networks() ?: $settings->networks, $force,
						!(new \DOMXPath($document))->evaluate('boolean(/freesense/system/webgui/disablehsts)'));
					$states[$listener->id] = ['state' => 'running', 'addresses' => $where['addresses']];
				} catch (Throwable $failure) {
					$ok = false;
					$reason = $failure instanceof RuntimeException ? $failure->getMessage() : 'The listener could not be started.';
					$states[$listener->id] = ['state' => 'error', 'addresses' => $where['addresses'], 'error' => $reason];
					@unlink($this->run . '/' . $listener->id . '/control/nginx.conf');
					syslog(LOG_ERR, "REST API listener {$listener->id} (port {$listener->port}) could not start: $reason");
				}
			}
			// Listeners that were removed or disabled.
			foreach (glob($this->run . '/*', GLOB_ONLYDIR) ?: [] as $path) {
				$id = basename($path);
				if (preg_match('/\A[0-9a-f]{8}\z/', $id) === 1 && !isset($wanted[$id])) {
					$this->discard($id);
				}
			}
			file_put_contents($this->run . '/status.json', json_encode(['listeners' => (object)$states], JSON_THROW_ON_ERROR));
			return $ok;
		});
	}

	private function start(RestApiListener $listener, array $addresses, array $certificate, array $networks, bool $force, bool $hsts): void {
		$directory = $this->run . '/' . $listener->id;
		$this->directory($directory, 0755);
		$control = new PrivateServiceState($directory . '/control');
		$config = $control->directory . '/nginx.conf';
		$changed = false;
		foreach (['crt', 'key'] as $part) {
			if (isset($certificate[$part])) {
				$changed = self::write($control->directory . '/server.' . $part, $certificate[$part]) || $changed;
			}
		}
		$changed = self::write($config, self::render($listener, $addresses, $directory, $networks, $hsts)) || $changed;
		if (!$force && !$changed && $this->runtime->running($listener->id)) {
			return;
		}
		$this->runtime->stop($listener->id);
		$this->runtime->start($listener->id, $config, $addresses, $listener->port);
	}

	private function discard(string $id): void {
		$this->runtime->stop($id);
		$directory = $this->run . '/' . $id;
		foreach (['control/server.crt', 'control/server.key', 'control/nginx.conf'] as $file) {
			if (is_file("$directory/$file")) {
				unlink("$directory/$file");
			}
		}
	}

	/** Stop every listener (service stop). */
	public function stop(): void {
		if (!is_dir($this->run)) {
			return;
		}
		(new PrivateServiceState($this->run . '/control'))->exclusive(function (): void {
			foreach (glob($this->run . '/*', GLOB_ONLYDIR) ?: [] as $path) {
				if (preg_match('/\A[0-9a-f]{8}\z/', basename($path)) === 1) {
					$this->discard(basename($path));
				}
			}
			@unlink($this->run . '/status.json');
		});
	}

	/** @return array<string,array{state:string,addresses:list<string>,error?:string}> the last recorded state of each listener */
	public function status(): array {
		$data = is_file($this->run . '/status.json') ? json_decode((string)file_get_contents($this->run . '/status.json'), true) : null;
		$states = is_array($data['listeners'] ?? null) ? $data['listeners'] : [];
		foreach ($states as $id => $state) {
			// A recorded "running" is checked against its process.
			if (($state['state'] ?? '') === 'running' && !$this->runtime->running((string)$id)) {
				$states[$id]['state'] = 'stopped';
			}
		}
		return $states;
	}
}
