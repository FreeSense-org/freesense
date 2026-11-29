<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Service;

use InvalidArgumentException;

/**
 * One zone's own web server: bound to the zone interface addresses only (never the WebUI, never `*`), workers as the portal
 * account, per client connection and request limits, small bodies, and no access to anything but its own static files and
 * the portal CGI entry.
 */
final class PortalNginxConfig {
	public const string CGI = '/usr/local/libexec/freesense-portal-cgi';

	/**
	 * @param list<string> $addresses
	 * @param ?array{certificate:string,key:string} $tls paths of the HTTPS certificate and key; null without HTTPS
	 */
	public static function render(string $zone, array $addresses, int $httpPort, int $httpsPort, ?array $tls, string $docroot, string $temporary,
		string $socket, int $perAddress): string {
		if (preg_match('/\A[a-z_][a-z0-9_]{1,31}\z/D', $zone) !== 1 || $addresses === []
			|| array_any($addresses, static fn(string $ip): bool => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false)) {
			throw new InvalidArgumentException('Invalid portal listener.');
		}
		$perAddress = max(1, min(1000, $perAddress));
		$listen = '';
		foreach ($addresses as $address) {
			$listen .= "        listen $address:$httpPort;\n";
			if ($tls !== null) $listen .= "        listen $address:$httpsPort ssl;\n";
		}
		$secure = $tls === null ? '' : "        ssl_certificate {$tls['certificate']};\n        ssl_certificate_key {$tls['key']};\n        ssl_protocols TLSv1.2 TLSv1.3;\n";
		$cgi = self::CGI;
		return <<<NGINX
		user fsportal fsportal;
		worker_processes 1;
		daemon off;
		error_log /dev/null crit;
		pid $temporary/nginx.pid;
		events { worker_connections 1024; }
		http {
		    access_log off;
		    server_tokens off;
		    client_body_temp_path $temporary/body;
		    fastcgi_temp_path $temporary/response;
		    proxy_temp_path $temporary/proxy;
		    client_max_body_size 16k;
		    client_body_buffer_size 16k;
		    client_header_buffer_size 1k;
		    large_client_header_buffers 4 8k;
		    client_header_timeout 10s;
		    client_body_timeout 10s;
		    send_timeout 30s;
		    keepalive_timeout 0;
		    limit_conn_zone \$binary_remote_addr zone=perip:1m;
		    map \$request_method \$post_client { default ""; POST \$binary_remote_addr; }
		    limit_req_zone \$post_client zone=posts:1m rate=2r/s;
		    default_type application/octet-stream;
		    types { text/html html htm; text/css css; application/javascript js; text/plain txt; image/png png; image/jpeg jpg jpeg;
		        image/gif gif; image/svg+xml svg; image/webp webp; image/bmp bmp; image/x-icon ico; font/woff2 woff2; }
		    server {
		$listen$secure        server_name _;
		        limit_conn perip $perAddress;
		        limit_req zone=posts burst=10 nodelay;
		        root $docroot;
		        location ~ "^/(captiveportal-[A-Za-z0-9._-]{1,200}|favicon\\.ico)$" {
		            limit_except GET { deny all; }
		            add_header X-Content-Type-Options nosniff;
		            try_files \$uri =404;
		        }
		        location / {
		            limit_except GET POST { deny all; }
		            fastcgi_pass unix:$socket;
		            fastcgi_pass_request_headers off;
		            fastcgi_param SCRIPT_FILENAME $cgi;
		            fastcgi_param FS_ZONE $zone;
		            fastcgi_param REMOTE_ADDR \$remote_addr;
		            fastcgi_param HTTPS \$https;
		            fastcgi_param REQUEST_METHOD \$request_method;
		            fastcgi_param REQUEST_URI \$request_uri;
		            fastcgi_param QUERY_STRING \$args;
		            fastcgi_param HTTP_HOST \$http_host;
		            fastcgi_param HTTP_ORIGIN \$http_origin;
		            fastcgi_param CONTENT_TYPE \$content_type;
		            fastcgi_param CONTENT_LENGTH \$content_length;
		            fastcgi_read_timeout 140s;
		        }
		    }
		}

		NGINX;
	}
}
