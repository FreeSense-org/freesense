<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Fleet;

use FreeSense\Config\JsonInput;
use RuntimeException;

final class ProtocolServer {
	private static function chunk($stream,int $deadline,int $limit): string {
		$remaining=$deadline-hrtime(true);
		if ($remaining<=0 || $limit<1) throw new RuntimeException('Incomplete enrollment request.');
		$read=[$stream];$write=$error=null;
		if (@stream_select($read,$write,$error,intdiv($remaining,1000000000),intdiv($remaining%1000000000,1000))!==1) throw new RuntimeException('Enrollment request timed out.');
		$bytes=fread($stream,min($limit,4096));
		if (!is_string($bytes) || $bytes==='') throw new RuntimeException('Incomplete enrollment request.');
		return $bytes;
	}

	public static function serve($stream, #[\SensitiveParameter] string $proof, callable $dispatch, bool $callback = false, bool $managed = false): void {
		stream_set_blocking($stream,false);
		try {
			$deadline=hrtime(true)+2000000000;$request='';
			do { $request.=self::chunk($stream,$deadline,12288-strlen($request)); } while (!str_contains($request,"\r\n\r\n") && strlen($request)<4096);
			$parts=explode("\r\n\r\n",$request,2);
			if (count($parts)!==2 || strlen($parts[0])>4096) throw new RuntimeException('Invalid enrollment header.');
			[$head,$body]=$parts;$lines=explode("\r\n",$head);
			$callbackRoute = $managed ? '~\A(GET|POST) (/api/v1/packages/fleet-(?:dns|time|snmp|syslog|vault|heartbeat|backup|users/(?:preview|apply))) HTTP/1\.[01]\z~'
				: '~\A(GET) (/api/v1/packages/fleet-heartbeat) HTTP/1\.[01]\z~';
			$route = $callback ? $callbackRoute : '~\A(GET|POST) (/fleet/join/(?:begin|enroll|complete|abort|status/e-[a-f0-9]{20})) HTTP/1\.[01]\z~';
			if (!preg_match($route,array_shift($lines),
				$match)) throw new RuntimeException('Unknown enrollment route.');
			if ($callback && (($match[1] === 'POST' && !in_array($match[2],[NodeCallback::DNS_PATH,NodeCallback::TIME_PATH,NodeCallback::SNMP_PATH,NodeCallback::SYSLOG_PATH,NodeCallback::VAULT_PATH,NodeCallback::USERS_PREVIEW,NodeCallback::USERS_APPLY],true))
				|| ($match[1] === 'GET' && in_array($match[2],[NodeCallback::USERS_PREVIEW,NodeCallback::USERS_APPLY],true)))) throw new RuntimeException('Unexpected Fleet callback method.');
			$headers=[];
			foreach ($lines as $line) {
				if (!preg_match('/\A([A-Za-z0-9-]+):[ \t]*([\x20-\x7e]*)\z/',$line,$pair)) throw new RuntimeException('Invalid enrollment header.');
				$name=strtolower($pair[1]);
				if (array_key_exists($name,$headers) || !in_array($name,['host','connection','authorization','content-type','content-length',
					'x-fleet-channel','x-fleet-peer'],true)) throw new RuntimeException('Unexpected enrollment header.');
				$headers[$name]=$pair[2];
			}
			if (!hash_equals($proof,$headers['x-fleet-channel'] ?? '')) throw new RuntimeException('Unknown enrollment channel.');
			$length=$headers['content-length'] ?? '0';
			if (!preg_match('/\A(?:0|[1-9][0-9]{0,3})\z/',$length) || (int)$length>8192 || strlen($body)>(int)$length || ($match[1]==='GET' && $length!=='0')
				|| ($match[1]==='POST' && (($headers['content-type'] ?? '')!=='application/json' || $length==='0'))) throw new RuntimeException('Invalid enrollment body.');
			while (strlen($body)<(int)$length) $body.=self::chunk($stream,$deadline,(int)$length-strlen($body));
			$object=$body===''?new \stdClass():JsonInput::decode($body,8192);
			if (!$object instanceof \stdClass) throw new RuntimeException('Expected a Fleet request object.');
			[$status,$reply]=$dispatch($match[1],$match[2],$headers['authorization'] ?? '',get_object_vars($object),$headers['x-fleet-peer'] ?? '',$headers['host'] ?? '');
		} catch (\Throwable) {
			[$status,$reply]=[400,['error'=>['code'=>'invalid_request']]];
		}
		$json=json_encode($reply,JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
		$packet="HTTP/1.0 $status Fleet\r\nContent-Type: application/json\r\nContent-Length: ".strlen($json)."\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".$json;
		$deadline = hrtime(true) + 6000000000;
		for ($offset=0,$size=strlen($packet);$offset<$size;$offset+=$sent) {
			$remaining = $deadline - hrtime(true);
			if ($remaining <= 0) break;
			$read = $error = null;
			$write = [$stream];
			if (@stream_select($read,$write,$error,intdiv($remaining,1000000000),intdiv($remaining%1000000000,1000)) !== 1) break;
			$sent = fwrite($stream,substr($packet,$offset,65536));
			if (!is_int($sent) || $sent < 1) break;
		}
	}

	public static function nginx(string $address, string $authority, string|array $peer, \FreeSense\Management\ServerCertificate $tls,string $run,#[\SensitiveParameter] string $channel, bool $callback = false, ?string $originOverlay = null, bool $managed = false, ?NodeNetworkListener $network = null): string {
		if (!preg_match('~\A/[A-Za-z0-9_./-]+\z~',$run) || !preg_match('/\A[a-f0-9]{64}\z/',$channel)) throw new RuntimeException('Invalid enrollment transport state.');
		foreach ([$tls->certificate,$tls->key] as $path) if (!preg_match('~\A/[A-Za-z0-9_./-]+\z~',$path)) throw new RuntimeException('Invalid enrollment identity location.');
		$peers = is_array($peer) ? $peer : [$peer];
		if (!$peers || !array_is_list($peers) || count($peers) > 256) throw new RuntimeException('Invalid Fleet listener peers.');
		foreach ([$address, ...$peers] as $host) if (!is_string($host) || filter_var($host, FILTER_VALIDATE_IP) === false) throw new RuntimeException('Invalid Fleet listener address.');
		if (!preg_match('/\A(\[[a-fA-F0-9:]+\]|[0-9.]+):([1-9][0-9]{0,4})\z/', $authority, $parts)
			|| trim($parts[1], '[]') !== $address || (int)$parts[2] > 65535) throw new RuntimeException('Invalid Fleet listener authority.');
		$host = $authority;
		if ($originOverlay !== null) {
			if (!$callback || ($network === null ? ($address !== '127.0.0.1' || $peer !== '127.0.0.1') : ($address !== $network->address || $peer !== $network->peer || (int)$parts[2] !== NodeCallback::PORT)) || filter_var($originOverlay, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
				throw new RuntimeException('Invalid Fleet origin authority.');
			}
			$host = '[' . $originOverlay . ']:' . NodeCallback::PORT;
		}
		$allow = implode("\n        ", array_map(static fn(string $ip): string => 'allow ' . $ip . ';', $peers));
		$callbackLocation = $managed ? '~ "^/api/v1/packages/fleet-(heartbeat|dns|time|vault|backup|users/(preview|apply))$"' : '= ' . NodeCallback::PATH;
		$location = $callback ? $callbackLocation : '~ "^/fleet/join/(begin|enroll|complete|abort|status/e-[a-f0-9]{20})$"';
		$methods = $callback && !$managed ? 'GET' : 'GET|POST';
		$socket = $callback ? 'callback.sock' : 'enroll.sock';
		return <<<NGINX
		user www www;
		worker_processes 1;
		daemon off;
		pid $run/control/nginx.pid;
		error_log /dev/null crit;
		events { worker_connections 64; }
		http {
		    access_log off;
		    server_tokens off;
		    client_body_temp_path $run/control/body;
		    proxy_temp_path $run/control/proxy;
		    fastcgi_temp_path $run/control/fastcgi;
		    uwsgi_temp_path $run/control/uwsgi;
		    scgi_temp_path $run/control/scgi;
		    client_header_timeout 4s;
		    client_body_timeout 4s;
		    client_max_body_size 8192;
		    client_body_buffer_size 16k;
		    keepalive_timeout 0;
		    upstream enrollment { server unix:$run/$socket; }
		    server {
		        listen $authority ssl;
		        server_name $address;
		        ssl_protocols TLSv1.2 TLSv1.3;
		        ssl_certificate $tls->certificate;
		        ssl_certificate_key $tls->key;
		        $allow
		        deny all;
		        location $location {
		            if (\$http_host != "$host") { return 403; }
		            if (\$request_uri != \$uri) { return 400; }
		            if (\$request_method !~ ^($methods)$) { return 405; }
		            if (\$http_transfer_encoding != "") { return 400; }
		            proxy_pass_request_headers off;
		            proxy_set_header Host "$host";
		            proxy_set_header Authorization \$http_authorization;
		            proxy_set_header Content-Type \$http_content_type;
		            proxy_set_header X-Fleet-Channel "$channel";
		            proxy_set_header X-Fleet-Peer \$remote_addr;
		            proxy_set_header Connection close;
		            proxy_http_version 1.0;
		            proxy_buffering off;
		            proxy_connect_timeout 2s;
		            proxy_read_timeout 6s;
		            proxy_pass http://enrollment;
		        }
		        location / { return 404; }
		    }
		}
		NGINX;
	}
}
