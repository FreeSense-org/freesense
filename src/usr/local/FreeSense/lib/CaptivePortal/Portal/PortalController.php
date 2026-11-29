<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\CaptivePortal\Portal;

use Closure;
use DOMDocument;
use DOMElement;
use FreeSense\CaptivePortal\PortalConfig;
use FreeSense\CaptivePortal\PortalFiles;
use FreeSense\CaptivePortal\PortalRecords;
use FreeSense\CaptivePortal\Runtime\AuthResult;
use FreeSense\CaptivePortal\Runtime\PortalAuthenticator;
use FreeSense\CaptivePortal\Runtime\PortalDatabase;
use FreeSense\CaptivePortal\Runtime\PortalLog;
use FreeSense\CaptivePortal\Runtime\SessionManager;
use FreeSense\CaptivePortal\Voucher\VoucherAuthority;
use FreeSense\CaptivePortal\ZoneSettings;
use Throwable;

/**
 * The request flow of the 1.2 portal index page for one verified client. The zone, client address and MAC come from the
 * listener and the broker, never from the request; every submitted value is bounded, and any failure grants nothing.
 */
final readonly class PortalController {
	public const int FIELD_BYTES = 1024;
	/** Failed sign-ins per client address in one window before further attempts are refused. */
	public const int ATTEMPTS = 5;
	public const int WINDOW = 60;

	/** @param Closure():int $now */
	public function __construct(private SessionManager $sessions, private PortalAuthenticator $authenticator, private VoucherAuthority $vouchers,
		private PortalDatabase $db, private PortalLog $log, private Closure $now) {}

	/**
	 * @param array{ip:string,mac:?string,station:string} $client
	 * @param array{method:string,host:string,uri:string,authority:string,https:bool,get:array<string,mixed>,post:array<string,mixed>} $request
	 */
	public function handle(DOMDocument $doc, string $zoneName, array $client, array $request): PortalReply {
		$zone = PortalConfig::zone($doc, $zoneName);
		$portal = ($request['https'] ? 'https://' : 'http://') . $request['authority'] . '/index.php?zone=' . rawurlencode($zoneName);
		$post = $request['method'] === 'POST' ? self::fields($request['post']) : [];
		$get = self::fields($request['get']);
		$redirect = ZoneSettings::url(PortalConfig::text($zone, 'redirurl')) ? PortalConfig::text($zone, 'redirurl') : ($post['redirurl'] ?? $get['redirurl'] ?? '');
		$redirect = ZoneSettings::url($redirect) ? $redirect : '';
		$view = ['doc' => $doc, 'zone' => $zoneName, 'element' => $zone, 'client' => $client, 'portal' => $portal, 'redirect' => $redirect];
		$session = $this->sessions->byAddress($zoneName, $client['ip']);
		// Another card now holds the address: it has not signed in and must not see or end that session.
		if ($session !== null && !PortalConfig::has($zone, 'nomacfilter') && $session['mac'] !== ($client['mac'] ?? '')) $session = null;

		if ($session !== null && !isset($post['logout_id'])) {
			return $this->connected($view, (string)$session['sessionid']);
		}
		if (strcasecmp($request['host'], $request['authority']) !== 0) {
			// The client believes it reached another site: send it to the portal under its own name.
			$original = preg_match('/\A[A-Za-z0-9._\[\]:-]{1,255}\z/D', $request['host']) === 1 ? 'http://' . $request['host'] . $request['uri'] : '';
			return PortalReply::redirect($portal . (ZoneSettings::url($original) ? '&redirurl=' . rawurlencode($original) : ''));
		}
		$filtering = !PortalConfig::has($zone, 'nomacfilter');
		if ($client['mac'] === null && ($filtering || PortalConfig::has($zone, 'passthrumacadd'))) {
			$this->log->session($zoneName, 'unauthenticated', 'noclientmac', $client['ip'], 'ERROR');
			return PortalReply::text('An error occurred.  Please check the system logs for more information.');
		}
		if (isset($post['logout_id'])) {
			// Only the session of this address can be ended from here.
			if ($session !== null && hash_equals((string)$session['sessionid'], $post['logout_id'])) {
				$this->sessions->disconnect($doc, $zoneName, $session, SessionManager::CAUSE_USER);
				$this->log->session($zoneName, (string)$session['username'], (string)$session['mac'], $client['ip'], 'DISCONNECT');
			}
			return PortalReply::redirect($portal);
		}
		$method = PortalConfig::text($zone, 'auth_method');
		$accept = isset($post['accept']);
		$blockedUrl = PortalConfig::text($zone, 'blockedmacsurl');
		if (($accept || $method === 'radmac' || $blockedUrl !== '') && $filtering && $client['mac'] !== null && $this->blocked($doc, $zoneName, $client['mac'])) {
			$this->log->session($zoneName, $client['mac'], $client['mac'], $client['ip'], 'Blocked MAC address');
			if (ZoneSettings::url($blockedUrl)) return PortalReply::redirect($blockedUrl);
			return $method === 'radmac' ? PortalReply::text('This MAC address has been blocked') : $this->refuse($view, 'This MAC address has been blocked');
		}
		if ($accept && PortalConfig::has($zone, 'termsconditions') && PortalConfig::text($zone, 'termsconditions') !== ''
			&& !PortalConfig::has($zone, 'customhtml') && ($post['terms'] ?? '') !== '1') {
			return $this->loginPage($view, 'Accept the terms and conditions to continue.');
		}
		if ($client['mac'] !== null && $this->consumeCredit($zoneName, $zone, $client['mac'])) {
			$this->log->session($zoneName, 'unauthenticated', $client['mac'], $client['ip'], 'ACCEPT');
			return $this->allow($view, new AuthResult(true, 'none', 'ACCEPT', '', [], 'unauthenticated'), '', 'first');
		}
		$vouchers = PortalConfig::has(PortalConfig::voucher($doc, $zoneName), 'enable');
		if ($vouchers && !$accept && isset($get['voucher'])) {
			return $this->loginPage($view, '', trim($get['voucher']));
		}
		if ($vouchers && $accept && ($post['auth_voucher'] ?? '') !== '') {
			return $this->voucher($view, trim($post['auth_voucher']));
		}
		if ($accept || $method === 'radmac') {
			return $this->credentials($view, $post, $accept);
		}
		return $this->loginPage($view);
	}

	private function voucher(array $view, string $input): PortalReply {
		['doc' => $doc, 'zone' => $zone, 'client' => $client] = $view;
		if ($this->throttled($zone, $client['ip'])) return $this->refuse($view, 'Too many attempts. Try again in a minute.', 429);
		$result = $this->vouchers->redeem($doc, $zone, $input, ($this->now)());
		$element = PortalConfig::voucher($doc, $zone);
		if ($result['minutes'] > 0) {
			$auth = new AuthResult(true, 'voucher', 'ACCEPT', '', ['session_timeout' => $result['minutes'] * 60], $result['voucher']);
			$reply = $this->allow($view, $auth, '', 'voucher');
			$this->log->session($zone, $result['voucher'], $client['mac'] ?? '', $client['ip'], "Voucher login good for {$result['minutes']} min.");
			return $reply;
		}
		$this->failed($zone, $client['ip']);
		$expired = $result['minutes'] === -1;
		$this->log->session($zone, VoucherAuthority::codes($input)[0] ?? '', $client['mac'] ?? '', $client['ip'], 'FAILURE', $expired ? 'voucher expired' : '');
		$message = PortalConfig::text($element, $expired ? 'descrmsgexpired' : 'descrmsgnoaccess') ?: 'Invalid credentials specified.';
		return $this->refuse($view, $message);
	}

	private function credentials(array $view, array $post, bool $accept): PortalReply {
		['doc' => $doc, 'zone' => $zone, 'element' => $element, 'client' => $client] = $view;
		$method = PortalConfig::text($element, 'auth_method');
		if ($method === 'radmac' && !$accept) {
			[$user, $password, $context] = ['', '', 'radmac'];
		} elseif (trim($post['auth_user2'] ?? '') !== '') {
			[$user, $password, $context] = [trim($post['auth_user2']), $post['auth_pass2'] ?? '', 'second'];
		} else {
			[$user, $password, $context] = [trim($post['auth_user'] ?? ''), $post['auth_pass'] ?? '', 'first'];
		}
		if ($this->throttled($zone, $client['ip'])) {
			return $context === 'radmac' ? PortalReply::text('Too many attempts. Try again in a minute.', 429)
				: $this->refuse($view, 'Too many attempts. Try again in a minute.', 429);
		}
		$port = hexdec(substr(hash('crc32b', $client['ip']), 0, 4));
		$result = $this->authenticator->authenticate($doc, $zone, $user, $password,
			['mac' => $client['mac'], 'ip' => $client['ip'], 'port' => (int)$port, 'station' => $client['station']], $context);
		if ($result->accepted === true) {
			$this->log->session($zone, $result->username, $client['mac'] ?? '', $client['ip'], $result->status);
			return $this->allow($view, $result, $password, $context);
		}
		$this->failed($zone, $client['ip']);
		$message = $result->message !== '' ? $result->message : 'Invalid credentials specified.';
		$this->log->session($zone, $result->username, $client['mac'] ?? '', $client['ip'], $result->status, $message);
		$url = $result->attributes['url_redirection'] ?? '';
		if (ZoneSettings::url($url)) return PortalReply::redirect($url);
		if ($context === 'radmac' && !PortalConfig::has($element, 'radmac_fallback')) return PortalReply::text($message);
		return $this->refuse($view, $message);
	}

	private function allow(array $view, AuthResult $auth, string $password, string $context): PortalReply {
		['doc' => $doc, 'zone' => $zone, 'element' => $element, 'client' => $client] = $view;
		try {
			$result = $this->sessions->allow($doc, $zone, $client, $auth, $password, $context, $view['redirect']);
		} catch (Throwable $error) {
			$this->log->line($zone, 'Could not let ' . $client['ip'] . ' through: ' . $error->getMessage());
			return $this->refuse($view, 'An error occurred.  Please check the system logs for more information.', 503);
		}
		if ($result['state'] !== 'allowed') {
			return $this->refuse($view, match ($result['state']) {
				'refused' => 'Reuse of identification not allowed.',
				'expired' => PortalConfig::text(PortalConfig::voucher($doc, $zone), 'descrmsgexpired') ?: 'Voucher expired',
				default => 'System reached maximum login capacity',
			});
		}
		if (PortalConfig::has($element, 'logoutwin_enable') && !PortalConfig::has($element, 'passthrumacadd') && $result['sessionid'] !== '') {
			return $this->connected(['redirect' => $result['redirect']] + $view, $result['sessionid'], $auth->attributes['reply_message'] ?? '');
		}
		return PortalReply::redirect($result['redirect'] !== '' ? $result['redirect'] : $view['portal']);
	}

	private function connected(array $view, string $sessionId, string $message = ''): PortalReply {
		['doc' => $doc, 'zone' => $zone, 'redirect' => $redirect, 'portal' => $portal] = $view;
		$custom = PortalFiles::page($doc, $zone, 'logout');
		if ($custom !== null) {
			return PortalReply::custom(PortalPage::substitute($custom, ['LOGOUT_URL' => $portal, 'SESSION_ID' => $sessionId, 'REDIRURL' => $redirect,
				'PORTAL_ACTION' => $portal, 'PORTAL_ZONE' => $zone, 'ZONE' => $zone, 'MESSAGE' => $message, 'PORTAL_REDIRURL' => $redirect]));
		}
		[$logo, $background] = self::images($doc, $zone);
		return PortalReply::page(PortalPage::connected($portal, $sessionId, $redirect, $message, $logo, $background));
	}

	/** @return array{?string,?string} the stored logo and background file names when the zone shows them */
	private static function images(DOMDocument $doc, string $zone): array {
		$element = PortalConfig::zone($doc, $zone);
		$found = [];
		foreach (['customlogo' => 'logo', 'custombg' => 'background'] as $flag => $kind) {
			$name = null;
			if (PortalConfig::has($element, $flag)) {
				foreach (PortalFiles::listing($doc, $zone) as $file) {
					if (str_starts_with($file['name'], PortalFiles::IMAGES[$kind] . '.') && PortalFiles::validName($file['name'])) $name = $file['name'];
				}
			}
			$found[] = $name;
		}
		return $found;
	}

	private function values(array $view, string $message, string $voucher): array {
		['zone' => $zone, 'element' => $element, 'client' => $client, 'portal' => $portal, 'redirect' => $redirect] = $view;
		$preauth = PortalConfig::text($element, 'preauthurl');
		return ['PORTAL_ACTION' => $portal, 'PORTAL_ZONE' => $zone, 'PORTAL_REDIRURL' => $preauth !== '' ? $preauth : $redirect,
			'PORTAL_MESSAGE' => $message, 'CLIENT_MAC' => $client['mac'] ?? '', 'CLIENT_IP' => $client['ip'], 'USERNAME' => '', 'PASSWORD' => '',
			'VOUCHER' => $voucher];
	}

	private function loginPage(array $view, string $message = '', string $voucher = ''): PortalReply {
		['doc' => $doc, 'zone' => $zone, 'element' => $element, 'portal' => $portal] = $view;
		$values = $this->values($view, $message, $voucher);
		$custom = PortalConfig::has($element, 'customhtml') ? PortalFiles::page($doc, $zone, 'html') : null;
		if ($custom !== null) return PortalReply::custom(PortalPage::substitute($custom, $values));
		$terms = base64_decode(PortalConfig::text($element, 'termsconditions'), true);
		$method = PortalConfig::text($element, 'auth_method');
		[$logo, $background] = self::images($doc, $zone);
		return PortalReply::page(PortalPage::login(['action' => $portal, 'redirect' => $values['PORTAL_REDIRURL'], 'message' => $message,
			'voucher' => $voucher, 'credentials' => $method !== 'none', 'vouchers' => PortalConfig::has(PortalConfig::voucher($doc, $zone), 'enable'),
			'second' => $method === 'authserver' && PortalConfig::text($element, 'auth_server2') !== '',
			'terms' => $terms === false || preg_match('//u', $terms) !== 1 ? '' : $terms], $logo, $background));
	}

	private function refuse(array $view, string $message, int $status = 200): PortalReply {
		['doc' => $doc, 'zone' => $zone, 'portal' => $portal] = $view;
		$custom = PortalFiles::page($doc, $zone, 'err');
		if ($custom !== null) {
			$reply = PortalReply::custom(PortalPage::substitute($custom, $this->values($view, $message, '')));
		} else {
			[$logo, $background] = self::images($doc, $zone);
			$reply = PortalReply::page(PortalPage::error($message, $portal, $logo, $background));
		}
		return $status === 200 ? $reply : new PortalReply($status, $reply->headers, $reply->body);
	}

	private function blocked(DOMDocument $doc, string $zone, string $mac): bool {
		$bytes = (string)hex2bin(str_replace(':', '', $mac));
		foreach (PortalRecords::Mac->all($doc, $zone) as $record) {
			[$entry, $length] = array_pad(explode('/', strtolower($record['mac'] ?? ''), 2), 2, '48');
			if (($record['action'] ?? '') !== 'block' || PortalRecords::mac($entry) === null || !ctype_digit($length)) continue;
			$other = (string)hex2bin(str_replace(':', '', $entry));
			$length = min(48, (int)$length);
			$whole = $length >> 3;
			$rest = $length % 8;
			if (substr($bytes, 0, $whole) === substr($other, 0, $whole)
				&& ($rest === 0 || (ord($bytes[$whole]) >> (8 - $rest)) === (ord($other[$whole]) >> (8 - $rest)))) {
				return true;
			}
		}
		return false;
	}

	/** Pass-through credits (1.2 portal_consume_passthrough_credit()): a card may connect a few times without signing in. */
	private function consumeCredit(string $zoneName, DOMElement $zone, string $mac): bool {
		$count = (int)PortalConfig::text($zone, 'freelogins_count');
		$hours = (int)PortalConfig::text($zone, 'freelogins_resettimeout');
		if ($count < 1 || $hours < 1) return false;
		return $this->db->transaction(function () use ($zoneName, $zone, $mac, $count, $hours): bool {
			$now = ($this->now)();
			$row = $this->db->query('SELECT first_seen, remaining FROM credits WHERE zone = ? AND mac = ?', [$zoneName, $mac])[0] ?? null;
			if ($row !== null && $row['first_seen'] + $hours * 3600 > $now) {
				if ($row['remaining'] < 1) {
					if (PortalConfig::has($zone, 'freelogins_updatetimeouts')) {
						$this->db->query('UPDATE credits SET first_seen = ? WHERE zone = ? AND mac = ?', [$now, $zoneName, $mac]);
					}
					return false;
				}
				$this->db->query('UPDATE credits SET remaining = remaining - 1 WHERE zone = ? AND mac = ?', [$zoneName, $mac]);
				return true;
			}
			$this->db->query('INSERT OR REPLACE INTO credits (zone, mac, first_seen, remaining) VALUES (?, ?, ?, ?)', [$zoneName, $mac, $now, $count - 1]);
			return true;
		});
	}

	private function throttled(string $zone, string $ip): bool {
		$this->db->query('DELETE FROM attempts WHERE at <= ?', [($this->now)() - self::WINDOW]);
		return (int)$this->db->query('SELECT count(*) AS n FROM attempts WHERE zone = ? AND ip = ?', [$zone, $ip])[0]['n'] >= self::ATTEMPTS;
	}

	private function failed(string $zone, string $ip): void {
		$this->db->query('INSERT INTO attempts (zone, ip, at) VALUES (?, ?, ?)', [$zone, $ip, ($this->now)()]);
	}

	/** @return array<string,string> only bounded plain strings; arrays and oversized values are dropped */
	private static function fields(array $raw): array {
		$fields = [];
		foreach (['redirurl', 'auth_user', 'auth_pass', 'auth_user2', 'auth_pass2', 'auth_voucher', 'voucher', 'accept', 'logout_id', 'terms'] as $name) {
			$value = $raw[$name] ?? null;
			if (is_string($value) && strlen($value) <= self::FIELD_BYTES && !str_contains($value, "\0")) $fields[$name] = $value;
		}
		return $fields;
	}
}
