<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Interfaces;

use DOMDocument;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\SystemCommand;
use FreeSense\Network\Interfaces\Dhcp4ClientControl;
use FreeSense\Network\Ppp\PppLink;
use InvalidArgumentException;
use RuntimeException;

/**
 * Status > Interfaces actions on one interface: the DHCPv4 Release, Renew and Relinquish of the pinned page and the PPP
 * Connect and Disconnect. DHCPv6 keeps its own commands (Dhcp6ClientForm).
 */
enum InterfaceStatusForm: string implements SystemCommand {
	case Renew = 'renewDhcp4Lease';
	case Release = 'releaseDhcp4Lease';
	case Relinquish = 'relinquishDhcp4Lease';
	case Connect = 'connectPppInterface';
	case Disconnect = 'disconnectPppInterface';

	public const string PAGE = '/status/interfaces';
	public const string PATH = '/api/v1' . self::PAGE;

	public function path(): string {
		return self::PATH . '/' . match ($this) {
			self::Renew => 'renew', self::Release => 'release', self::Relinquish => 'relinquish',
			self::Connect => 'connect', self::Disconnect => 'disconnect',
		};
	}

	public function permission(): ApiPermission {
		return ApiPermission::ControlInterfaces;
	}

	public function schema(?DOMDocument $document = null): array {
		$schema = ['method' => 'PUT', 'path' => $this->path(), 'encoding' => 'json',
			'fields' => ['role' => ['type' => 'string', 'required' => true, 'minBytes' => 1, 'maxBytes' => 32, 'format' => 'assignedRole', 'label' => 'Interface']]];
		$question = match ($this) {
			self::Release => 'Release the DHCP lease? The interface loses its address until the lease is renewed.',
			self::Relinquish => 'Relinquish the DHCP lease? The server is told it is free and the stored lease is removed.',
			self::Disconnect => 'Disconnect this link? The interface is offline until it is connected again.',
			default => null,
		};
		if ($question !== null) {
			$schema['confirmation'] = $question;
		}
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	/** @param ?callable(): Dhcp4ClientControl $dhcp @param ?callable(): PppLink $ppp native owners, supplied by a test */
	public function execute(ConfigurationStore $store, array $values, callable $authorize, ?callable $dhcp = null, ?callable $ppp = null): array {
		$native = PHP_OS === 'FreeBSD' || $dhcp !== null || $ppp !== null;
		return $store->withLockedDocument(function (DOMDocument $doc) use ($values, $authorize, $dhcp, $ppp, $native): array {
			$authorize($doc);
			if (!$native) {
				throw new FormError(503, 'service_unavailable', 'Interface control requires FreeBSD.');
			}
			$role = $values['role'];
			try {
				$message = match ($this) {
					self::Renew => ($dhcp ? $dhcp() : new Dhcp4ClientControl())->renew($doc, $role),
					self::Release => ($dhcp ? $dhcp() : new Dhcp4ClientControl())->release($doc, $role),
					self::Relinquish => ($dhcp ? $dhcp() : new Dhcp4ClientControl())->relinquish($doc, $role),
					self::Connect, self::Disconnect => self::link($this, $doc, $role, $ppp ? $ppp() : new PppLink()),
				};
			} catch (InvalidArgumentException $error) {
				throw new FormError(422, 'invalid_fields', 'Check the highlighted fields.', ['role' => $error->getMessage()]);
			} catch (RuntimeException $error) {
				throw new FormError(409, 'service_unavailable', $error->getMessage());
			}
			return ['message' => $message];
		});
	}

	private static function link(self $action, DOMDocument $doc, string $role, PppLink $link): string {
		if (!in_array($role, PppLink::roles($doc), true)) {
			throw new InvalidArgumentException('This interface does not use a PPP link.');
		}
		if ($action === self::Connect) {
			return $link->configure($doc, $role);
		}
		$link->stop($role);
		return 'Disconnected the link of ' . strtoupper($role) . '.';
	}
}
