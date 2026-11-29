<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Http\Firewall;

use FreeSense\Http\FormError;
use FreeSense\Http\FormInput;
use FreeSense\Http\ManagementResponse;
use FreeSense\Http\SystemCommand;
use DOMDocument;
use DOMXPath;
use DomainException;
use FreeSense\Auth\ApiPermission;
use FreeSense\Config\ConfigurationStore;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\VirtualIp\VirtualIp;
use FreeSense\Network\VirtualIp\VirtualIps;
use FreeSense\Network\VirtualIp\VirtualIpService;
use FreeSense\Validation\InvalidField;
use InvalidArgumentException;
use RuntimeException;

/** Each edit addresses one reviewed entry. The list owner controls removal and native activation. */
enum VirtualIpForm: string implements SystemCommand {
	case Create = 'createVirtualIp';
	case Edit = 'editVirtualIp';
	case Remove = 'removeVirtualIp';
	case Apply = 'applyVirtualIps';
	case Rollback = 'rollbackVirtualIps';

	public const string PAGE = '/firewall/virtual-ips';
	public const string PATH = '/api/v1' . self::PAGE;
	/** Fields only a CARP entry stores. */
	private const array CARP_FIELDS = ['vhid', 'advbase', 'advskew', 'password', 'password_confirm'];

	public function path(): string {
		return self::PATH . match ($this) {
			self::Create => '', self::Edit => '/edit', self::Remove => '/remove', self::Apply => '/apply', self::Rollback => '/rollback',
		};
	}

	public function permission(): ApiPermission {
		return match ($this) { self::Create, self::Edit => ApiPermission::EditVirtualIp, default => ApiPermission::ManageVirtualIps };
	}

	/** The pinned interface list: assigned interfaces, CARP addresses (parents of IP Aliases) and localhost. */
	public static function interfaces(?DOMDocument $document): array {
		if ($document === null) {
			return ['lan' => 'LAN', 'wan' => 'WAN', 'lo0' => 'Localhost'];
		}
		$choices = [];
		$path = new DOMXPath($document);
		foreach (InterfaceBinding::allocation($document)['assignments'] as $row) {
			$role = $row['role'];
			$descr = trim($path->evaluate("string(/freesense/interfaces/$role/descr)"));
			$choices[$role] = $descr !== '' ? $descr : strtoupper($role);
		}
		try {
			foreach (VirtualIps::entries($document) as $vip) {
				if (($vip['mode'] ?? '') === 'carp') {
					$choices[VirtualIp::PARENT . $vip['id']] = $vip['address'] . ' (' . (($vip['description'] ?? '') !== '' ? $vip['description'] : 'vhid: ' . $vip['vhid']) . ')';
				}
			}
		} catch (InvalidArgumentException) {
			// A catalog that does not read offers no parents; the list page reports it.
		}
		$choices['lo0'] = 'Localhost';
		return $choices;
	}

	public function schema(?DOMDocument $document = null): array {
		$fields = ['revision' => ['type'=>'revision', 'required'=>true]];
		if ($this === self::Remove || $this === self::Edit) {
			$fields['id'] = ['type'=>'string', 'required'=>true, 'maxBytes'=>32, 'label'=>'Virtual IP ID'];
		}
		$interfaces = self::interfaces($document);
		if ($this === self::Create || $this === self::Edit) {
			$text = static fn(string $label, int $max, string $format = 'digitsOrEmpty'): array
				=> ['type'=>'string', 'format'=>$format, 'maxBytes'=>$max, 'required'=>false, 'label'=>$label];
			// The pinned edit page order.
			$fields['mode'] = ['type'=>'enum', 'choices'=>array_keys(VirtualIp::MODES), 'required'=>false, 'label'=>'Type'];
			$fields['role'] = ['type'=>'enum', 'choices'=>array_map('strval', array_keys($interfaces)), 'required'=>true, 'label'=>'Interface'];
			$fields['type'] = ['type'=>'enum', 'choices'=>array_keys(VirtualIp::TYPES), 'required'=>false, 'label'=>'Address type'];
			$fields['address'] = ['type'=>'string', 'format'=>'ip', 'maxBytes'=>45, 'required'=>true, 'label'=>'Virtual IP address'];
			$fields['subnet_bits'] = $text('Prefix length', 3);
			$fields['noexpand'] = ['type'=>'boolean', 'required'=>false, 'label'=>'Disable expansion of this entry into IPs on NAT lists'];
			$fields['password'] = ['type'=>'string', 'maxBytes'=>128, 'required'=>false, 'sensitive'=>true, 'label'=>'Virtual IP Password'];
			$fields['password_confirm'] = ['type'=>'string', 'maxBytes'=>128, 'required'=>false, 'sensitive'=>true, 'label'=>'Confirm password'];
			$fields['vhid'] = $text('VHID Group', 3);
			$fields['advbase'] = $text('Advertising base', 3);
			$fields['advskew'] = $text('Advertising skew', 3);
			$fields['description'] = $text('Description', 200, 'printableLine');
		}
		$schema = ['method'=>'PUT', 'path'=>$this->path(), 'encoding'=>'json', 'fields'=>$fields];
		if (isset($fields['mode'])) $schema['choiceLabels'] = ['mode'=>VirtualIp::MODES, 'type'=>VirtualIp::TYPES, 'role'=>$interfaces];
		if ($this===self::Apply) { $schema['confirmation']='Apply the reviewed virtual IP addresses to the assigned interfaces?'; }
		if ($this===self::Rollback) { $schema['confirmation']='Restore the previous confirmed virtual IP addresses?'; }
		$schema['maxRequestBytes'] = FormInput::limits($schema)[0];
		return $schema;
	}

	public static function listing(ConfigurationStore $store,DOMDocument $doc): ManagementResponse {
		$draft = VirtualIps::draft($doc);
		try { $confirmed = (new VirtualIpService($store))->status(); }
		catch (RuntimeException | \JsonException) { $confirmed = null; }
		if ($confirmed !== null) {
			$confirmed['addresses'] = array_map(static fn(array $link): array => array_diff_key($link, ['key' => true]), $confirmed['addresses']);
		}
		// Proxy ARP needs choparp; the list says so instead of looking active (System\ProgramAvailability).
		$proxy = array_filter($draft['addresses'], static fn(array $row): bool => ($row['mode'] ?? 'ipalias') === 'proxyarp');
		$missing = $proxy === [] ? [] : (new \FreeSense\System\ProgramAvailability())->missing(['choparp']);
		$draft['addresses'] = array_map(VirtualIps::shown(...), $draft['addresses']);
		return new ManagementResponse(200,['data'=>$draft + ['interfaces'=>(object)self::interfaces($doc), 'confirmed'=>$confirmed, 'missingPrograms'=>$missing]]);
	}

	public static function editor(DOMDocument $doc,string $path): ManagementResponse {
		$draft = VirtualIps::draft($doc);
		$row = null;
		if ($path !== self::PATH . '/edit') {
			$i = array_search(basename($path),array_column($draft['addresses'],'id'),true);
			if ($i === false) { return ManagementResponse::error(404,'not_found','The selected virtual IP is unavailable.'); }
			$row = VirtualIps::shown($draft['addresses'][$i]);
		}
		// The pinned defaults of a new entry: the next VHID group, base 1 and skew 0.
		$vhid = max([0, ...array_map('intval', array_column($draft['addresses'], 'vhid'))]) + 1;
		return new ManagementResponse(200,['data'=>['revision'=>$draft['revision'],'row'=>$row, 'defaults'=>['vhid'=>(string)min(255, $vhid), 'advbase'=>'1', 'advskew'=>'0']]]);
	}

	/** The row an edit saves: CARP fields only for CARP, and an empty password keeps the saved one. */
	private static function row(string $id, array $values, ?array $saved): array {
		$mode = $values['mode'] ?? 'ipalias';
		$password = $values['password'] ?? '';
		$confirm = $values['password_confirm'] ?? '';
		if ($mode === 'carp') {
			if ($password !== $confirm) {
				throw new InvalidField('password_confirm', 'Password and confirm password must match.');
			}
			$values['password'] = $password !== '' ? $password : ($saved['password'] ?? '');
		} else {
			$values = array_diff_key($values, array_flip(self::CARP_FIELDS));
		}
		unset($values['password_confirm'], $values['revision'], $values['id']);
		// Empty values and an unchecked expansion box are the defaults.
		$values = array_filter($values, static fn(mixed $value): bool => $value !== '' && $value !== false);
		return ['id' => $id] + $values;
	}

	/** @return list<string> what the operator reads after an apply, one fixed sentence each so the page can translate them */
	public static function notices(bool $rollback, array $result): array {
		$notices = [$rollback ? 'Previous virtual IP configuration restored.' : 'Virtual IP changes applied.'];
		if (array_any($result['addresses'], static fn(array $link): bool => isset($link['advskew']))) {
			$notices[] = 'The firewall passes the CARP advertisements of the other node; other saved firewall changes still need to be applied.';
		}
		if (isset($result['devices'])) {
			$notices[] = 'A virtual device on these addresses could not be applied:';
			$notices[] = $result['devices'];
		}
		if ($result['proxyArp']['missing'] ?? false) $notices[] = 'Proxy ARP is not running because choparp is not installed.';
		return $notices;
	}

	public function execute(ConfigurationStore $store,array $values,callable $authorize): array {
		try {
			if ($this===self::Apply || $this===self::Rollback) {
				return $store->withLockedDocument(function (DOMDocument $doc) use ($store,$values,$authorize): array {
					$authorize($doc);
					if (PHP_OS!=='FreeBSD') { throw new FormError(503,'service_unavailable','Native virtual IP activation requires FreeBSD.'); }
					$result = (new VirtualIpService($store))->apply($doc,$values['revision'],$this===self::Rollback);
					// GIF, GRE and VXLAN tunnels sent from a virtual IP follow its address.
					try {
						$native = (new \FreeSense\Network\Devices\DeviceActivation())->apply($doc);
						$refused = array_intersect_key($native['pending'], array_flip($native['failed']));
						if ($refused !== []) $result['devices'] = implode(' ', $refused);
					}
					catch (RuntimeException $error) { $result['devices'] = $error->getMessage(); }
					$result['notices'] = self::notices($this === self::Rollback, $result);
					$result['message'] = implode(' ', $result['notices']);
					$result['addresses'] = array_map(static fn(array $link): array => array_diff_key($link, ['key' => true]), $result['addresses']);
					return $result;
				});
			}
			return $store->editDocument(function (DOMDocument $doc) use ($values,$authorize): array {
				$authorize($doc);
				$draft = VirtualIps::draft($doc);
				if (!hash_equals($draft['revision'],$values['revision'])) { throw new DomainException('Virtual IP settings changed.'); }
				$rows = $draft['addresses'];
				// A new entry gets a 1.2 style identifier of its own.
				$id = $values['id'] ?? bin2hex(random_bytes(16));
				if ($this === self::Create) { $index = count($rows); }
				else {
					$index = array_search($id,array_column($rows,'id'),true);
					if ($index===false) { throw new InvalidField('id','The selected virtual IP is unavailable.'); }
				}
				if ($this === self::Remove) { array_splice($rows,$index,1); }
				else { $rows[$index] = self::row($id, $values, $rows[$index] ?? null); }
				$next = VirtualIps::replace($doc,$draft['revision'],$rows);
				return ['revision'=>$next['revision'],'id'=>$id];
			});
		} catch (DomainException $error) {
			throw new FormError(409,'revision_conflict',$error->getMessage());
		} catch (InvalidArgumentException $error) {
			// A removal has one visible subject: say there why it cannot go.
			if ($this === self::Remove) { $error = new InvalidField('id', $error->getMessage()); }
			throw FormError::validation($error,$this->schema()['fields'],$error->getMessage());
		}
	}
}
