<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Validation;

use FreeSense\Firewall\Aliases\AddressAliases;
use FreeSense\Network\IpLiteral;
use FreeSense\Network\Interfaces\InterfaceBinding;
use FreeSense\Network\Interfaces\LanAddress;

/** Allowlisted form formats. These checks never perform name resolution or inspect an interface. */
enum TextFormat: string {
	case DnsOwner = 'dnsOwner';
	case DnsMailbox = 'dnsMailbox';
	case SnmpOid = 'snmpOid';
	case UnicastSource = 'unicastSource';
	case SnmpCommunity = 'snmpCommunity';
	case ServiceIdentifier = 'serviceIdentifier';
	case NetworkHost = 'networkHost';
	case DnsLookupHost = 'dnsLookupHost';
	case SerialCallout = 'serialCallout';
	case TcpFlags = 'tcpFlags';
	case InterfaceDevice = 'interfaceDevice';
	case ConfigurationRevision = 'configurationRevision';
	case StateSearch = 'stateSearch';
	case DiskDevice = 'diskDevice';
	case PfTableName = 'pfTableName';
	case StateRuleNumbers = 'stateRuleNumbers';
	case ComparisonCode = 'comparisonCode';
	case ApiKeyDescription = 'apiKeyDescription';
	case ApiKeyId = 'apiKeyId';
	case Identifier128 = 'identifier128';
	case Key32 = 'key32';
	case Ipv4Host32 = 'ipv4Host32';
	case ConnectedHost = 'connectedHost';
	case RoutedPeerPrefix = 'routedPeerPrefix';
	case RoutedHostPrefix = 'routedHostPrefix';
	case Ipv4ConnectedHost = 'ipv4ConnectedHost';
	case PrintableLine = 'printableLine';
	case HttpBasicUser = 'httpBasicUser';
	case EmailOrEmpty = 'emailOrEmpty';
	case NetworkHostOrEmpty = 'networkHostOrEmpty';
	case DigitsOrEmpty = 'digitsOrEmpty';
	case MssOrEmpty = 'mssOrEmpty';
	case IpOrEmpty = 'ipOrEmpty';
	case Ipv4OrEmpty = 'ipv4OrEmpty';
	case PfHostIdOrEmpty = 'pfHostIdOrEmpty';
	case FingerprintOrEmpty = 'fingerprintOrEmpty';
	case InternalRole = 'internalRole';
	case InterfaceGroupName = 'interfaceGroupName';
	case AssignedRole = 'assignedRole';
	case MdnsFilter = 'mdnsFilter';
	case Filename = 'filename';
	case ClockTime = 'clockTime';
	case AliasName = 'aliasName';
	case AliasMember = 'aliasMember';
	case PortAliasMember = 'portAliasMember';
	case Hostname = 'hostname';
	case DnsDomain = 'dnsDomain';
	case DnsLabel = 'dnsLabel';
	case Mac = 'mac';
	case DhcpMac = 'dhcpMac';
	case DhcpClientId = 'dhcpClientId';
	case Ip = 'ip';
	case IpBind = 'ipBind';
	case Ipv4 = 'ipv4';
	case DnsEndpoint = 'dnsEndpoint';
	case SyslogTarget = 'syslogTarget';
	case DnsUpstream = 'dnsUpstream';
	case RoutingGatewayHost = 'routingGatewayHost';
	case RoutingMonitorHost = 'routingMonitorHost';
	case RoutingGatewayRef = 'routingGatewayRef';
	case RouteDestination = 'routeDestination';
	case RoutedHost = 'routedHost';
	case RoutedEndpoint = 'routedEndpoint';
	case Ipv4Unicast = 'ipv4Unicast';
	case Ipv4HostOrNetwork = 'ipv4HostOrNetwork';
	case Ipv4HostNetworkOrAlias = 'ipv4HostNetworkOrAlias';
	case Ipv4UnicastSelector = 'ipv4UnicastSelector';
	case Ipv4RemoteSelector = 'ipv4RemoteSelector';
	case OutboundIpv4Match = 'outboundIpv4Match';
	case NatSelector = 'natSelector';
	case NatSelectorAny = 'natSelectorAny';
	case NatTargetAny = 'natTargetAny';
	case Ipv4ForwardableMulticast = 'ipv4ForwardableMulticast';
	case Ipv6ForwardableMulticast = 'ipv6ForwardableMulticast';
	case Ipv4LinkMulticast = 'ipv4LinkMulticast';
	case Ipv6LinkMulticast = 'ipv6LinkMulticast';
	case Ipv6 = 'ipv6';
	case IpHostOrNetwork = 'ipHostOrNetwork';
	case IpCidr = 'ipCidr';
	case Ipv4Cidr = 'ipv4Cidr';
	case Ipv6Cidr = 'ipv6Cidr';
	case Ipv6Routed64 = 'ipv6Routed64';
	case Ipv6RoutedHost = 'ipv6RoutedHost';
	case IpNetwork = 'ipNetwork';
	case Ipv4Network = 'ipv4Network';
	case Ipv6Network = 'ipv6Network';
	case AccountName = 'accountName';
	case AccountGroupName = 'accountGroupName';
	case AccountLocalGroupName = 'accountLocalGroupName';
	case AccountExpiry = 'accountExpiry';
	case PrivilegeId = 'privilegeId';
	case FleetInvitation = 'fleetInvitation';
	case FleetJoinKeyOrEmpty = 'fleetJoinKeyOrEmpty';

	public function description(): string {
		return match ($this) {
			self::DnsOwner => 'DNS owner name, @ for the zone apex, or a leftmost wildcard',
			self::DnsMailbox => 'DNS mailbox name or an address with a single-label local part',
			self::SnmpOid => 'numeric subtree beneath the Internet OID 1.3.6.1',
			self::UnicastSource => 'unicast host or aligned source network',
			self::SnmpCommunity => 'community name using letters, digits, dot, underscore, tilde or hyphen',
			self::ServiceIdentifier => 'service identifier beginning with a letter or digit',
			self::NetworkHost => 'DNS hostname or IPv4/IPv6 address',
			self::DnsLookupHost => 'DNS lookup hostname or IP address',
			self::SerialCallout => 'FreeBSD serial callout device',
			self::TcpFlags => 'TCP flags using F, S, R, P, A, U, E or W',
			self::InterfaceDevice => 'native interface name or assigned role',
			self::ConfigurationRevision => 'saved configuration revision',
			self::StateSearch => 'printable state search text',
			self::DiskDevice => 'native disk device name such as da0 or nvme0',
			self::PfTableName => 'FreeSense firewall table name',
			self::StateRuleNumbers => 'comma-separated native rule numbers',
			self::ComparisonCode => 'six decimal comparison digits',
			self::ApiKeyDescription => 'single-line key purpose without credentials',
			self::ApiKeyId => '12 hexadecimal digits from the public API key ID',
			self::Identifier128 => '32-character lowercase hexadecimal identifier',
			self::Key32 => 'nonzero 32-byte key in canonical Base64',
			self::Ipv4Host32 => 'unicast IPv4 host with a /32 prefix',
			self::ConnectedHost => 'usable IPv4 host with prefix or routed IPv6 host with /64',
			self::RoutedPeerPrefix => 'connected host prefix or aligned routed site prefix',
			self::RoutedHostPrefix => 'unicast IPv4 /32 or routed IPv6 /128 host',
			self::Ipv4ConnectedHost => 'usable IPv4 host on a connected /1 through /31 prefix',
			self::PrintableLine => 'single line of printable text',
			self::HttpBasicUser => 'HTTP Basic username without a colon',
			self::EmailOrEmpty => 'email address, or leave it empty',
			self::NetworkHostOrEmpty => 'DNS hostname or IPv4/IPv6 address, or leave it empty',
			self::DigitsOrEmpty => 'whole number without sign, or leave it empty',
			self::MssOrEmpty => 'maximum segment size from 576 to 65535, or leave it empty',
			self::IpOrEmpty => 'IPv4 or IPv6 address, or leave it empty',
			self::Ipv4OrEmpty => 'IPv4 address, or leave it empty',
			self::PfHostIdOrEmpty => 'non-zero hexadecimal host identifier of at most 8 digits, or leave it empty',
			self::FingerprintOrEmpty => 'SHA-256 fingerprint of 64 hexadecimal digits, optionally separated by colons, or leave it empty',
			self::InternalRole => 'LAN or OPT interface role',
			self::InterfaceGroupName => 'unreserved interface group name',
			self::AssignedRole => 'LAN, WAN or OPT interface role',
			self::MdnsFilter => 'case-sensitive mDNS filter name such as _ipp',
			self::DnsLabel => 'single DNS hostname label',
			self::DnsDomain => 'DNS domain without a trailing dot',
			self::DhcpMac => 'unicast client MAC address',
			self::DhcpClientId => 'DHCP client identifier (hexadecimal bytes or ASCII)',
			self::ClockTime => 'time of day as HH:MM', self::Filename => 'filename', self::Hostname => 'DNS hostname', self::Mac => 'colon-separated MAC address',
			self::PortAliasMember => 'port, service, inclusive range or @Alias reference', self::AliasName => 'alias name',
				self::AliasMember => 'IP address, aligned network, hostname or @Alias reference',
			self::Ip => 'IP address', self::Ipv4 => 'IPv4 address', self::Ipv6 => 'IPv6 address',
			self::DnsEndpoint => 'DNS server address with an optional #certificate-hostname',
			self::SyslogTarget => 'syslog server hostname or IP address with optional UDP port',
			self::DnsUpstream => 'unicast IPv4 or routed IPv6 DNS server address',
			self::RoutingGatewayHost => 'unicast next hop on the selected interface',
			self::RoutingMonitorHost => 'unicast monitor address, or empty to probe the gateway',
			self::RoutingGatewayRef => 'named or WAN gateway reference',
			self::RouteDestination => 'unicast host or aligned destination prefix',
			self::RoutedEndpoint => 'routed IP address or DNS hostname',
			self::RoutedHost => 'unicast IPv4 or routed IPv6 host address',
			self::Ipv4Unicast => 'unicast IPv4 host address',
			self::Ipv4HostOrNetwork => 'literal IPv4 host or aligned IPv4 network',
			self::Ipv4UnicastSelector => 'unicast IPv4 host or aligned subnet',
			self::Ipv4RemoteSelector => 'any or a unicast IPv4 host or aligned subnet',
			self::OutboundIpv4Match => 'any, an IPv4 host or aligned network, or @AddressAlias',
			self::NatSelector => 'any, an IPv4 host or aligned network, @AddressAlias, self, address:role or network:role',
			self::NatSelectorAny => 'any, an IPv4 or IPv6 host or aligned network, @AddressAlias, self, address:role or network:role',
			self::NatTargetAny => 'an IPv4 or IPv6 address, @AddressAlias or address:role',
			self::Ipv4HostNetworkOrAlias => 'IPv4 host, aligned IPv4 network or @AddressAlias',
			self::Ipv4ForwardableMulticast => 'IPv4 multicast group beyond the local link',
			self::Ipv6ForwardableMulticast => 'IPv6 multicast group beyond the local link',
			self::Ipv4LinkMulticast => 'link-local IPv4 multicast group',
			self::Ipv6LinkMulticast => 'link-local IPv6 multicast group',
			self::IpBind => 'single IPv4 or IPv6 listener address',
			self::Ipv6Routed64 => 'global or unique-local IPv6 host with a /64 prefix',
			self::Ipv6RoutedHost => 'global or unique-local IPv6 address',
			self::IpHostOrNetwork => 'IPv4 or IPv6 address or aligned network',
			self::IpCidr => 'IP address with a prefix', self::Ipv4Cidr => 'IPv4 address with a prefix',
			self::Ipv6Cidr => 'IPv6 address with a prefix', self::IpNetwork => 'network prefix with zero host bits',
			self::Ipv4Network => 'IPv4 network prefix with zero host bits', self::Ipv6Network => 'IPv6 network prefix with zero host bits',
			self::AccountName => 'user name of letters, digits, dot, underscore and hyphen, up to 32 characters, not starting with a hyphen',
			self::AccountGroupName => 'group name of letters, digits, dot, underscore, hyphen and inner spaces, up to 64 characters',
			self::AccountLocalGroupName => 'local group name of letters, digits, dot, underscore and hyphen, up to 16 characters, not starting with a hyphen',
			self::AccountExpiry => 'date as MM/DD/YYYY, or empty for no expiry',
			self::PrivilegeId => 'privilege identifier',
			self::FleetInvitation => 'Fleet invitation with one join link and an optional Key line',
			self::FleetJoinKeyOrEmpty => 'Fleet join key (FLT-XXXX-XXXX-XXXX-XXXX-XXXX) or leave it empty',
		};
	}

	public function accepts(string $text): bool {
		switch ($this) {
			case self::DnsOwner:
				if ($text === '@') return true;
				$owner = str_ends_with($text,'.') ? substr($text,0,-1) : $text;
				if ($owner === '' || strlen($owner) > 253) return false;
				foreach (explode('.',$owner) as $index=>$label) {
					if ($index === 0 && $label === '*') continue;
					if (!preg_match('/\A[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\z/',$label)) return false;
				}
				return true;
			case self::DnsMailbox:
				if (str_contains($text,'@')) {
					[$local,$domain] = explode('@',$text,2);
					if (!self::DnsLabel->accepts($local)) return false;
					$text = "$local.$domain";
				}
				return str_contains(rtrim($text,'.'),'.') && self::Hostname->accepts($text);
			case self::SnmpOid:
				if (strlen($text) > 256 || !preg_match('/\A\.?1\.3\.6\.1(?:\.(?:0|[1-9][0-9]{0,9})){1,124}\z/', $text)) return false;
				return !array_any(explode('.', ltrim($text, '.')), static fn(string $arc): bool => (int)$arc > 4294967295);
			case self::UnicastSource:
				$ip = IpLiteral::parse($text);
				if ($ip === null || ($ip->prefix !== null && !$ip->isNetwork())) return false;
				if ($ip->version() === 6) {
					if (!$ip->isRoutedIpv6()) return false;
					$minimum = $ip->overlaps(IpLiteral::parse('2000::/3')) ? 3 : 7;
					return $ip->prefix === null || $ip->prefix >= $minimum;
				}
				foreach (['0.0.0.0/8','127.0.0.0/8','224.0.0.0/3'] as $reserved) {
					if ($ip->overlaps(IpLiteral::parse($reserved))) return false;
				}
				return true;
			case self::SnmpCommunity:
				return preg_match('/\A[A-Za-z0-9_.~-]{1,64}\z/', $text) === 1;
			case self::ServiceIdentifier:
				return preg_match('/\A[a-z0-9][a-z0-9_-]{0,63}\z/iD', $text) === 1;
			case self::DnsLookupHost:
				return \FreeSense\Dns\LookupName::parse($text) !== null;
			case self::NetworkHost:
				return self::Ip->accepts($text) || self::DnsDomain->accepts($text);
			case self::SerialCallout:
				return preg_match('~\A/dev/cua[uU][0-9]{1,3}\z~D', $text) === 1;
			case self::TcpFlags:
				return preg_match('/\A[FSRPAUEW]{1,8}\z/i', $text) === 1;
			case self::InterfaceDevice:
				return \FreeSense\Network\Diagnostics\SnapshotCollector::validDevice($text);
			case self::ConfigurationRevision:
				return preg_match('/\Acfg-[0-9a-f]{16}\z/', $text) === 1;
			case self::StateSearch:
				return strlen($text) <= 100 && self::PrintableLine->accepts($text);
			case self::DiskDevice:
				return preg_match('/\A[a-z]{2,8}[0-9]{1,3}\z/', $text) === 1;
			case self::PfTableName:
				return preg_match('/\A(?:(?:fs20a|fsurl)_[0-9a-f]{24}|sshguard|virusprot|bogons|bogonsv6)\z/', $text) === 1;
			case self::StateRuleNumbers:
				if ($text === '' || strlen($text) > 549) {
					return false;
				}
				$ids = explode(',', $text);
				if (count($ids) > 50 || count($ids) !== count(array_unique($ids, SORT_STRING))) {
					return false;
				}
				foreach ($ids as $id) {
					if (!preg_match('/\A(?:0|[1-9][0-9]{0,9})\z/', $id) || (int)$id > 4294967295) {
						return false;
					}
				}
				return true;
			case self::Ipv4UnicastSelector:
				return IpLiteral::ipv4UnicastSelector($text) !== null;
			case self::Ipv4RemoteSelector:
				return $text === 'any' || self::Ipv4UnicastSelector->accepts($text);
			case self::OutboundIpv4Match:
				return $text === 'any' || self::Ipv4HostNetworkOrAlias->accepts($text);
			case self::NatSelector:
				return $text === '' || $text === 'self' || preg_match('/\A(?:network|address):(?:wan|lan|opt[1-9][0-9]{0,28})\z/', $text) === 1
					|| self::OutboundIpv4Match->accepts($text);
			case self::NatSelectorAny:
				return self::NatSelector->accepts($text) || self::IpHostOrNetwork->accepts($text) || self::IpNetwork->accepts($text);
			case self::NatTargetAny:
				return $text === '' || preg_match('/\Aaddress:(?:wan|lan|opt[1-9][0-9]{0,28})\z/', $text) === 1
					|| (str_starts_with($text, '@') ? self::AliasName->accepts(substr($text, 1)) : self::Ip->accepts($text));
			case self::Ipv4HostNetworkOrAlias:
				return str_starts_with($text, '@') ? self::AliasName->accepts(substr($text, 1)) : self::Ipv4HostOrNetwork->accepts($text);
			case self::Ipv4HostOrNetwork:
				return IpLiteral::ipv4HostOrNetwork($text) !== null;
			case self::ComparisonCode:
				return preg_match('/\A[0-9]{6}\z/', $text) === 1;
			case self::ApiKeyDescription:
				return trim($text) !== '' && strlen($text) <= 120 && self::PrintableLine->accepts($text)
					&& !preg_match('/fsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}/i',$text);
			case self::ApiKeyId:
				return preg_match('/\A[0-9a-fA-F]{12}\z/',$text) === 1;
			case self::Identifier128:
				return preg_match('/\A[a-f0-9]{32}\z/', $text) === 1;
			case self::Key32:
				$raw = strlen($text) === 44 ? base64_decode($text, true) : false;
				return $raw !== false && strlen($raw) === 32 && $raw !== str_repeat("\0", 32) && base64_encode($raw) === $text;
			case self::ConnectedHost:
				return self::Ipv4ConnectedHost->accepts($text) || self::Ipv6Routed64->accepts($text);
			case self::RoutedPeerPrefix:
				if (self::RoutedHostPrefix->accepts($text)) return true;
				$ip = IpLiteral::parse($text);
				return $ip?->prefix !== null && $ip->prefix < ($ip->version() === 4 ? 32 : 128) && self::RouteDestination->accepts($text);
			case self::RoutedHostPrefix:
				return self::Ipv4Host32->accepts($text) || (str_ends_with($text, '/128')
					&& self::Ipv6RoutedHost->accepts(substr($text, 0, -4)));
			case self::Ipv4Host32:
				$ip = IpLiteral::parse($text);
				return $ip?->prefix === 32 && $ip->isIpv4Unicast();
			case self::Ipv4ConnectedHost:
				try {
					[, $prefix] = LanAddress::parse($text);
					return $prefix !== null && (int)$prefix < 32;
				} catch (\InvalidArgumentException) {
					return false;
				}
			case self::HttpBasicUser:
				return $text !== '' && !str_contains($text,':') && self::PrintableLine->accepts($text);
			case self::PrintableLine:
				return preg_match('/\A[^\p{C}\p{Zl}\p{Zp}]*\z/u', $text) === 1;
			case self::DigitsOrEmpty:
				return preg_match('/\A(?:0|[1-9][0-9]{0,9})?\z/', $text) === 1;
			case self::MssOrEmpty:
				return $text === '' || (preg_match('/\A[1-9][0-9]{2,4}\z/', $text) === 1 && (int)$text >= 576 && (int)$text <= 65535);
			case self::IpOrEmpty:
				return $text === '' || self::Ip->accepts($text);
			case self::Ipv4OrEmpty:
				return $text === '' || self::Ipv4->accepts($text);
			case self::PfHostIdOrEmpty:
				return $text === '' || (preg_match('/\A[0-9a-fA-F]{1,8}\z/D', $text) === 1 && hexdec($text) !== 0);
			case self::FingerprintOrEmpty:
				return $text === '' || preg_match('/\A(?:[0-9a-fA-F]{2}:?){31}[0-9a-fA-F]{2}\z/D', $text) === 1;
			case self::NetworkHostOrEmpty:
				return $text === '' || self::NetworkHost->accepts($text);
			case self::EmailOrEmpty:
				return $text === '' || (strlen($text) <= 254 && !preg_match('/[^\x20-\x7e]/', $text) && filter_var($text, FILTER_VALIDATE_EMAIL) !== false);
			case self::InternalRole:
				return InterfaceBinding::validInternalRole($text);
			case self::InterfaceGroupName:
				return \FreeSense\Network\Interfaces\InterfaceGroup::validName($text);
			case self::AssignedRole:
				return InterfaceBinding::validRole($text);
			case self::MdnsFilter:
				if ($text === '' || strlen($text) > 253) {
					return false;
				}
				foreach (explode('.', $text) as $label) {
					if (strlen($label) > 63 || preg_match('/\A_?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\z/', $label) !== 1) {
						return false;
					}
				}
				return true;
			case self::RoutingGatewayHost:
				return \FreeSense\Network\Routing\RouteGateway::validAddress($text);
			case self::RoutingMonitorHost:
				return $text === '' || \FreeSense\Network\Routing\RouteGateway::validAddress($text);
			case self::RoutingGatewayRef:
				return \FreeSense\Network\Routing\StaticRoute::validGateway($text);
			case self::RouteDestination:
				return \FreeSense\Network\Routing\StaticRoute::destination($text) !== null;
			case self::AliasName:
				return AddressAliases::validName($text);
			case self::PortAliasMember:
				return str_starts_with($text, '@') ? AddressAliases::validName(substr($text, 1))
					: \FreeSense\Firewall\Aliases\PortIntervals::canonicalMember($text) !== null;
			case self::AliasMember:
				return AddressAliases::validMember($text);
			case self::AccountName:
				return preg_match('/\A[A-Za-z0-9._][A-Za-z0-9._-]{0,31}\z/', $text) === 1;
			case self::AccountLocalGroupName:
				return preg_match('/\A[A-Za-z0-9._][A-Za-z0-9._-]{0,15}\z/', $text) === 1;
			case self::AccountGroupName:
				return preg_match('/\A[A-Za-z0-9._][A-Za-z0-9._ -]{0,63}\z/', $text) === 1 && !str_ends_with($text, ' ');
			case self::AccountExpiry:
				return $text === '' || preg_match('~\A(?:(?:0[1-9]|1[0-2])/(?:0[1-9]|[12][0-9]|3[01])/[0-9]{4}'
					. '|[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01]))\z~', $text) === 1;
			case self::FleetInvitation:
				return \FreeSense\Fleet\FactorySeed::invitation($text) !== null;
			case self::FleetJoinKeyOrEmpty:
				return $text === '' || \FreeSense\Fleet\FactorySeed::keyData($text) !== null;
			case self::PrivilegeId:
				return preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/', $text) === 1;
			case self::ClockTime:
				return preg_match('/\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z/', $text) === 1;
			case self::Filename:
				return preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z/', $text) === 1;
			case self::DhcpMac:
				return \FreeSense\Dhcp\StaticMapping::mac($text) !== null;
			case self::DhcpClientId:
				return \FreeSense\Dhcp\StaticMapping::clientId($text) !== null;
			case self::Mac:
				return preg_match('/\A(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\z/', $text) === 1;
			case self::DnsLabel:
				return preg_match('/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/', $text) === 1;
			case self::SyslogTarget:
				return \FreeSense\System\SyslogTarget::parse($text) !== null;
			case self::DnsEndpoint:
				[$address, $identity] = array_pad(explode('#', $text, 2), 2, null);
				return self::DnsUpstream->accepts($address) && ($identity === null || self::Hostname->accepts($identity));
			case self::RoutedEndpoint:
				return self::RoutedHost->accepts($text) || (preg_match('/[a-z]/i', $text) === 1 && self::Hostname->accepts($text));
			case self::DnsUpstream:
			case self::RoutedHost:
				return self::Ipv4Unicast->accepts($text) || self::Ipv6RoutedHost->accepts($text);
			case self::Hostname:
			case self::DnsDomain:
				if ($this === self::DnsDomain && str_ends_with($text, '.')) {
					return false;
				}
				$name = str_ends_with($text, '.') ? substr($text, 0, -1) : $text;
				if ($name === '' || strlen($name) > 253) {
					return false;
				}
				foreach (explode('.', $name) as $label) {
					if (!self::DnsLabel->accepts($label)) {
						return false;
					}
				}
				return true;
			default:
				$address = IpLiteral::parse($text);
				if ($address === null) {
					return false;
				}
				$family = match ($this) {
					self::Ipv4, self::Ipv4Unicast, self::Ipv4Cidr, self::Ipv4Network, self::Ipv4LinkMulticast, self::Ipv4ForwardableMulticast => 4,
					self::Ipv6, self::Ipv6Cidr, self::Ipv6Network, self::Ipv6LinkMulticast, self::Ipv6ForwardableMulticast => 6,
					default => $address->version(),
				};
				return $address->version() === $family && match ($this) {
					self::Ipv4ForwardableMulticast, self::Ipv6ForwardableMulticast => $address->isForwardableMulticast(),
					self::IpBind => $address->isBindHost(),
					self::Ipv6Routed64 => $address->isRoutedHost64(),
					self::Ipv6RoutedHost => $address->prefix === null && !str_contains($text, '.') && $address->isRoutedIpv6(),
					self::Ipv4Unicast => $address->prefix === null && $address->isIpv4Unicast(),
					self::Ipv4LinkMulticast, self::Ipv6LinkMulticast => $address->isLinkLocalMulticast(),
					self::Ip, self::Ipv4, self::Ipv6 => $address->prefix === null,
					self::IpHostOrNetwork => $address->prefix === null || $address->isNetwork(),
					self::IpCidr, self::Ipv4Cidr, self::Ipv6Cidr => $address->prefix !== null,
					default => $address->isNetwork(),
				};
		}
	}
}
