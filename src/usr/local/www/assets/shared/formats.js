/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */

function ipv4Bytes(text) {
	if (text.length > 15 || /[^0-9.]/.test(text)) return null;
	const parts = text.split('.');
	if (parts.length !== 4 || parts.some(part => !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255)) return null;
	return parts.map(Number);
}

function unicastV4(bytes) {
	return bytes !== null && bytes[0] !== 0 && bytes[0] !== 127 && bytes[0] < 224;
}

function ipv4Number(bytes) {
	return bytes.reduce((total, byte) => total * 256 + byte, 0);
}

export function ipv6Bytes(text) {
	if (text.length > 45 || !text.includes(':') || /[^0-9a-fA-F:.]/.test(text)) return null;
	if (text.includes('.') && !ipv4Bytes(text.slice(text.lastIndexOf(':') + 1))) return null;
	// The browser's IPv6 parser expands embedded IPv4 into hex and rejects malformed compression.
	let canonical;
	try { canonical = new URL('http://[' + text + ']/').hostname.slice(1, -1); }
	catch { return null; }
	const [head, tail = ''] = canonical.split('::');
	const groups = side => side ? side.split(':').map(x => Number.parseInt(x, 16)) : [];
	const left = groups(head), right = groups(tail);
	const words = [...left, ...Array(8 - left.length - right.length).fill(0), ...right];
	return words.flatMap(word => [word >> 8, word & 255]);
}

function ipParts(text, family, withPrefix) {
	const parts = text.split('/');
	if (parts.length !== (withPrefix ? 2 : 1)) return null;
	const ipv6 = parts[0].includes(':');
	if ((family === 'ipv4' && ipv6) || (family === 'ipv6' && !ipv6)) return null;
	const bytes = ipv6 ? ipv6Bytes(parts[0]) : ipv4Bytes(parts[0]);
	if (!bytes) return null;
	const prefix = withPrefix ? Number(parts[1]) : bytes.length * 8;
	if (withPrefix && (!/^(0|[1-9][0-9]{0,2})$/.test(parts[1]) || prefix > bytes.length * 8)) return null;
	return {bytes, prefix};
}

/** An inclusive range `first-last` of two plain addresses of one family, the first not above the last. */
function addressRange(text) {
	const match = /^([0-9a-fA-F:.]+)\s*-\s*([0-9a-fA-F:.]+)$/.exec(text);
	if (!match) return false;
	const [first, last] = [match[1], match[2]].map(address => ipParts(address, address.includes(':') ? 'ipv6' : 'ipv4', false));
	if (!first || !last || first.bytes.length !== last.bytes.length) return false;
	const differs = first.bytes.findIndex((byte, index) => byte !== last.bytes[index]);
	return differs < 0 || first.bytes[differs] < last.bytes[differs];
}

function networkAligned({bytes, prefix}) {
	return bytes.every((byte, index) => {
		const networkBits = Math.max(0, Math.min(8, prefix - index * 8));
		return (byte & (255 >>> networkBits)) === 0;
	});
}

function emailOrEmpty(text) {
	if (text === '') return true;
	if (text.length > 254 || /[^\x20-\x7e]/.test(text)) return false;
	const at = text.lastIndexOf('@');
	if (at < 1) return false;
	const local = text.slice(0,at), domain = text.slice(at+1);
	// SMTP allows quoted local words, escaped characters and numeric address literals.
	const word = /[a-zA-Z0-9!#$%&'*+/=?^_\x60{|}~-]+|"(?:[^"\\\x00-\x20\x7f]|\\[\x20-\x7e])*"/y;
	let size = 0, offset = 0;
	while (offset < local.length) {
		word.lastIndex = offset;
		const match = word.exec(local);
		if (!match) return false;
		const part = match[0];
		size += part.startsWith('"') ? part.slice(1,-1).replace(/\\(.)/g,'$1').length : part.length;
		offset = word.lastIndex;
		if (offset === local.length) break;
		if (local[offset++] !== '.' || offset === local.length) return false;
		size++;
	}
	if (size > 64) return false;
	if (domain.startsWith('[') && domain.endsWith(']')) {
		const literal = domain.slice(1,-1);
		return /^ipv6:/i.test(literal) ? ipv6Bytes(literal.slice(5)) !== null : ipv4Bytes(literal) !== null;
	}
	const labels = domain.split('.');
	return labels.length > 1 && /^[a-z]/i.test(labels.at(-1)) && validFormat(domain, 'dnsDomain');
}

const fleetAlphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
// Shape only: the check character needs SHA-256, which the appliance verifies.
export function fleetKeyShape(text) {
	let key = text.replace(/[\s-]+/g, '').toUpperCase();
	if (key.startsWith('FLT')) key = key.slice(3);
	key = key.replace(/O/g, '0').replace(/[IL]/g, '1');
	return key.length === 20 && [...key].every(char => fleetAlphabet.includes(char));
}

// One join link and an optional "Key:" line, like the appliance checks it. Returns {link, key} or null.
export function fleetInvitation(text) {
	if (typeof text !== 'string' || text.length > 2048 || /[^\t\n\r\x20-\x7e]/.test(text)) return null;
	// The controller's fleet-join.conf can be pasted as it is: JSON writes each slash of the link as \/.
	text = text.replaceAll('\\/', '/');
	const links = text.match(/https:\/\/[^\s"'<>]+/g) ?? [];
	if (
		links.length !== 1 ||
		!/^https:\/\/(?:\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)(?::[0-9]{1,5})?\/fleet\/join#[0-9a-f]{12}\.[A-Za-z0-9_-]{43}\.[0-9a-f]{64}\.[tsd](?:\.[A-Za-z0-9_-]{60,800})?$/.test(
		links[0])) return null;
	const line = text.match(/^[ \t]*(?:Join[ \t]+)?Key[ \t]*:[ \t]*(\S[^\r\n]*?)[ \t]*$/mi);
	if (line && !fleetKeyShape(line[1])) return null;
	return {link: links[0], key: line ? line[1] : null};
}

export function validFormat(text, format) {
	if (format === 'dnsOwner') {
		if (text === '@') return true;
		const owner = text.replace(/\.$/, '');
		return owner.length > 0 && owner.length <= 253 && !/[^A-Za-z0-9*_.-]/.test(text) && owner.split('.').every((label, index) =>
			(index === 0 && label === '*') || /^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(label));
	}
	if (format === 'dnsMailbox') {
		if (text.includes('@')) {
			const parts = text.split('@');
			if (parts.length !== 2 || !validFormat(parts[0],'dnsLabel')) return false;
			text = parts.join('.');
		}
		return text.replace(/\.$/, '').includes('.') && validFormat(text,'hostname');
	}
	if (format === 'snmpOid') {
		return text.length <= 256 && !/[\r\n]/.test(text) && /^\.?1\.3\.6\.1(?:\.(?:0|[1-9][0-9]{0,9})){1,124}$/.test(text)
			&& text.split('.').every(arc => Number(arc) <= 4294967295);
	}
	if (format === 'unicastSource') {
		const ip = ipParts(text, null, text.includes('/'));
		if (!ip || !networkAligned(ip)) return false;
		const first = ip.bytes[0];
		if (ip.bytes.length === 16) return ((first & 0xe0) === 0x20 && ip.prefix >= 3) || ((first & 0xfe) === 0xfc && ip.prefix >= 7);
		const low = ipv4Number(ip.bytes), high = low + 2 ** (32 - ip.prefix) - 1;
		return low >= 2 ** 24 && high < 224 * 2 ** 24 && (high < 127 * 2 ** 24 || low >= 128 * 2 ** 24);
	}
	if (format === 'snmpCommunity') return !/[\r\n]/.test(text) && /^[A-Za-z0-9_.~-]{1,64}$/.test(text);
	if (format === 'serviceIdentifier') return typeof text === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/i.test(text) && !/[\r\n]/.test(text);
	if (format === 'dnsLookupHost' || format === 'dnsLookupHostAscii') {
		if (typeof text !== 'string' || /[\p{C}\p{Z}]/u.test(text) || !text) return false;
		if (text.startsWith('[') && text.endsWith(']')) return ipv6Bytes(text.slice(1, -1)) !== null;
		if (validFormat(text, 'ip')) return true;
		const absolute = text.endsWith('.') ? text.slice(0, -1) : text;
		if (absolute.includes('.') && /^[0-9.]+$/.test(absolute)) return false;
		if (/^[\x00-\x7f]+$/.test(text)) return validFormat(text, 'hostname');
		if (format === 'dnsLookupHostAscii' || !/^[\p{L}\p{M}\p{N}.\u3002\uff0e\uff61-]+$/u.test(text)) return false;
		try { return validFormat(new URL('http://' + text).hostname, 'hostname'); }
		catch { return false; }
	}
	if (format === 'syslogTarget') {
		if (typeof text !== 'string' || !text || text.length > 260 || /[^A-Za-z0-9_.:%\[\]-]/.test(text)) return false;
		const validPort = value => /^[1-9][0-9]{0,4}$/.test(value) && Number(value) <= 65535;
		const validV6 = value => {
			const [host, zone, ...extra] = value.split('%');
			const bytes = ipv6Bytes(host);
			if (!bytes || extra.length) return false;
			const linkLocal = bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80;
			if (linkLocal) return !!zone && validFormat(zone, 'interfaceDevice')
				&& /^(?:[a-z][a-z0-9_]*[0-9]|epair[0-9]+[ab])$/.test(zone)
				&& zone !== 'inet6' && !/^(?:lo|enc|pflog|pfsync|pflow)[0-9]+$/.test(zone);
			const mapped = bytes.slice(0, 10).every(byte => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff;
			return zone === undefined && !mapped && bytes[0] !== 0xff && bytes.some(byte => byte !== 0);
		};
		const bracket = /^\[([^\]]+)\](?::([0-9]+))?$/.exec(text);
		if (bracket) return validV6(bracket[1]) && (bracket[2] === undefined || validPort(bracket[2]));
		if (text.split(':').length > 2) return validV6(text);
		const [host, port] = text.split(':');
		if (port !== undefined && !validPort(port)) return false;
		const ipv4 = ipv4Bytes(host);
		return ipv4 ? ipv4[0] > 0 && ipv4[0] < 224 :
			!/^(?:[0-9]+|0x[0-9a-f]+)(?:\.(?:[0-9]+|0x[0-9a-f]+))*\.?$/i.test(host) && validFormat(host, 'hostname');
	}
	if (format === 'networkHost') return validFormat(text, 'ip') || validFormat(text, 'dnsDomain');
	if (format === 'serialCallout') return typeof text === 'string' && /^\/dev\/cua[uU][0-9]{1,3}$/.test(text) && !/[\r\n]/.test(text);
	if (format === 'dnsEndpoint') {
		const parts = text.split('#');
		return validFormat(parts[0], 'dnsUpstream') && (parts.length === 1 || (parts.length === 2 && validFormat(parts[1], 'hostname')));
	}
	if (format === 'routedEndpoint') return validFormat(text, 'routedHost') || (/[a-z]/i.test(text) && validFormat(text, 'hostname'));
	if (format === 'dnsUpstream' || format === 'routedHost') return validFormat(text, 'ipv4Unicast') || validFormat(text, 'ipv6RoutedHost');
	if (format === 'tcpFlags') return typeof text === 'string' && text.length >= 1 && text.length <= 8 && !/[^FSRPAUEW]/i.test(text);
	if (format === 'interfaceDevice') return /^[a-z0-9_.][a-z0-9_.-]{0,14}$/i.test(text);
	if (format === 'configurationRevision') return typeof text === 'string' && text.length === 20 && /^cfg-[0-9a-f]{16}$/.test(text);
	if (format === 'stateSearch') return validFormat(text, 'printableLine');
	if (format === 'diskDevice') return typeof text === 'string' && /^[a-z]{2,8}[0-9]{1,3}$/.test(text);
	if (format === 'pfTableName') return typeof text === 'string' && /^(?:(?:fs20a|fsurl)_[0-9a-f]{24}|sshguard|virusprot|bogons|bogonsv6)$/.test(text);
	if (format === 'stateRuleNumbers') {
		const numbers = text.split(',');
		return numbers.length <= 50 && new Set(numbers).size === numbers.length &&
			numbers.every(value => /^(0|[1-9][0-9]{0,9})$/.test(value) && Number(value) <= 4294967295);
	}
	if (format === 'comparisonCode') return typeof text === 'string' && text.length === 6 && !/[^0-9]/.test(text);
	if (format === 'apiKeyDescription') return typeof text === 'string' && text.replace(/ /g,'') !== ''
		&& new TextEncoder().encode(text).length <= 120 && validFormat(text,'printableLine') && !/fsk_[0-9a-f]{12}_[A-Za-z0-9_-]{43}/i.test(text);
	if (format === 'apiKeyId') return typeof text === 'string' && text.length === 12 && !/[^0-9a-f]/i.test(text);
	if (format === 'identifier128') return typeof text === 'string' && text.length === 32 && !/[^0-9a-f]/.test(text);
	if (format === 'accountName') return typeof text === 'string' && /^[A-Za-z0-9._][A-Za-z0-9._-]{0,31}$/.test(text);
	if (format === 'accountLocalGroupName') return typeof text === 'string' && /^[A-Za-z0-9._][A-Za-z0-9._-]{0,15}$/.test(text);
	if (format === 'accountGroupName') return typeof text === 'string' && /^[A-Za-z0-9._][A-Za-z0-9._ -]{0,63}$/.test(text) && !text.endsWith(' ');
	if (format === 'accountExpiry') return typeof text === 'string' &&
		(text === '' || /^(?:(?:0[1-9]|1[0-2])\/(?:0[1-9]|[12][0-9]|3[01])\/[0-9]{4}|[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01]))$/.test(
		text));
	if (format === 'fleetInvitation') return fleetInvitation(text) !== null;
	if (format === 'fleetJoinKeyOrEmpty') return text === '' || fleetKeyShape(text);
	if (format === 'privilegeId') return typeof text === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(text);
	if (typeof text !== 'string') return false;
	if (format === 'emailOrEmpty') return emailOrEmpty(text);
	if (format === 'digitsOrEmpty') return /^(?:0|[1-9][0-9]{0,9})?$/.test(text);
	if (format === 'mssOrEmpty') return text === '' || (/^[1-9][0-9]{2,4}$/.test(text) && Number(text) >= 576 && Number(text) <= 65535);
	if (format === 'ipOrEmpty') return text === '' || validFormat(text, 'ip');
	if (format === 'ipv4OrEmpty') return text === '' || validFormat(text, 'ipv4');
	if (format === 'pfHostIdOrEmpty') return text === '' || (/^[0-9a-fA-F]{1,8}$/.test(text) && parseInt(text, 16) !== 0);
	if (format === 'fingerprintOrEmpty') return text === '' || /^(?:[0-9a-fA-F]{2}:?){31}[0-9a-fA-F]{2}$/.test(text);
	if (format === 'networkHostOrEmpty') return text === '' || validFormat(text, 'networkHost');
	if (format === 'httpBasicUser') return text !== '' && !text.includes(':') && validFormat(text,'printableLine');
	if (format === 'printableLine') return text.isWellFormed() && !/[\p{C}\p{Zl}\p{Zp}]/u.test(text);
	if (format === 'ipv4RemoteSelector') return text === 'any' || validFormat(text, 'ipv4UnicastSelector');
	if (format === 'ipv4UnicastSelector') {
		const ip = ipParts(text, 'ipv4', text.includes('/'));
		if (!ip || !unicastV4(ip.bytes) || !networkAligned(ip)) return false;
		const start = ipv4Number(ip.bytes), last = start + 2 ** (32 - ip.prefix) - 1;
		return last < 224 * 2 ** 24 && (last < 127 * 2 ** 24 || start >= 128 * 2 ** 24);
	}
	if (format === 'outboundIpv4Match') return text === 'any' || validFormat(text, 'ipv4HostNetworkOrAlias');
	if (format === 'natSelector') return text === '' || text === 'self' || /^(?:network|address):(?:wan|lan|opt[1-9][0-9]{0,28})$/.test(text)
		|| validFormat(text, 'outboundIpv4Match');
	if (format === 'natSelectorAny') return validFormat(text, 'natSelector') || validFormat(text, 'ipHostOrNetwork') || validFormat(text, 'ipNetwork');
	if (format === 'natTargetAny') return text === '' || /^address:(?:wan|lan|opt[1-9][0-9]{0,28})$/.test(text)
		|| (text.startsWith('@') ? validFormat(text.slice(1), 'aliasName') : validFormat(text, 'ip'));
	if (format === 'ipv4HostNetworkOrAlias') return text.startsWith('@') ? validFormat(text.slice(1), 'aliasName') : validFormat(text, 'ipv4HostOrNetwork');
	if (format === 'connectedHost') return validFormat(text, 'ipv4ConnectedHost') || validFormat(text, 'ipv6Routed64');
	if (format === 'routedPeerPrefix') {
		if (validFormat(text, 'routedHostPrefix')) return true;
		const ip = ipParts(text, 'ip', true);
		return ip !== null && ip.prefix < ip.bytes.length * 8 && validFormat(text, 'routeDestination');
	}
	if (format === 'routedHostPrefix') return validFormat(text, 'ipv4Host32') ||
		(text.endsWith('/128') && validFormat(text.slice(0, -4), 'ipv6RoutedHost'));
	if (format === 'ipv4ConnectedHost') {
		const ip = ipParts(text, 'ipv4', true);
		if (!ip || !unicastV4(ip.bytes) || ip.prefix < 1 || ip.prefix > 31) return false;
		const size = 2 ** (32 - ip.prefix);
		const host = ipv4Number(ip.bytes) % size;
		return ip.prefix === 31 || (host !== 0 && host !== size - 1);
	}
	if (format === 'key32') {
		if (text.length !== 44 || !/^[A-Za-z0-9+/]{43}=$/.test(text)) return false;
		const raw = atob(text);
		return raw !== '\0'.repeat(32) && btoa(raw) === text;
	}
	if (format === 'ipv4Host32') {
		const ip = ipParts(text, 'ipv4', true);
		return ip?.prefix === 32 && unicastV4(ip.bytes);
	}
	if (format === 'routingGatewayRef') return /^(?:wan|lan|opt[1-9][0-9]{0,2})[46]$/.test(text) || validFormat(text, 'identifier128');
	if (format === 'routingMonitorHost') return text === '' || validFormat(text, 'routingGatewayHost');
	if (format === 'routingGatewayHost') {
		if (unicastV4(ipv4Bytes(text))) return true;
		const bytes = ipv6Bytes(text);
		if (!bytes || !bytes.slice(8).some(byte => byte !== 0)) return false;
		const local = bytes[0] === 0xfe && bytes[1] === 0x80 && bytes.slice(2, 8).every(byte => byte === 0);
		return local || (bytes[0] & 0xe0) === 0x20 || (bytes[0] & 0xfe) === 0xfc;
	}
	if (format === 'routeDestination') {
		const ip = ipParts(text, 'ip', text.includes('/'));
		if (!ip || !ip.prefix || !networkAligned(ip)) return false;
		if (ip.bytes.length === 4) {
			if (!validFormat(text, 'ipv4UnicastSelector')) return false;
			const first = ipv4Number(ip.bytes), size = 2 ** (32 - ip.prefix);
			const linkLocal = ipv4Number([169,254,0,0]);
			return first + size <= linkLocal || first >= linkLocal + 65536;
		}
		return ((ip.bytes[0] & 0xe0) === 0x20 && ip.prefix >= 3) || ((ip.bytes[0] & 0xfe) === 0xfc && ip.prefix >= 7);
	}
	if (format === 'assignedRole') return text === 'wan' || validFormat(text, 'internalRole');
	if (format === 'interfaceGroupName') return text.length <= 15 && !/[^A-Za-z0-9_]/.test(text) &&
		/^[A-Za-z_](?:[A-Za-z0-9_]*[A-Za-z_])?$/.test(text) && !/^(?:pkg_|fs_)/i.test(text);
	if (format === 'internalRole') return text.length <= 32 && !/[^a-z0-9]/.test(text) && /^(?:lan|opt[1-9][0-9]*)$/.test(text);
	if (format === 'mdnsFilter') return text.length > 0 && text.length <= 253 && !/[^A-Za-z0-9._-]/.test(text)
		&& text.split('.').every(label => label.length <= 63 && /^_?[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(label));
	if (format === 'aliasName') return text.length > 0 && text.length <= 31 && !/[^A-Za-z0-9_]/.test(text)
		&& !/^(?:[0-9]+|_+|pass|port)$/i.test(text);
	if (format === 'portAliasMember') {
		if (text.startsWith('@')) return validFormat(text.slice(1), 'aliasName');
		const parts = text.split(':');
		const number = value => /^[0-9]{1,5}$/.test(value);
		if (parts.length > 2 || !parts.every(p => number(p) ? Number(p) >= 1 && Number(p) <= 65535 : /^[a-z][a-z0-9_-]{0,31}$/i.test(p))) return false;
		return parts.length === 1 || !parts.every(number) || Number(parts[0]) <= Number(parts[1]);
	}
	if (format === 'ipHostOrNetwork') return validFormat(text, 'ip') || validFormat(text, 'ipNetwork');
	if (format === 'aliasMember') return text.startsWith('@') ? validFormat(text.slice(1), 'aliasName')
		: validFormat(text, 'ip') || validFormat(text, 'ipNetwork') || addressRange(text)
			|| (text.replace(/\.$/, '').includes('.') && /[a-z]/i.test(text) && validFormat(text, 'hostname'));
	if (format === 'ipv6Routed64' || format === 'ipv6RoutedHost') {
		const cidr = format === 'ipv6Routed64';
		const ip = ipParts(text, 'ipv6', cidr);
		return ip !== null && ((ip.bytes[0] & 0xe0) === 0x20 || (ip.bytes[0] & 0xfe) === 0xfc)
			&& (cidr ? ip.prefix === 64 && !networkAligned(ip) : !text.includes('.'));
	}
	if (format === 'ipv4Unicast') return unicastV4(ipv4Bytes(text));
	if (format === 'ipv4HostOrNetwork') {
		const ip = ipParts(text, 'ipv4', text.includes('/'));
		return ip !== null && networkAligned(ip);
	}
	if (format === 'ipv4ForwardableMulticast') {
		const bytes = ipv4Bytes(text);
		return bytes !== null && (bytes[0] & 240) === 224 && !(bytes[0] === 224 && bytes[1] === 0 && bytes[2] === 0);
	}
	if (format === 'ipv6ForwardableMulticast') {
		const bytes = ipv6Bytes(text);
		if (!bytes || bytes[0] !== 255) return false;
		const scope = bytes[1] & 15;
		return scope > 2 && scope < 15;
	}
	if (format === 'ipv4LinkMulticast') {
		const bytes = ipv4Bytes(text);
		return bytes !== null && bytes[0] === 224 && bytes[1] === 0 && bytes[2] === 0;
	}
	if (format === 'ipv6LinkMulticast') {
		const bytes = ipv6Bytes(text);
		return bytes !== null && bytes[0] === 255 && (bytes[1] & 15) === 2;
	}
	if (format === 'ipBind') {
		const bytes = ipParts(text, 'ip', false)?.bytes;
		if (!bytes) return false;
		if (bytes.length === 4) return bytes[0] > 0 && bytes[0] < 224;
		const mapped = bytes.slice(0, 10).every(byte => byte === 0) && bytes[10] === 255 && bytes[11] === 255;
		const linkLocal = bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80;
		return bytes.some(byte => byte !== 0) && bytes[0] !== 0xff && !mapped && !linkLocal;
	}
	if (format === 'clockTime') return typeof text === 'string' && /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(text);
	if (format === 'filename') return typeof text === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(text) && !/[\r\n]/.test(text);
	if (format === 'mac') return text.length === 17 && /^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(text);
	if (format === 'dhcpMac') {
		const mac = text.replaceAll('-', ':').toLowerCase();
		return validFormat(mac, 'mac') && (parseInt(mac.slice(0, 2), 16) & 1) === 0 && mac !== '00:00:00:00:00:00';
	}
	if (format === 'dhcpClientId') {
		if (/^0x/i.test(text)) return /^0x(?:[0-9a-f]{2}){2,255}$/i.test(text) && !/[\r\n]/.test(text);
		const match = /^([0-9a-f]{1,2})([: ])[0-9a-f]{1,2}(?:\2[0-9a-f]{1,2})*$/i.exec(text);
		if (match && !/[\r\n]/.test(text)) return text.split(match[2]).length <= 255;
		return text.length >= 2 && text.length <= 255 && !/[^\x20-\x7e]/.test(text) && !text.includes(':') && text.trim() === text;
	}
	if (format === 'dnsLabel') return !/[^a-zA-Z0-9-]/.test(text) && /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(text);
	if (format === 'dnsDomain' && text.endsWith('.')) return false;
	if (format === 'hostname' || format === 'dnsDomain') {
		const host = text.endsWith('.') ? text.slice(0, -1) : text;
		return host.length > 0 && host.length <= 253 && host.split('.').every(label => validFormat(label, 'dnsLabel'));
	}
	const match = /^(ipv4|ipv6|ip)(Cidr|Network)?$/.exec(format);
	if (!match) return false;
	const ip = ipParts(text, match[1], Boolean(match[2]));
	return ip !== null && (match[2] !== 'Network' || networkAligned(ip));
}

function onLinkGateway(gateway, local) {
	if (typeof gateway !== 'string' || typeof local !== 'string') return false;
	const localIp = ipParts(local, 'ipv4', true), peer = ipv4Bytes(gateway);
	if (!localIp || !peer || localIp.prefix === 0) return false;
	if (!unicastV4(localIp.bytes) || !unicastV4(peer)) return false;
	// JS numbers exactly represent unsigned 32-bit IPv4 addresses, including /1 and /31 boundaries.
	const here = ipv4Number(localIp.bytes), there = ipv4Number(peer), size = 2 ** (32 - localIp.prefix);
	if (here === there || Math.floor(here / size) !== Math.floor(there / size)) return false;
	return localIp.prefix >= 31 || [here, there].every(ip => ip % size > 0 && ip % size < size - 1);
}

/** A /32 address has no other host on its subnet: its next hop is any other unicast address (a non-local gateway). */
function hostedGateway(gateway, local) {
	if (typeof gateway !== 'string' || typeof local !== 'string') return false;
	const localIp = ipParts(local, 'ipv4', true), peer = ipv4Bytes(gateway);
	return Boolean(localIp && peer && localIp.prefix === 32 && unicastV4(localIp.bytes) && unicastV4(peer) && ipv4Number(localIp.bytes) !== ipv4Number(peer));
}

/** Check relations between already typed fields before serializing either JSON or multipart. */
export function fieldError(values, checks = []) {
	for (const {kind, field, other, equals, cidr, end, min, max, first, last, occupied, formats, strict} of checks) {
		const value = values[field], peer = values[other];
		switch (kind) {
		case 'formatByChoice':
			if (typeof value === 'string' && typeof peer === 'string' && Object.hasOwn(formats,peer) && !validFormat(value,formats[peer])) {
				return {field, message: 'Enter a value matching the selected type.'};
			}
			break;
		case 'ipv4EqualMapping': {
			if (typeof value !== 'string' || typeof peer !== 'string') break;
			const inside = ipParts(peer, 'ipv4', peer.includes('/'));
			if (inside && (!validFormat(value + '/' + inside.prefix, 'ipv4UnicastSelector') ||
				ipv4Number(ipv4Bytes(value)) === ipv4Number(inside.bytes))) {
				return {field, message: 'Choose the aligned start of a distinct external subnet of the same size.'};
			}
			break;
		}
		case 'hostSelectedFamily':
			if ((validFormat(value, 'ipv4') || validFormat(value, 'ipv6')) && value.includes(':') !== (peer === 'ipv6')) {
				return {field, message: 'The address must match the selected IP protocol.'};
			}
			break;
		case 'ipSelectedFamily':
			if (typeof value === 'string' && value !== '' && value.includes(':') !== ['ipv6','udp6'].includes(peer)) {
				return {field, message: 'Choose an address matching the selected protocol.'};
			}
			break;
		case 'dnsHostDomain':
			if (typeof value === 'string' && typeof peer === 'string' && !validFormat(peer + '.' + value, 'hostname')) {
				return {field, message: 'The combined host and domain must fit one DNS name.'};
			}
			break;
		case 'notBothEnabled':
			if (value === true && peer === true) return {field, message: 'Both settings cannot be selected together.'};
			break;
		case 'exactlyOne':
			if ((value === undefined) === (peer === undefined)) return {field, message: 'Supply exactly one of these fields.'};
			break;
		case 'atMostOne':
			if (value !== undefined && peer !== undefined) return {field, message: 'Choose only one of these fields.'};
			break;
		case 'atLeastOne':
			if ([value, peer].every(item => item === undefined || item === '' || (Array.isArray(item) && item.length === 0))) {
				return {field, message: 'Supply at least one of these two fields.'};
			}
			break;
		case 'requiredWith':
			if (peer !== undefined && (value === undefined || value === '' || (Array.isArray(value) && value.length === 0))) {
				return {field, message: 'Enter this value when supplying the related field.'};
			}
			break;
		case 'countWhen':
			if (peer === equals && ((value?.length ?? 0) < min || (value?.length ?? 0) > max)) {
				return {field, message: 'Select between ' + min + ' and ' + max + ' items for this setting.'};
			}
			break;
		case 'requiredWhen':
			if (peer === equals && (value === undefined || value === '' || (Array.isArray(value) && value.length === 0))) {
				return {field, message: 'This field is required for the selected setting.'};
			}
			break;
		case 'allowedWhen':
			if (peer !== equals && Object.hasOwn(values, field)) return {field, message: 'Omit this field for the selected setting.'};
			break;
		case 'forbiddenWhen':
			if (peer === equals && Object.hasOwn(values, field)) return {field, message: 'Omit this field for the selected setting.'};
			break;
		case 'ordered':
			if (strict && value !== undefined && peer !== undefined && value <= peer) {
				return {field, message: 'Enter a value greater than the other interval.'};
			}
			if (value !== undefined && peer !== undefined && value < peer) {
				return {field, message: 'Enter a value greater than or equal to the starting value.'};
			}
			break;
		case 'translatedPortRange':
			if (value !== undefined && peer !== undefined && values[end] >= peer && value + values[end] - peer > 65535) {
				return {field, message: 'The translated range must end at or below port 65535.'};
			}
			break;
		case 'ipOrdered':
			if (value !== undefined && peer !== undefined) {
				const start = ipParts(peer, 'ip', false)?.bytes, end = ipParts(value, 'ip', false)?.bytes;
				const firstDiff = start?.findIndex((byte, index) => byte !== end?.[index]);
				if (!start || !end || start.length !== end.length || (firstDiff !== -1 && start[firstDiff] > end[firstDiff])) {
					return {field, message: 'Enter an ending IP in the same family at or after the starting IP.'};
				}
			}
			break;
		case 'ipv4ReservationOn':
			if (value !== undefined) {
				const ip = ipv4Bytes(value);
				if (!ip || !onLinkGateway(value, cidr) || occupied.includes(value)) {
					return {field, message:'Choose a usable LAN host outside the interface, router and DNS server addresses.'};
				}
				const number = ipv4Number(ip);
				if (first && number >= ipv4Number(ipv4Bytes(first)) && number <= ipv4Number(ipv4Bytes(last))) {
					return {field, message:'Choose an address outside the dynamic DHCP pool.'};
				}
			}
			break;
		case 'ipv4PoolOn':
			if (value !== undefined && peer !== undefined) {
				if (!onLinkGateway(peer, cidr) || !onLinkGateway(value, cidr)) {
					return {field, message: 'Both pool endpoints must be usable hosts on the assigned LAN.'};
				}
				const from = ipv4Number(ipv4Bytes(peer)), to = ipv4Number(ipv4Bytes(value));
				const lan = ipv4Number(ipParts(cidr, 'ipv4', true).bytes);
				if (from > to || (from <= lan && lan <= to)) {
					return {field, message: 'Choose an ordered pool that excludes the LAN interface address.'};
				}
			}
			break;
		case 'ipv6DistinctLinks':
		case 'ipv6GatewayFor':
			if (value !== undefined && peer !== undefined) {
				const links = kind === 'ipv6DistinctLinks';
				const wan = ipParts(peer, 'ipv6', true)?.bytes, address = ipParts(value, 'ipv6', links)?.bytes;
				const sameLink = wan && address && wan.slice(0, 8).every((byte, i) => byte === address[i]);
				if (links) {
					if (!wan || !address || sameLink) return {field, message: 'Use different /64 networks for LAN and WAN.'};
				} else {
					const linkLocal = address?.[0] === 0xfe && address[1] === 0x80 && address.slice(2, 8).every(byte => byte === 0);
					if (!wan || !address || (!linkLocal && !sameLink) || !address.slice(8).some(byte => byte !== 0)
						|| address.every((byte, i) => byte === wan[i])) {
						return {field, message: 'Choose another host on the WAN or a link-local gateway.'};
					}
				}
			}
			break;
		case 'ipv4GatewayFor':
			if (value !== undefined && peer !== undefined && !onLinkGateway(value, peer) && !hostedGateway(value, peer)) {
				return {field, message: 'Enter a different usable gateway on the local IPv4 subnet.'};
			}
			break;
		default:
			return {field, message: 'Unrecognized form constraint.'};
		}
	}
	return null;
}
