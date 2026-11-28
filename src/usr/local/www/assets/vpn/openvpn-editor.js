/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// VPN > OpenVPN: the Servers, Clients and Client Specific Overrides tabs. Each tab is a filterable list with a modal editor whose
// panels are the sections of the pinned 1.2 form (an accordion: the first panel open, the rest remembered per page). Field names,
// labels, options and the conditional rows follow vpn_openvpn_server.php, _client.php and _csc.php (planning/openvpn.md).
// Static keys and passwords are never sent to the browser: an empty key or password keeps the stored one.
import {registerForm} from '../shared/commands.js';
import {message} from '../shared/language.js';
import {certificateField, multiselectField, settingsForm} from '../shared/settings-form.js';
import {asIconButton, badge, button, countLabel, el, errorOutput, fieldHelp, labeled, modal, pager, rowActions, iconButton, tableWrap, toolbar, toolbarFill} from '../shared/ui.js';
import {table} from '../shared/page-parts.js';

const pageSize = 25;
let serial = 0;
const field = (root, name) => root.querySelector('[name="' + name + '"], [data-computed="' + name + '"]');
const row = (root, name) => field(root, name)?.closest('[data-field]');

const KINDS = {
	server: {
		endpoint: '/api/v1/vpn/openvpn/servers', save: 'saveOpenVpnServer', remove: 'removeOpenVpnServer', id: 'vpnid', noun: 'server',
		title: 'OpenVPN Servers', addTitle: 'Add OpenVPN server', empty: 'No OpenVPN servers yet.',
		emptyDetail: 'Add a server for remote access users or for a site-to-site tunnel.',
		labels: {
			description: 'Description', disable: 'Disabled', mode: 'Server mode', authmode: 'Backend for authentication', dev_mode: 'Device mode',
			protocol: 'Protocol', interface: 'Interface', local_port: 'Local port', tlsauth_enable: 'TLS key', autotls_enable: 'Automatically generate a TLS key',
			tls: 'TLS key', tls_type: 'TLS key usage mode', tlsauth_keydir: 'TLS key direction', caref: 'Peer certificate authority',
			crlref: 'Peer certificate revocation list', ocspcheck: 'OCSP check', ocspurl: 'OCSP URL', certref: 'Server certificate',
			dh_length: 'DH parameter length', ecdh_curve: 'ECDH curve', autokey_enable: 'Automatically generate a shared key', shared_key: 'Shared key',
			data_ciphers: 'Data encryption algorithms', data_ciphers_fallback: 'Fallback data encryption algorithm', digest: 'Auth digest algorithm',
			cert_depth: 'Certificate depth', strictusercn: 'Strict user-CN matching', remote_cert_tls: 'Client certificate key usage',
			tunnel_network: 'IPv4 tunnel network', tunnel_networkv6_type: 'IPv6 tunnel type', tunnel_networkv6: 'IPv6 tunnel network',
			tunnel_track6_interface: 'IPv6 interface', tunnel_track6_prefix_id: 'IPv6 prefix ID', serverbridge_dhcp: 'Bridge DHCP',
			serverbridge_interface: 'Bridge interface', serverbridge_routegateway: 'Bridge route gateway', serverbridge_dhcp_start: 'Server bridge DHCP start',
			serverbridge_dhcp_end: 'Server bridge DHCP end', gwredir: 'Redirect IPv4 gateway', gwredir6: 'Redirect IPv6 gateway',
			local_network: 'IPv4 local network(s)', local_networkv6: 'IPv6 local network(s)', remote_network: 'IPv4 remote network(s)',
			remote_networkv6: 'IPv6 remote network(s)', allow_compression: 'Allow compression', compression: 'Compression', compression_push: 'Push compression',
			passtos: 'Type-of-Service', maxclients: 'Concurrent connections', client2client: 'Inter-client communication', duplicate_cn: 'Duplicate connection',
			connlimit: 'Duplicate connection limit', dynamic_ip: 'Dynamic IP', topology: 'Topology', dns_domain_enable: 'Provide a default domain name to clients',
			dns_domain: 'DNS default domain', dns_server_enable: 'Provide a DNS server list to clients', dns_server1: 'DNS server 1', dns_server2: 'DNS server 2',
			dns_server3: 'DNS server 3', dns_server4: 'DNS server 4', push_blockoutsidedns: 'Block outside DNS', push_register_dns: 'Force DNS cache update',
			ntp_server_enable: 'Provide an NTP server list to clients', ntp_server1: 'NTP server 1', ntp_server2: 'NTP server 2', netbios_enable: 'NetBIOS',
			netbios_ntype: 'Node type', netbios_scope: 'Scope ID', wins_server_enable: 'WINS servers', wins_server1: 'WINS server 1', wins_server2: 'WINS server 2',
			nbdd_server_enable: 'NBDD servers', nbdd_server1: 'NBDD server 1', nbdd_server2: 'NBDD server 2', inactive_seconds: 'Inactivity timeout',
			ping_method: 'Ping method', keepalive_interval: 'Interval', keepalive_timeout: 'Timeout', ping_seconds: 'Ping', ping_push: 'Push ping to client',
			ping_action: 'Ping restart or exit', ping_action_seconds: 'Ping restart or exit seconds', ping_action_push: 'Push to client',
			custom_options: 'Custom options', username_as_common_name: 'Username as common name', udp_fast_io: 'UDP fast I/O', exit_notify: 'Exit notify',
			sndrcvbuf: 'Send/receive buffer', create_gw: 'Gateway creation', verbosity_level: 'Verbosity level',
		},
		sections: [
			{title: 'General', icon: 'settings', description: 'Name, mode and device of the server.', fields: ['vpnid', 'description', 'disable', 'mode', 'authmode', 'dev_mode']},
			{title: 'Endpoint', icon: 'link', description: 'Where the server listens.', fields: ['protocol', 'interface', 'local_port']},
			{title: 'Cryptographic settings', icon: 'key', description: 'Keys, certificates and algorithms.', disclosure: true, fields: ['tlsauth_enable', 'autotls_enable', 'tls',
				'tls_type', 'tlsauth_keydir', 'caref', 'crlref', 'ocspcheck', 'ocspurl', 'certref', 'dh_length', 'ecdh_curve', 'autokey_enable', 'shared_key',
				'data_ciphers', 'data_ciphers_fallback', 'digest']},
			{title: 'Certificate checks', icon: 'certificate', description: 'How client certificates are checked.', disclosure: true,
				fields: ['cert_depth', 'strictusercn', 'remote_cert_tls']},
			{title: 'Tunnel settings', icon: 'tunnel', description: 'Tunnel addresses, routes and compression.', disclosure: true, fields: ['tunnel_network',
				'tunnel_networkv6_type', 'tunnel_networkv6', 'tunnel_track6_interface', 'tunnel_track6_prefix_id', 'serverbridge_dhcp', 'serverbridge_interface',
				'serverbridge_routegateway', 'serverbridge_dhcp_start', 'serverbridge_dhcp_end', 'gwredir', 'gwredir6', 'local_network', 'local_networkv6',
				'remote_network', 'remote_networkv6', 'allow_compression', 'compression', 'compression_push', 'passtos']},
			{title: 'Client settings', icon: 'users', description: 'Limits and addressing of connected clients.', disclosure: true,
				fields: ['maxclients', 'client2client', 'duplicate_cn', 'connlimit', 'dynamic_ip', 'topology']},
			{title: 'DNS, NTP and NetBIOS for clients', icon: 'dns', description: 'Options pushed to clients.', disclosure: true, fields: ['dns_domain_enable', 'dns_domain',
				'dns_server_enable', 'dns_server1', 'dns_server2', 'dns_server3', 'dns_server4', 'push_blockoutsidedns', 'push_register_dns', 'ntp_server_enable',
				'ntp_server1', 'ntp_server2', 'netbios_enable', 'netbios_ntype', 'netbios_scope', 'wins_server_enable', 'wins_server1', 'wins_server2',
				'nbdd_server_enable', 'nbdd_server1', 'nbdd_server2']},
			{title: 'Ping and keepalive', icon: 'timing', description: 'Keepalive, ping and inactivity.', disclosure: true, fields: ['inactive_seconds', 'ping_method',
				'keepalive_interval', 'keepalive_timeout', 'ping_seconds', 'ping_push', 'ping_action', 'ping_action_seconds', 'ping_action_push']},
			{title: 'Advanced', icon: 'sliders', description: 'Custom options, buffers, gateway and logging.', disclosure: true, fields: ['custom_options', 'username_as_common_name',
				'udp_fast_io', 'exit_notify', 'sndrcvbuf', 'create_gw', 'verbosity_level']},
		],
		help: {
			mode: 'User Auth modes check the user name and password against the selected backends.',
			local_port: 'The port the server listens on. Each server needs its own port.',
			tls: 'Paste an existing OpenVPN static key. Leave empty to keep the stored key.',
			shared_key: 'Shared key mode is deprecated by OpenVPN. Leave empty to keep the stored key.',
			ocspurl: 'The OCSP responder of the peer certificate authority.',
			cert_depth: "Refuse client certificates below this depth, e.g. ones made by intermediate CAs of the server's CA.",
			strictusercn: 'The user name must match the certificate common name.',
			tunnel_network: 'The IPv4 network of the tunnel, e.g. 10.0.8.0/24. The first usable address is the server.',
			tunnel_networkv6: 'The IPv6 prefix of the tunnel, e.g. fe80::/64. The ::1 address is the server.',
			local_network: 'IPv4 networks reachable from the remote end: comma-separated CIDR ranges or host/network aliases.',
			remote_network: 'IPv4 networks routed through the tunnel for a site-to-site VPN: comma-separated CIDR ranges or aliases.',
			compression: 'Deprecated and potentially insecure.',
			duplicate_cn: 'Otherwise a new connection from a user disconnects the previous one.',
			custom_options: 'OpenVPN directives, separated by semicolons. Only users with the Edit Advanced privilege may change them.',
			inactive_seconds: 'Disconnect a client after this many seconds without traffic. 0 disables it.',
			exit_notify: 'Tell the peer when this instance stops (UDP only).',
			create_gw: 'Which gateways are created for the tunnel interface.',
		},
	},
	client: {
		endpoint: '/api/v1/vpn/openvpn/clients', save: 'saveOpenVpnClient', remove: 'removeOpenVpnClient', id: 'vpnid', noun: 'client',
		title: 'OpenVPN Clients', addTitle: 'Add OpenVPN client', empty: 'No OpenVPN clients yet.',
		emptyDetail: 'Add a client to connect this firewall to another OpenVPN server.',
		labels: {
			description: 'Description', disable: 'Disabled', mode: 'Server mode', dev_mode: 'Device mode', server_addr: 'Server host or address',
			server_port: 'Server port', protocol: 'Protocol', interface: 'Interface', local_port: 'Local port', proxy_addr: 'Proxy host or address',
			proxy_port: 'Proxy port', proxy_authtype: 'Proxy Authentication', proxy_user: 'Username', proxy_passwd: 'Password',
			proxy_passwd_clear: 'Remove the stored proxy password', caref: 'Peer Certificate Authority', crlref: 'Peer Certificate Revocation list',
			certref: 'Client Certificate', remote_cert_tls: 'Server Certificate Key Usage Validation', autokey_enable: 'Automatically generate a shared key',
			shared_key: 'Shared Key', tlsauth_enable: 'Use a TLS Key', autotls_enable: 'Automatically generate a TLS Key', tls: 'TLS Key', tls_type: 'TLS Key Usage Mode',
			tlsauth_keydir: 'TLS keydir direction', auth_user: 'Username', auth_pass: 'Password', auth_pass_clear: 'Remove the stored password',
			'auth-retry-none': 'Authentication Retry', data_ciphers: 'Data Encryption Algorithms', data_ciphers_fallback: 'Fallback Data Encryption Algorithm',
			digest: 'Auth digest algorithm', tunnel_network: 'IPv4 Tunnel Network', tunnel_networkv6: 'IPv6 Tunnel Network', remote_network: 'IPv4 Remote network(s)',
			remote_networkv6: 'IPv6 Remote network(s)', topology: 'Topology', route_no_pull: "Don't pull routes", route_no_exec: "Don't add/remove routes",
			dns_add: 'Pull DNS', use_shaper: 'Limit outgoing bandwidth', allow_compression: 'Allow Compression', compression: 'Compression', passtos: 'Type-of-Service',
			inactive_seconds: 'Inactive', ping_method: 'Ping method', keepalive_interval: 'Interval', keepalive_timeout: 'Timeout', ping_seconds: 'Ping',
			ping_action: 'Ping restart or exit', ping_action_seconds: 'Ping restart or exit seconds', custom_options: 'Custom options', udp_fast_io: 'UDP Fast I/O',
			exit_notify: 'Exit Notify', sndrcvbuf: 'Send/Receive Buffer', create_gw: 'Gateway creation', verbosity_level: 'Verbosity level',
		},
		sections: [
			{title: 'General', icon: 'settings', description: 'Name, mode and device of the client.', fields: ['vpnid', 'description', 'disable', 'mode', 'dev_mode']},
			{title: 'Server', icon: 'service', description: 'The server this client connects to.', fields: ['server_addr', 'server_port', 'protocol', 'interface', 'local_port']},
			{title: 'HTTP proxy', icon: 'exchange', description: 'Connect through an HTTP proxy.', disclosure: true,
				fields: ['proxy_addr', 'proxy_port', 'proxy_authtype', 'proxy_user', 'proxy_passwd', 'proxy_passwd_clear']},
			{title: 'Certificates and keys', icon: 'certificate', description: 'Certificates and static keys.', disclosure: true, fields: ['caref', 'crlref', 'certref', 'remote_cert_tls',
				'autokey_enable', 'shared_key', 'tlsauth_enable', 'autotls_enable', 'tls', 'tls_type', 'tlsauth_keydir']},
			{title: 'User authentication', icon: 'authentication', description: 'User name and password sent to the server.', disclosure: true,
				fields: ['auth_user', 'auth_pass', 'auth_pass_clear', 'auth-retry-none']},
			{title: 'Data encryption', icon: 'key', description: 'Algorithms of the data channel.', disclosure: true, fields: ['data_ciphers', 'data_ciphers_fallback', 'digest']},
			{title: 'Tunnel networks', icon: 'tunnel', description: 'Tunnel addresses and remote networks.', disclosure: true,
				fields: ['tunnel_network', 'tunnel_networkv6', 'remote_network', 'remote_networkv6', 'topology']},
			{title: 'Routing and DNS', icon: 'static-route', description: 'Routes and DNS pushed by the server.', disclosure: true, fields: ['route_no_pull', 'route_no_exec', 'dns_add']},
			{title: 'Traffic and compression', icon: 'traffic', description: 'Bandwidth limit and compression.', disclosure: true,
				fields: ['use_shaper', 'allow_compression', 'compression', 'passtos']},
			{title: 'Keepalive and ping', icon: 'timing', description: 'Keepalive, ping and inactivity.', disclosure: true, fields: ['inactive_seconds', 'ping_method',
				'keepalive_interval', 'keepalive_timeout', 'ping_seconds', 'ping_action', 'ping_action_seconds']},
			{title: 'Advanced', icon: 'sliders', description: 'Custom options, buffers, gateway and logging.', disclosure: true,
				fields: ['custom_options', 'udp_fast_io', 'exit_notify', 'sndrcvbuf', 'create_gw', 'verbosity_level']},
		],
		help: {
			local_port: 'Leave empty to use a random source port.',
			auth_pass: 'Leave empty to keep the stored password.', proxy_passwd: 'Leave empty to keep the stored password.',
			certref: 'Without a client certificate a user name and/or password must be entered.',
			use_shaper: 'Maximum outgoing bandwidth in bytes per second. Not compatible with UDP Fast I/O.',
			dns_add: 'Use the DNS servers the server pushes.',
			custom_options: 'OpenVPN directives, separated by semicolons. Only users with the Edit Advanced privilege may change them.',
		},
	},
	csc: {
		endpoint: '/api/v1/vpn/openvpn/csc', save: 'saveOpenVpnOverride', remove: 'removeOpenVpnOverride', id: 'id', noun: 'override',
		title: 'Client Specific Overrides', addTitle: 'Add client specific override', empty: 'No client specific overrides yet.',
		emptyDetail: 'Add an override to give one user or certificate its own address, routes or options.',
		labels: {
			description: 'Description', disable: 'Disable', common_name: 'Common Name', block: 'Connection blocking', server_list: 'Server List',
			override_options: 'Reset Server Options', remove_options: 'Remove Options', keep_minimal: 'Keep minimal options', tunnel_network: 'IPv4 Tunnel Network',
			tunnel_networkv6: 'IPv6 Tunnel Network', gateway: 'IPv4 Gateway', gateway6: 'IPv6 Gateway', gwredir: 'Redirect IPv4 Gateway',
			gwredir6: 'Redirect IPv6 Gateway', local_network: 'IPv4 Local Network/s', local_networkv6: 'IPv6 Local Network/s',
			remote_network: 'IPv4 Remote Network/s', remote_networkv6: 'IPv6 Remote Network/s', inactive_seconds: 'Inactivity Timeout',
			ping_seconds: 'Ping Interval', ping_action: 'Ping Action', ping_action_seconds: 'Ping Action timeout seconds', dns_domain_enable: 'DNS Default Domain',
			dns_domain: 'DNS Domain', dns_server_enable: 'DNS Servers', dns_server1: 'DNS server 1', dns_server2: 'DNS server 2', dns_server3: 'DNS server 3',
			dns_server4: 'DNS server 4', push_blockoutsidedns: 'Block Outside DNS', push_register_dns: 'Force DNS cache update', ntp_server_enable: 'NTP Servers',
			ntp_server1: 'NTP server 1', ntp_server2: 'NTP server 2', netbios_enable: 'NetBIOS Options', netbios_ntype: 'Node Type', netbios_scope: 'Scope ID',
			wins_server_enable: 'WINS servers', wins_server1: 'WINS server 1', wins_server2: 'WINS server 2', nbdd_server_enable: 'NBDD servers',
			nbdd_server1: 'NBDD server 1', nbdd_server2: 'NBDD server 2', custom_options: 'Advanced',
		},
		sections: [
			{title: 'General', icon: 'settings', description: 'Name of the override.', fields: ['id', 'description', 'disable']},
			{title: 'Client', icon: 'user', description: 'Who the override applies to.', fields: ['common_name', 'block', 'server_list']},
			{title: 'Server options', icon: 'reset', description: 'Server options removed for this client.', disclosure: true,
				fields: ['override_options', 'remove_options', 'keep_minimal']},
			{title: 'Tunnel addresses', icon: 'virtual-ip', description: 'Fixed tunnel addresses and gateways.', disclosure: true,
				fields: ['tunnel_network', 'tunnel_networkv6', 'gateway', 'gateway6']},
			{title: 'Routing', icon: 'static-route', description: 'Routes for this client.', disclosure: true,
				fields: ['gwredir', 'gwredir6', 'local_network', 'local_networkv6', 'remote_network', 'remote_networkv6']},
			{title: 'Timeouts and ping', icon: 'timing', description: 'Inactivity and ping pushed to the client.', disclosure: true,
				fields: ['inactive_seconds', 'ping_seconds', 'ping_action', 'ping_action_seconds']},
			{title: 'DNS and NTP', icon: 'dns', description: 'DNS and NTP options pushed to the client.', disclosure: true, fields: ['dns_domain_enable', 'dns_domain', 'dns_server_enable',
				'dns_server1', 'dns_server2', 'dns_server3', 'dns_server4', 'push_blockoutsidedns', 'push_register_dns', 'ntp_server_enable', 'ntp_server1', 'ntp_server2']},
			{title: 'NetBIOS and WINS', icon: 'network', description: 'NetBIOS options pushed to the client.', disclosure: true, fields: ['netbios_enable', 'netbios_ntype',
				'netbios_scope', 'wins_server_enable', 'wins_server1', 'wins_server2', 'nbdd_server_enable', 'nbdd_server1', 'nbdd_server2']},
			{title: 'Advanced', icon: 'sliders', description: 'OpenVPN directives for this client.', disclosure: true, fields: ['custom_options']},
		],
		help: {
			common_name: "The client's X.509 common name, or the user name when the server uses Username as common name.",
			block: 'Refuse connections with this common name.',
			server_list: 'The servers the override applies to. None selected: all SSL/TLS servers.',
			tunnel_network: 'The address of this client, e.g. 10.0.8.5/24, in the tunnel network of the server.',
			remote_network: 'Networks behind this client (iroute), comma-separated CIDR ranges or aliases.',
			keep_minimal: 'Keep the topology and gateway when the server options are reset.',
		},
	},
};

function choiceMap(list, blank) {
	return blank === undefined ? list : {'': blank, ...list};
}

// The editor descriptor: dynamic choices become selects, list fields multiselects, labels from the pinned page.
function editorDescriptor(kind, descriptor, state) {
	const spec = KINDS[kind];
	const options = state.options;
	const labels = state.labels;
	// The shared form appends a panel when it meets the panel's first field: order the fields by the pinned sections.
	const order = [...new Set([...Object.keys(descriptor.fields).filter(name => descriptor.fields[name].type === 'revision'),
		...spec.sections.flatMap(section => section.fields), ...Object.keys(descriptor.fields)])];
	const fields = {};
	for (const name of order) if (descriptor.fields[name]) fields[name] = {...descriptor.fields[name], label: message(spec.labels[name] ?? descriptor.fields[name].label ?? name)};
	const choiceLabels = {};
	const asEnum = (name, map) => {
		if (!fields[name]) return;
		fields[name] = {...fields[name], type: 'enum', choices: Object.keys(map)};
		choiceLabels[name] = map;
	};
	asEnum('interface', options.interfaces);
	asEnum('ecdh_curve', choiceMap(options.curves, ''));
	asEnum('data_ciphers_fallback', options.ciphers);
	asEnum('digest', options.digests);
	asEnum('serverbridge_interface', choiceMap(options.bridges, ''));
	asEnum('tunnel_track6_interface', choiceMap(options.roles, ''));
	const labelSets = {mode: kind === 'client' ? labels.clientModes : labels.modes, dev_mode: labels.devModes, protocol: labels.protocols,
		topology: labels.topologies, tls_type: labels.tlsModes, tlsauth_keydir: labels.keyDirections, dh_length: labels.dhLengths,
		cert_depth: labels.certDepths, allow_compression: labels.allowCompression, compression: labels.compression, ping_method: labels.pingMethods,
		ping_action: kind === 'csc' ? labels.overridePingActions : labels.pingActions, exit_notify: kind === 'client' ? labels.clientExitNotify : labels.serverExitNotify,
		verbosity_level: labels.verbosity, create_gw: labels.createGw, sndrcvbuf: labels.buffers, netbios_ntype: labels.netbiosTypes,
		proxy_authtype: labels.proxyAuth, override_options: labels.resetOptions, tunnel_networkv6_type: {'': message('Static network'), track6: message('Track interface')}};
	for (const [name, map] of Object.entries(labelSets)) if (fields[name]) choiceLabels[name] = Object.fromEntries(Object.entries(map).map(([key, text]) => [key, message(text)]));
	// The shared multiselect for the pinned <select multiple> lists, the shared certificate picker for the CA, certificate and CRL.
	const editors = {byName: {}};
	if (fields.data_ciphers) editors.byName.data_ciphers = multiselectField(Object.keys(options.ciphers).filter(name => name !== 'none').map(name => [name, name]));
	if (fields.authmode) editors.byName.authmode = multiselectField(options.authServers);
	if (fields.server_list) editors.byName.server_list = multiselectField(options.tlsServers);
	if (fields.remove_options) editors.byName.remove_options = multiselectField(Object.fromEntries(Object.entries(labels.removeOptions).map(([key, text]) => [key, message(text)])));
	const manage = {manage: '/system/certificates/certificates'};
	if (fields.caref) editors.byName.caref = certificateField(Object.entries(options.authorities).map(([refid, descr]) => ({refid, descr, kind: 'ca'})),
		{none: message('None'), manage: '/system/certificates/authorities'});
	if (fields.crlref) editors.byName.crlref = certificateField(Object.entries(options.revocations).map(([refid, descr]) => ({refid, descr, kind: 'crl'})),
		{none: message('None'), manage: '/system/certificates/revocation'});
	if (fields.certref) editors.byName.certref = certificateField(Object.entries(options.certificates).map(([refid, cert]) => ({refid, descr: cert.label, kind: 'cert',
		group: kind === 'server' ? message(cert.server ? 'Server Certificates' : 'Non-Server Certificates') : undefined})),
		{none: kind === 'client' ? message('None (Username and/or Password required)') : message('None'), ...manage});
	return {descriptor: {...descriptor, fields, choiceLabels}, editors};
}

// Show and hide the rows that depend on other choices, as the pinned pages do.
function wire(form, kind) {
	const value = name => { const control = field(form, name); return control ? (control.type === 'checkbox' ? control.checked : control.value) : undefined; };
	const show = (name, visible) => { const item = row(form, name) ?? field(form, name)?.closest('[data-multiselect]'); if (item) item.hidden = !visible; };
	const sync = () => {
		if (kind === 'csc') {
			const reset = value('override_options');
			show('remove_options', reset === 'remove_specified');
			show('keep_minimal', reset !== 'default');
			show('local_network', !value('gwredir'));
			show('local_networkv6', !value('gwredir6'));
			show('ping_action_seconds', value('ping_action') !== 'default');
		} else {
			const mode = value('mode');
			const shared = mode === 'p2p_shared_key';
			const tls = !shared;
			const udp = String(value('protocol') ?? '').startsWith('UDP');
			show('authmode', mode === 'server_user' || mode === 'server_tls_user');
			for (const name of ['tlsauth_enable', 'caref', 'crlref', 'certref', 'remote_cert_tls', 'data_ciphers', 'dh_length', 'ecdh_curve', 'ocspcheck', 'cert_depth']) show(name, tls);
			show('strictusercn', mode === 'server_tls_user');
			show('ocspurl', tls && value('ocspcheck') === true);
			const tlsKey = tls && value('tlsauth_enable') === true;
			show('autotls_enable', tlsKey);
			show('tls', tlsKey && value('autotls_enable') !== true);
			show('tls_type', tlsKey);
			show('tlsauth_keydir', tlsKey && value('tls_type') !== 'crypt');
			show('autokey_enable', shared);
			show('shared_key', shared && value('autokey_enable') !== true);
			show('exit_notify', udp);
			show('udp_fast_io', udp);
			if (kind === 'server') {
				const remote = mode.startsWith('server');
				for (const name of ['maxclients', 'client2client', 'duplicate_cn', 'connlimit', 'dynamic_ip', 'username_as_common_name']) show(name, !shared);
				show('connlimit', value('duplicate_cn') === true);
				for (const name of ['gwredir', 'gwredir6', 'local_network', 'local_networkv6']) show(name, !shared || name.startsWith('local'));
				show('local_network', value('gwredir') !== true);
				show('local_networkv6', value('gwredir6') !== true);
				show('remote_network', !remote);
				show('remote_networkv6', !remote);
				const tap = value('dev_mode') === 'tap' && remote;
				for (const name of ['serverbridge_dhcp', 'serverbridge_interface', 'serverbridge_routegateway', 'serverbridge_dhcp_start', 'serverbridge_dhcp_end']) show(name, tap);
				const track = value('tunnel_networkv6_type') === 'track6';
				show('tunnel_networkv6', !track);
				show('tunnel_track6_interface', track);
				show('tunnel_track6_prefix_id', track);
				show('dh_length', tls);
				show('username_as_common_name', mode === 'server_user' || mode === 'server_tls_user');
				show('ping_push', value('ping_method') === 'ping');
				show('ping_action_push', value('ping_method') === 'ping');
			} else {
				show('proxy_user', value('proxy_authtype') !== 'none');
				show('proxy_passwd', value('proxy_authtype') !== 'none');
				show('proxy_passwd_clear', value('proxy_authtype') !== 'none');
				for (const name of ['auth_user', 'auth_pass', 'auth_pass_clear', 'auth-retry-none']) show(name, tls);
			}
			const ping = value('ping_method') === 'ping';
			for (const name of ['keepalive_interval', 'keepalive_timeout']) show(name, !ping);
			for (const name of ['ping_seconds', 'ping_action', 'ping_action_seconds']) show(name, ping);
		}
		if (kind !== 'client') {
			show('dns_domain', value('dns_domain_enable') === true);
			for (const name of ['dns_server1', 'dns_server2', 'dns_server3', 'dns_server4', 'push_blockoutsidedns', 'push_register_dns']) show(
				name, value('dns_server_enable') === true || name.startsWith('push'));
			for (const name of ['ntp_server1', 'ntp_server2']) show(name, value('ntp_server_enable') === true);
			const netbios = value('netbios_enable') === true;
			for (const name of ['netbios_ntype', 'netbios_scope', 'wins_server_enable', 'nbdd_server_enable']) show(name, netbios);
			for (const name of ['wins_server1', 'wins_server2']) show(name, netbios && value('wins_server_enable') === true);
			for (const name of ['nbdd_server1', 'nbdd_server2']) show(name, netbios && value('nbdd_server_enable') === true);
		}
	};
	form.addEventListener('change', sync);
	sync();
}

function openEditor(content, kind, entry, duplicate, state, operations, api, signal, refresh) {
	const spec = KINDS[kind];
	const editor = modal({host: content, signal});
	const dialog = editor.dialog;
	content.append(dialog);
	const editing = entry !== null && !duplicate;
	const heading = el('h2');
	heading.id = 'openvpn-dialog-' + (++serial);
	editor.labelBy(heading);
	const {descriptor, editors} = editorDescriptor(kind, operations[spec.save], state);
	const values = {...state.defaults, ...(entry?.values ?? {}), revision: state.revision};
	values[spec.id] = editing ? String(entry[spec.id]) : '';
	if (duplicate) {
		delete values.has_tls_key; delete values.has_shared_key;
		if (kind !== 'csc') { values.autotls_enable = true; values.autokey_enable = true; }
		if (kind === 'server') values.local_port = String(state.defaults.local_port);
	}
	for (const name of Object.keys(descriptor.fields)) if (values[name] === undefined || values[name] === null) values[name] = descriptor.fields[
		name].type === 'boolean' ? false : descriptor.fields[name].type === 'list' ? [] : '';
	const title = editing ? message('Edit {name}', {name: entry.values.description || kind + ' ' + entry[spec.id]}) : message(spec.addTitle);
	const body = el('div');
	settingsForm(body, {operation: spec.save, descriptor, values, title, submit: message('Save'), api, signal, sections: spec.sections,
		accordion: 'openvpn-' + kind, fieldEditors: editors, textareas: ['tls', 'shared_key', 'custom_options'],
		saved: async receipt => {
			editor.close();
			const service = receipt.service;
			const note = service?.state === 'failed' ? message('Saved, but the instance did not start: {error}', {error: service.error ?? ''}) : receipt.message;
			await refresh(note);
		}});
	const form = body.querySelector('form');
	heading.textContent = title;
	body.querySelector('h2')?.replaceWith(heading);
	const identity = row(form, spec.id);
	if (identity) identity.hidden = true;
	for (const [name, text] of Object.entries(spec.help)) { const target = row(form, name); if (target) fieldHelp(target, message(text)); }
	if (values.has_tls_key && field(form, 'tls')) field(form, 'tls').placeholder = message('Stored key kept when empty');
	if (values.has_shared_key && field(form, 'shared_key')) field(form, 'shared_key').placeholder = message('Stored key kept when empty');
	wire(form, kind);
	form.querySelector('[data-form-actions]')?.prepend(button(message('Cancel'), () => editor.close()));
	dialog.append(body);
	editor.open(field(dialog, kind === 'csc' ? 'common_name' : 'description'));
}

function deleteForm(kind, entry, state, descriptor, api, signal, refresh) {
	const spec = KINDS[kind];
	const form = el('form');
	const submit = el('button', message('Delete'));
	submit.type = 'submit';
	const name = entry.values.description || entry.values.common_name || spec.noun + ' ' + entry[spec.id];
	submit.setAttribute('aria-label', message('Delete') + ' ' + name);
	asIconButton(submit, 'delete', 'danger');
	form.append(submit, errorOutput());
	registerForm(form, {descriptor, signal, computed: {revision: () => state.revision, [spec.id]: () => String(entry[spec.id])},
		confirmation: () => message('Delete {name}?', {name}),
		async execute(body) {
			const receipt = await api.request(descriptor.path, {method: descriptor.method, command: spec.remove, body, signal});
			if (!signal.aborted) await refresh(receipt.message);
		}});
	if (entry.assigned) {
		submit.disabled = true;
		submit.title = message('Cannot delete an OpenVPN instance while the interface is assigned. Remove the interface assignment first.');
	}
	return form;
}

function cells(kind, entry, state) {
	const v = entry.values;
	const interfaces = state.options.interfaces;
	const status = v.disable ? badge(message('Disabled'), 'neutral') : null;
	if (kind === 'csc') {
		return [v.common_name, v.block ? badge(message('Blocked'), 'block') : (status ?? badge(message('Active'), 'pass')), v.description ?? ''];
	}
	const where = interfaces[v.interface] ?? v.interface ?? '';
	const crypto = (v.mode === 'p2p_shared_key' ? message('Shared key') : message('SSL/TLS')) + (v.data_ciphers_fallback ? ' / ' + v.data_ciphers_fallback : '');
	const mode = (kind === 'client' ? state.labels.clientModes : state.labels.modes)[v.mode] ?? v.mode;
	if (kind === 'client') {
		return [where, v.protocol, (v.server_addr ?? '') + ':' + (v.server_port ?? ''), message(mode), crypto, [v.description ?? '', status ? ' ' : '', status ?? ''].filter(Boolean)];
	}
	return [where, v.protocol + ' / ' + v.local_port + ' (' + v.dev_mode + ')', [v.tunnel_network, v.tunnel_networkv6].filter(Boolean).join(', '), message(mode), crypto,
		[v.description ?? '', status ? ' ' : '', status ?? ''].filter(Boolean)];
}

function readFilters() {
	const params = new URLSearchParams(location.hash.slice(1));
	const number = Number.parseInt(params.get('page') ?? '1', 10);
	return {search: params.get('q') ?? '', page: Number.isSafeInteger(number) && number > 0 ? number : 1};
}

function keepFilters(filters) {
	const params = new URLSearchParams();
	if (filters.search) params.set('q', filters.search);
	if (filters.page > 1) params.set('page', String(filters.page));
	const hash = params.toString();
	history.replaceState(history.state, '', location.pathname + location.search + (hash ? '#' + hash : ''));
}

function listing(content, kind, state, operations, api, signal, refresh) {
	const spec = KINDS[kind];
	const filters = readFilters();
	const bar = toolbar();
	const search = labeled(bar, message('Search {list}', {list: message(spec.title)}), el('input'));
	search.type = 'search';
	search.placeholder = message('Search {list}', {list: message(spec.title)}) + '…';
	search.value = filters.search;
	const count = countLabel(message(spec.noun), message(spec.noun + 's'));
	bar.append(count, toolbarFill());
	if (operations[spec.save]) bar.append(button(message('Add'), () => openEditor(content, kind, null, false, state, operations, api, signal, refresh), ''));
	const results = el('div');
	const pages = el('div');
	content.append(bar, results, pages);
	const headers = kind === 'csc' ? [message('Common Name'), message('Status'), message('Description')]
		: kind === 'client' ? [message('Interface'), message('Protocol'), message('Server'), message('Mode'), message('Crypto'), message('Description')]
		: [message('Interface'), message('Protocol / Port'), message('Tunnel Network'), message('Mode'), message('Crypto'), message('Description')];
	function display() {
		const term = search.value.toLowerCase().trim();
		const rows = state.rows.filter(entry => !term || JSON.stringify([entry.values.description, entry.values.common_name, entry.values.server_addr,
			entry.values.tunnel_network, entry.values.local_port, entry.values.protocol]).toLowerCase().includes(term));
		const last = Math.max(1, Math.ceil(rows.length / pageSize));
		filters.page = Math.min(filters.page, last);
		filters.search = search.value;
		keepFilters(filters);
		count.update(rows.length);
		const shown = rows.slice((filters.page - 1) * pageSize, filters.page * pageSize).map(entry => {
			const actions = rowActions();
			const name = entry.values.description || entry.values.common_name || spec.noun + ' ' + entry[spec.id];
			if (operations[spec.save]) {
				actions.append(iconButton('edit', message('Edit') + ' ' + name, () => openEditor(content, kind, entry, false, state, operations, api, signal, refresh)));
				actions.append(iconButton('copy', message('Duplicate') + ' ' + name, () => openEditor(content, kind, entry, true, state, operations, api, signal, refresh)));
			}
			if (operations[spec.remove]) actions.append(deleteForm(kind, entry, state, operations[spec.remove], api, signal, refresh));
			return [...cells(kind, entry, state), actions];
		});
		results.replaceChildren(tableWrap(table([...headers, message('Actions')], shown, {sortable: [0, 1, 2],
			empty: state.rows.length ? message('No matching entries.') : message(spec.empty), emptyDetail: state.rows.length ? undefined : message(spec.emptyDetail)})));
		pages.replaceChildren(pager(filters.page, last, target => { filters.page = target; display(); }));
	}
	search.addEventListener('input', () => { filters.page = 1; display(); });
	display();
}

export async function renderOpenVpnTab(ctx, kind) {
	const {target, api, signal} = ctx;
	const spec = KINDS[kind];
	const [state, registry] = await Promise.all([api.request(spec.endpoint, {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const operations = Object.fromEntries(Object.entries(registry.operations).map(([name, value]) => [name, {...value, command: name}]));
	listing(target, kind, state, operations, api, signal, text => ctx.reload(text));
}
