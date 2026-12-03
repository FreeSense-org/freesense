/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
import {message} from '../shared/language.js';
import {settingsForm} from '../shared/settings-form.js';

export async function advancedResolver(content, api, signal, permissions, facts, saved) {
	const [values, registry] = await Promise.all([api.request('/api/v1/services/dns/advanced', {signal}), api.request('/api/v1/forms', {signal})]);
	if (signal.aborted) return;
	const descriptor = registry.operations.saveResolverOptions;
	const cache = {
		cache_min_ttl: 'Minimum cache TTL (seconds)', cache_max_ttl: 'Maximum cache TTL (seconds)',
		msgcachesize: 'Message cache size (MiB)', edns_buffer_size: 'EDNS Buffer Size', infra_host_ttl: 'Infrastructure host cache lifetime (seconds)',
		infra_cache_numhosts: 'Infrastructure hosts to cache',
	};
	const handling = {
		incoming_num_tcp: 'Incoming TCP buffers per thread', outgoing_num_tcp: 'Outgoing TCP buffers per thread',
		num_queries_per_thread: 'Queries per thread', jostle_timeout: 'Jostle timeout (ms)',
		unwanted_reply_threshold: 'Unwanted reply threshold', log_verbosity: 'Log Level', sock_queue_timeout: 'Drop Old UDP Queries (seconds)',
		infra_keep_probing: 'Keep Probing',
	};
	const tuning = {...cache, ...handling};
	if (descriptor) {
		settingsForm(content, {operation: 'saveResolverOptions', descriptor, values, title: 'Advanced settings', submit: 'Save advanced settings',
			sections: [
				{title: message('Privacy'), icon: 'dns', fields: ['hideidentity', 'hideversion', 'qname-minimisation', 'qname-minimisation-strict', 'use_caps']},
				{title: message('Entries'), icon: 'dns', description: message('The entries the resolver adds on its own.'),
					fields: ['disable_auto_added_access_control', 'disable_auto_added_host_entries']},
				{title: message('Cache'), icon: 'tunables', disclosure: true, fields: ['prefetch', 'dnsrecordcache', ...Object.keys(cache)]},
				{title: message('DNSSEC'), icon: 'settings', disclosure: true, fields: ['prefetchkey', 'dnssecstripped', 'aggressivensec'],
					help: message('These settings apply when DNSSEC Support is enabled in General Settings.')},
				{title: message('Query handling'), icon: 'tunables', disclosure: true, fields: Object.keys(handling)},
				{title: message('DNS64'), icon: 'ipv6', disclosure: true, description: message('Answers for IPv6-only clients behind a NAT64 translator.'),
					fields: ['dns64_enable', 'dns64_prefix', 'allow_dns64_for_localhost'],
					help: message('A prefix of your own applies only when System allows overriding the NAT64 prefix.')},
			], accordion: 'dns-advanced', alwaysSubmit: Object.keys(descriptor.fields).filter(name => name !== 'revision'), api, signal,
			saved});
	} else {
		content.append(facts([['Hide identity', values.hideidentity], ['Hide version', values.hideversion],
			['Prefetch DNS Key Support', values.prefetchkey], ['Harden DNSSEC Data', values.dnssecstripped],
			['Aggressive NSEC', values.aggressivensec], ['Disable auto-added access control',values.disable_auto_added_access_control],
			['Prefetch frequently queried records', values.prefetch], ['Serve expired cache records', values.dnsrecordcache]]
			.map(([label, enabled]) => [label, message(enabled ? 'Enabled' : 'Disabled')])));
		content.append(facts(Object.entries(tuning).map(([key, label]) => [label, String(values[key])])));
	}
}
