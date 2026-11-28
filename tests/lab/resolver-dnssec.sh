# shellcheck disable=SC2034,SC2154
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced inside the resolver test's two disposable VNETs.
for jailname in "$peer" "$router"; do
	if jexec "$jailname" route -n get default >/dev/null 2>&1; then echo "Unexpected route outside the DNSSEC lab." >&2; exit 1; fi
done
chmod 0711 "$work"
mkdir -m 0700 "$work/signer"
jexec "$peer" /usr/local/bin/php "$src/../tests/lab/resolver-dnssec-zone.php" "$src/usr/local" "$work/signer"
cat >"$work/auth.conf" <<EOF
server:
  username: "unbound"
  chroot: ""
  directory: "/"
  use-syslog: no
  do-ip6: no
  interface: 192.0.2.2
  access-control: 192.0.2.0/24 allow
  pidfile: ""
  module-config: "iterator"
auth-zone:
  name: "."
  zonefile: "$work/root.zone"
  for-downstream: yes
  for-upstream: yes
EOF
install -m 0644 "$work/signer/root.zone" "$work/root.zone"
jexec "$peer" local-unbound-checkconf "$work/auth.conf"
jexec "$peer" daemon -f /usr/sbin/local-unbound -d -c "$work/auth.conf"
for attempt in $(jot 50); do jexec "$router" nc -z -w 1 192.0.2.2 53 && break; sleep .05; done
cat >"$work/settings/config.xml" <<EOF
<freesense format="2.0"><interfaces><lan><enable/><if>$pair</if><ipaddr>192.0.2.1</ipaddr><subnet>24</subnet></lan></interfaces><unbound><enable/><active_interface>lo0,lan</active_interface><forwarder>192.0.2.2</forwarder><domainoverrides><domain>internal-lab</domain><ip>192.0.2.2</ip></domainoverrides></unbound></freesense>
EOF
run_dns() {
	jexec "$router" env FREESENSE_CONFIG_DIR="$work/settings" FREESENSE_RESOLVER_DIR="$work/state" \
		FREESENSE_DNSSEC_DIR="$1" /usr/local/bin/php "$src/usr/local/sbin/freesense-resolver" "$2"
}
answer() {
	server=$1 name=$2 code=$3 address=$4 authenticated=$5
	jexec "$peer" drill -4 -D "$name" A "@$server" >"$work/answer"
	grep -E 'rcode:|;; flags:|[[:space:]]IN[[:space:]]+A[[:space:]]' "$work/answer"
	grep -q "rcode: $code" "$work/answer"
	if [ "$address" != - ]; then grep -Fq "$address" "$work/answer"; fi
	if grep '^;; flags:' "$work/answer" | grep -Eq '[[:space:]]ad([[:space:];]|$)'; then ad=yes; else ad=no; fi
	[ "$ad" = "$authenticated" ]
}
answer 192.0.2.2 valid.dns-lab. NOERROR 203.0.113.21 no
run_dns "$work/base-anchors" apply
[ ! -e "$work/base-anchors" ]
answer 192.0.2.1 bogus.dns-lab. NOERROR 203.0.113.99 no
sed -i '' 's|</unbound>|<dnssec/><prefetchkey/><dnssecstripped/><aggressivensec/></unbound>|' "$work/settings/config.xml"
run_dns "$work/base-anchors" check
test "$(stat -f '%Su:%Sg:%Lp' "$work/base-anchors/anchors")" = unbound:unbound:700
test "$(stat -f '%Su:%Sg:%Lp' "$work/base-anchors/anchors/root.key")" = unbound:unbound:600
jexec "$router" /usr/sbin/local-unbound-anchor -l | sed '/^$/,$d' >"$work/builtin.ds"
cmp "$work/builtin.ds" "$work/base-anchors/anchors/root.key"
echo "Offline FreeBSD root DS bootstrap verified."
# A separate root of trust confines this signed synthetic namespace to the fixture.
install -d -m 0755 "$work/fixture-anchors"
install -d -o unbound -g unbound -m 0700 "$work/fixture-anchors/anchors"
install -o unbound -g unbound -m 0600 "$work/signer/anchor.ds" "$work/fixture-anchors/anchors/root.key"
trust="$work/fixture-anchors"
run_dns "$trust" apply
for option in prefetch-key harden-dnssec-stripped aggressive-nsec; do
	jexec "$router" local-unbound-control -c "$work/state/active.conf" get_option "$option" | grep -x yes
done
answer 192.0.2.1 valid.dns-lab. NOERROR 203.0.113.21 yes
answer 192.0.2.1 bogus.dns-lab. SERVFAIL - no
answer 192.0.2.1 unsigned.internal-lab. NOERROR 203.0.113.24 no
run_dns "$trust" stop
run_dns "$trust" apply
answer 192.0.2.1 valid.dns-lab. NOERROR 203.0.113.21 yes
mv "$trust/anchors/root.key" "$trust/anchors/retained.key"
if run_dns "$trust" apply; then exit 1; fi
[ ! -e "$trust/anchors/root.key" ]
printf '; no root trust records remain in this fixture\n' > "$work/broken"
install -o unbound -g unbound -m 0600 "$work/broken" "$trust/anchors/root.key"
if run_dns "$trust" apply; then exit 1; fi
cmp "$work/broken" "$trust/anchors/root.key"
rm "$trust/anchors/root.key"
ln -s "$trust/anchors/retained.key" "$trust/anchors/root.key"
if run_dns "$trust" check; then exit 1; fi
rm "$trust/anchors/root.key"
answer 192.0.2.1 fresh.dns-lab. NOERROR 203.0.113.23 yes
mv "$trust/anchors/retained.key" "$trust/anchors/root.key"
cp -p "$trust/anchors/root.key" "$work/retained"
sed -i '' 's|<dnssec/>||' "$work/settings/config.xml"
run_dns "$trust" apply
cmp "$work/retained" "$trust/anchors/root.key"
answer 192.0.2.1 bogus.dns-lab. NOERROR 203.0.113.99 no
run_dns "$trust" stop
echo "Validated DNSSEC forwarding, explicit split-horizon exemption, disable/restart, and rejection of missing trust while retaining the confirmed service."

