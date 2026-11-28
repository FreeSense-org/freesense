#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Sourced by the opt-in private WAN VNET launcher.
# shellcheck disable=SC2154,SC2016
cli() { jexec "$peer" env LD_LIBRARY_PATH=/kea/lib KEA_HOOKS_PATH=/kea/lib/kea/hooks FREESENSE_CONFIG_DIR=/cfg /usr/local/sbin/freesense-dhcp4 "$@"; }
cat >"$jroot/cfg/config.xml" <<CONFIG
<freesense format="2.0"><interfaces><lan><enable/><if>$other</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></lan></interfaces>
<dhcpd><lan><enable/><range><from>198.51.100.10</from><to>198.51.100.12</to></range>
<staticmap><id>11111111111111111111111111111111</id><mac>02:00:00:00:22:11</mac><clientId>01:00:00:00</clientId><address>198.51.100.100</address><hostname>printer</hostname></staticmap>
<staticmap><id>22222222222222222222222222222222</id><clientId>00:46:53:20:4c:61:62</clientId><address>198.51.100.101</address><hostname>lab-host</hostname></staticmap>
<staticmap><id>33333333333333333333333333333333</id><mac>02:00:00:00:22:14</mac><hostname>dynamic-host</hostname></staticmap>
</lan></dhcpd></freesense>
CONFIG
cli check
cli apply
cli status
pid=$(jexec "$peer" pgrep -x kea-dhcp4)
cli apply
[ "$pid" = "$(jexec "$peer" pgrep -x kea-dhcp4)" ] || fail 'Unchanged reservation state restarted Kea.'
jexec "$edge" install -d -o root -g wheel -m 0755 /var/run/dhclient
traffic() {
	mac=$1; cid=$2; expected=$3; label=$4; suffix=$label
	jexec "$edge" ifconfig "$pair" ether "$mac" up
	cat >"$jroot/tmp/request-$suffix.conf" <<DHCP
timeout 4;
retry 2;
send dhcp-client-identifier $cid;
request subnet-mask, host-name, routers;
DHCP
	jexec "$edge" dhclient -b -c "/tmp/request-$suffix.conf" -l "/tmp/lease-$suffix" "$pair"
	lease="$jroot/tmp/lease-$suffix"
	for _ in $(jot 55); do grep -q 'fixed-address ' "$lease" 2>/dev/null && break; sleep .2; done
	given=$(awk '$1=="fixed-address" {gsub(/;/,"",$2);ip=$2} END {print ip}' "$lease")
	case "$expected:$given" in dynamic:198.51.100.1[012]) ;; *) [ "$given" = "$expected" ] || fail "$label expected $expected but received $given";; esac
	if [ -n "${5:-}" ]; then grep -Fq "option host-name \"$5\";" "$lease" || { cat "$lease"; fail "Reserved hostname $5 was absent."; }; fi
	printf '%s %s\n' "$label" "$given"
	# Terminate only the client processes in this disposable VNET.
	jexec "$edge" pkill -TERM -x dhclient || true
	for _ in $(jot 20); do ! jexec "$edge" pgrep -x dhclient >/dev/null && break; sleep .1; done
	if jexec "$edge" ifconfig "$pair" | grep -Fq "inet $given "; then jexec "$edge" ifconfig "$pair" inet "$given" -alias; fi
}
traffic 02:00:00:00:22:11 01:44:11 198.51.100.100 mac-preferred
traffic 02:00:00:00:22:12 00:46:53:20:4c:61:62 198.51.100.101 client-id
traffic 02:00:00:00:22:13 01:00:00:00 dynamic unused-id-without-mac
traffic 02:00:00:00:22:14 01:44:14 dynamic name-only-mapping dynamic-host
jexec "$peer" env LD_LIBRARY_PATH=/kea/lib /usr/local/bin/php -r '
	require "/usr/local/FreeSense/autoload.php";
	$state = new FreeSense\System\PrivateServiceState("/var/db/freesense-dhcp4");
	$server = new FreeSense\Dhcp\ServerService($state);
	$state->exclusive(static function () use ($server): void {
		$cursor = null;
		$leases = [];
		for ($page = 0; $page < 8; ++$page) {
			$result = $server->leases($cursor, 1);
			if ($result["state"] !== "running" || count($result["leases"]) > 1) throw new RuntimeException("Invalid lease page.");
			foreach ($result["leases"] as $row) $leases[$row["address"]] = $row;
			$cursor = $result["next"];
			if ($cursor === null) break;
		}
		if (count($leases) !== 4 || $cursor !== null || !$leases["198.51.100.100"]["reserved"] || !$leases["198.51.100.101"]["reserved"]
			|| $leases["198.51.100.100"]["mac"] !== "02:00:00:00:22:11" || $leases["198.51.100.100"]["state"] !== "active") {
			throw new RuntimeException("The managed Kea snapshot did not reflect the four native leases.");
		}
		echo "Kea paged four actual leases and distinguished fixed reservations from dynamic assignments.\n";
	});'


jexec "$peer" env LD_LIBRARY_PATH=/kea/lib /usr/local/bin/php -r '
	require "/usr/local/FreeSense/autoload.php";
	$state = new FreeSense\System\PrivateServiceState("/var/db/freesense-dhcp4");
	$page = $state->exclusive(static fn(): array => (new FreeSense\Dhcp\ServerService($state))->leases(null, 10));
	$dynamic = array_values(array_filter($page["leases"], static fn($row) => $row["mac"] === "02:00:00:00:22:13"))[0];
	$seed = FreeSense\Http\Dhcp\DhcpLeaseView::mappingSeed($dynamic["address"]);
	if ($seed["mac"] !== $dynamic["mac"] || array_key_exists("address",$seed) || array_key_exists("clientId",$seed)) {
		throw new RuntimeException("The live draft seed contains incorrect or unexpected fields.");
	}
	try {
		FreeSense\Http\Dhcp\DhcpLeaseView::mappingSeed("198.51.100.100");
		throw new RuntimeException("A fixed reservation allowed a new draft.");
	} catch (FreeSense\Http\FormError $error) {
		if ($error->status !== 404) throw $error;
	}

	$draft = FreeSense\Dhcp\StaticMappings::snapshot((new FreeSense\Config\ConfigurationStore("/cfg"))->document())["mappings"];
	foreach (["198.51.100.100"=>"11111111111111111111111111111111","198.51.100.101"=>"22222222222222222222222222222222"] as $address=>$id) {
		if (FreeSense\Http\Dhcp\DhcpLeaseView::reservedMapping($address,$draft)["id"] !== $id) {
			throw new RuntimeException("The live static reservation did not resolve to the saved mapping.");
		}
	}
	echo "Live MAC and client-ID reservations resolved to their saved mapping IDs.\n";
	echo "Exact native live lease prefilled the MAC, left the IP empty, and refused a fixed reservation.\n";
'

jexec "$peer" /usr/local/bin/php -r '
	require "/usr/local/FreeSense/autoload.php";
	(new FreeSense\Config\ConfigurationStore("/cfg"))->editDocument(static function (DOMDocument $doc) {
		$first = FreeSense\Dhcp\StaticMappings::snapshot($doc);
		$rows = $first["mappings"];
		$r = FreeSense\Dhcp\StaticMappings::change($doc, $first["revision"], $rows[0]["id"], null);
		$rows[1]["address"] = "198.51.100.102";
		return FreeSense\Dhcp\StaticMappings::change($doc, $r["revision"], $rows[1]["id"], $rows[1]);
	});'
cli apply
cli status
traffic 02:00:00:00:22:15 00:46:53:20:4c:61:62 198.51.100.102 changed-mapping lab-host
traffic 02:00:00:00:22:11 01:44:51 dynamic removed-mapping
cli stop
[ "$(netstat -rn -f inet)" = "$host_routes" ] || fail 'Host routes changed.'
echo 'PASS real clients for MAC, client identifier, MAC precedence and dynamic address allocation.'
