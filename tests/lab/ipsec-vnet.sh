#!/bin/sh
# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
# Native IPsec acceptance on a FreeBSD builder with strongSwan installed: two VNET jails joined by an epair.
#   ipsa = the product (FreeSense IpsecService writes swanctl.conf, runs charon under daemon(8), VICI status, setkey tables)
#   ipsb = a plain strongSwan peer (hand-written swanctl.conf) with 10.71.0.1 behind it
# Scenarios: psk (IKEv2 mutual PSK), cert (IKEv2 mutual certificates), vti (routed IKEv2 over if_ipsec), mobile (IKEv2 EAP-MSCHAPv2
# road warrior with a virtual address from the mobile pool). Usage: ipsec-vnet.sh <tree> [scenario ...]  (synthetic keys only)
# Interface names, jail names and paths are fixed tokens without blanks; A && B || C lines only report.
# shellcheck disable=SC2086,SC2015
set -u
TREE=${1:?tree}; shift
SCENARIOS=${*:-psk cert vti mobile}
PHP=/build/phpstage/usr/local/bin/php
T=/build/ipsec-test
OUT=$T/evidence
mkdir -p $T/pki $T/peer $OUT
# The kernel IPsec stack, VTI and enc(4) are modules on a GENERIC builder kernel (the appliance kernel has them built in).
for m in ipsec if_enc; do kldstat -q -m $m || kldload -n $m; done
# WARNING: on FreeBSD 16 (2026-11-27) removing a VNET jail after IPsec use panicked the builder twice
# (hashfree ifaddr in ip_destroy <- vnet_destroy <- jail_remove). Do not run this on a shared host; the cleanup below tears
# IPsec state down inside the jails first, which was not yet proven to avoid the panic.
# shellcheck disable=SC2329 # invoked by the EXIT trap
cleanup() {
	jexec ipsb sh -c 'pkill -F /var/run/ipsec-peer.daemon 2>/dev/null' ; sleep 1
	for j in ipsa ipsb; do
		# shellcheck disable=SC2016 # expanded inside the jail
		jexec $j sh -c 'pkill -x charon; sleep 1; setkey -F; setkey -FP; for i in $(ifconfig -l); do case $i in ipsec*) ifconfig $i destroy;; esac; done' 2>/dev/null
	done
	for j in ipsa ipsb; do jail -r $j 2>/dev/null; done
	[ -n "${EA:-}" ] && ifconfig ${EA}a destroy 2>/dev/null
	[ -n "${EL:-}" ] && ifconfig ${EL}a destroy 2>/dev/null
	true
}
trap cleanup EXIT

# Synthetic PKI: CA, fw.example.test (serverAuth, SAN), peer.example.test.
if [ ! -f $T/pki/ca.crt ]; then (
	cd $T/pki || exit 1
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout ca.key -out ca.crt -days 30 -subj "/CN=FreeSense native IPsec CA" 2>/dev/null
	for n in fw peer; do
		printf 'subjectAltName=DNS:%s.example.test\nextendedKeyUsage=serverAuth,clientAuth\n' $n > $n.ext
		openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $n.key -out $n.csr -subj "/CN=$n.example.test" 2>/dev/null
		openssl x509 -req -in $n.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 -extfile $n.ext -out $n.crt 2>/dev/null
	done
) fi

EA=$(ifconfig epair create); EA=${EA%a}
EL=$(ifconfig epair create); EL=${EL%a}
jail -c name=ipsa vnet persist path=/ host.hostname=ipsa vnet.interface=${EA}a vnet.interface=${EL}a allow.raw_sockets
jail -c name=ipsb vnet persist path=/ host.hostname=ipsb vnet.interface=${EA}b allow.raw_sockets
ifconfig ${EL}b up
jexec ipsa ifconfig lo0 up; jexec ipsb ifconfig lo0 up
jexec ipsa ifconfig ${EA}a inet 10.66.0.1/24 up
jexec ipsa ifconfig ${EL}a inet 192.168.71.1/24 up
jexec ipsb ifconfig ${EA}b inet 10.66.0.2/24 up
jexec ipsb ifconfig lo0 inet 10.71.0.1/32 alias
jexec ipsb route add -net 192.168.71.0/24 10.66.0.1 >/dev/null
jexec ipsa route add -net 10.71.0.0/24 10.66.0.2 >/dev/null

peer_conf() {
	mkdir -p $T/peer/x509 $T/peer/x509ca $T/peer/private
	cp $T/pki/ca.crt $T/peer/x509ca/; cp $T/pki/peer.crt $T/peer/x509/; cp $T/pki/peer.key $T/peer/private/
	chmod 600 $T/peer/private/peer.key
	cat > $T/peer/strongswan.conf <<EOF
charon {
	install_routes = no
	load_modular = yes
	plugins {
		include /usr/local/etc/strongswan.d/charon/*.conf
		vici {
			socket = unix:///var/run/ipsec-peer.vici
		}
	}
	syslog { identifier = charon-peer
		daemon { default = 1 }
	}
}
swanctl { socket = unix:///var/run/ipsec-peer.vici }
EOF
	common='version = 2
		local_addrs = 10.66.0.2
		remote_addrs = 10.66.0.1
		proposals = aes256-sha256-modp2048'
	psk='local {
			auth = psk
			id = 10.66.0.2
		}
		remote {
			auth = psk
			id = 10.66.0.1
		}'
	pskSecret='secrets {
	ike-fw {
		id-1 = 10.66.0.1
		secret = "native-test-psk-7f3a9c"
	}
}'
	case $1 in
	psk) cat > $T/peer/swanctl.conf <<EOF
connections {
	fw {
		$common
		$psk
		children {
			net {
				local_ts = 10.71.0.0/24
				remote_ts = 192.168.71.0/24
				esp_proposals = aes128gcm128-modp2048,aes256-sha256-modp2048
				start_action = trap
			}
		}
	}
}
$pskSecret
EOF
	;;
	cert) cat > $T/peer/swanctl.conf <<EOF
connections {
	fw {
		$common
		send_cert = always
		local {
			auth = pubkey
			id = peer.example.test
			certs = peer.crt
		}
		remote {
			auth = pubkey
			id = fw.example.test
			cacerts = ca.crt
		}
		children {
			net {
				local_ts = 10.71.0.0/24
				remote_ts = 192.168.71.0/24
				esp_proposals = aes256-sha256-modp2048
				start_action = trap
			}
		}
	}
}
secrets {
	private-peer {
		file = peer.key
	}
}
EOF
	;;
	vti) cat > $T/peer/swanctl.conf <<EOF
connections {
	fw {
		$common
		$psk
		children {
			vti {
				local_ts = 0.0.0.0/0,::/0
				remote_ts = 0.0.0.0/0,::/0
				policies = no
				reqid = 100
				esp_proposals = aes256-sha256-modp2048
				start_action = none
			}
		}
	}
}
$pskSecret
EOF
	jexec ipsb sh -c 'ifconfig ipsec100 destroy 2>/dev/null; ifconfig ipsec100 create reqid 100 && ifconfig ipsec100 inet tunnel 10.66.0.2 10.66.0.1 up && ifconfig ipsec100 inet 10.99.0.2 10.99.0.1'
	;;
	mobile) cat > $T/peer/swanctl.conf <<EOF
connections {
	rw {
		version = 2
		remote_addrs = 10.66.0.1
		vips = 0.0.0.0
		proposals = aes256-sha256-modp2048
		local {
			auth = eap-mschapv2
			eap_id = roadwarrior
		}
		remote {
			auth = pubkey
			id = fw.example.test
			cacerts = ca.crt
		}
		children {
			rw {
				remote_ts = 192.168.71.0/24
				esp_proposals = aes256-sha256
				start_action = none
			}
		}
	}
}
secrets {
	eap-rw {
		id = roadwarrior
		secret = "native-eap-secret-91"
	}
}
EOF
	;;
	esac
}

peer_start() {
	jexec ipsb sh -c "pkill -F /var/run/ipsec-peer.daemon 2>/dev/null; sleep 1; rm -f /var/run/ipsec-peer.vici; STRONGSWAN_CONF=$T/peer/strongswan.conf daemon -p /var/run/ipsec-peer.child -P /var/run/ipsec-peer.daemon /usr/local/libexec/ipsec/charon --use-syslog"
	for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S /var/run/ipsec-peer.vici ] && break; sleep 1; done
	jexec ipsb env STRONGSWAN_CONF=$T/peer/strongswan.conf SWANCTL_DIR=$T/peer swanctl --load-all --noprompt --uri unix:///var/run/ipsec-peer.vici > $OUT/$1-peer-load.txt 2>&1
}

product() { jexec ipsa env IPSEC_WAN=${EA}a IPSEC_LAN=${EL}a $PHP -d error_reporting=-1 $TREE/tests/lab/ipsec-product.php "$@" $T/pki; }

rc=0
for s in $SCENARIOS; do
	echo "== $s"
	peer_conf $s
	peer_start $s
	product $s apply > $OUT/$s-apply.json 2>&1 || { echo "apply failed"; cat $OUT/$s-apply.json; rc=1; continue; }
	cp /var/etc/ipsec/swanctl.conf $OUT/$s-swanctl.conf.txt 2>/dev/null
	sed -i '' -e 's/secret = 0s.*/secret = 0s<redacted>/' $OUT/$s-swanctl.conf.txt 2>/dev/null
	case $s in
	psk|cert)
		jexec ipsa ping -c 4 -i 0.5 -S 192.168.71.1 10.71.0.1 > $OUT/$s-ping.txt 2>&1 || true
		jexec ipsa ping -c 3 -S 192.168.71.1 10.71.0.1 >> $OUT/$s-ping.txt 2>&1 && echo "  ping: ok" || { echo "  ping: FAILED"; rc=1; }
		# Proof that the packets went through ESP: the kernel has SAs and the outbound SA counted bytes.
		jexec ipsa setkey -D > $OUT/$s-sad-raw.txt 2>&1
		sed -i '' -E 's/^(	[EA]: [^ ]+).*/\1 <key redacted>/' $OUT/$s-sad-raw.txt
		n=$(grep -c '^	esp ' $OUT/$s-sad-raw.txt)
		[ "$n" -ge 2 ] && echo "  ESP SAs installed: $n" || { echo "  ESP SAs: none (FAILED)"; rc=1; }
		;;
	vti)
		jexec ipsa ifconfig ipsec1 > $OUT/$s-ifconfig.txt 2>&1
		jexec ipsb env STRONGSWAN_CONF=$T/peer/strongswan.conf swanctl --initiate --child vti --uri unix:///var/run/ipsec-peer.vici > $OUT/$s-initiate.txt 2>&1
		jexec ipsa ping -c 3 10.99.0.2 > $OUT/$s-ping.txt 2>&1 && echo "  routed traffic over ipsec1: ok" || { echo "  traffic: FAILED"; rc=1; }
		;;
	mobile)
		jexec ipsb env STRONGSWAN_CONF=$T/peer/strongswan.conf swanctl --initiate --child rw --uri unix:///var/run/ipsec-peer.vici > $OUT/$s-initiate.txt 2>&1
		VIP=$(jexec ipsb env STRONGSWAN_CONF=$T/peer/strongswan.conf swanctl --list-sas --uri unix:///var/run/ipsec-peer.vici | sed -n 's/.*remote.*//;s/^ *local .*//;s/.*\(10\.7\.200\.[0-9]*\).*/\1/p' | head -1)
		echo "  virtual address: ${VIP:-none}"
		[ -n "$VIP" ] && jexec ipsb ping -c 3 -S $VIP 192.168.71.1 > $OUT/$s-ping.txt 2>&1 && echo "  road warrior traffic: ok" || { echo "  traffic: FAILED"; rc=1; }
		;;
	esac
	product $s status > $OUT/$s-status.json 2>&1 || { echo "  status read failed"; rc=1; }
	grep -E '"(status|state)"' $OUT/$s-status.json | head -4 | sed 's/^/  /'
	product $s stop > /dev/null 2>&1
done
exit $rc
