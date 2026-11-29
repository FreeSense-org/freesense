<?php
declare(strict_types=1);
/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
namespace FreeSense\Firewall\Shaper\Wizard;

/**
 * The applications the shaper wizards can prioritize and the ports they use: section => key => [label, [rule label,
 * protocol, ports]]. The port numbers are those of the 1.2 wizards (wizardapp.inc), TCP and UDP of one range joined.
 */
final class Applications {
	/** Voice over IP providers with their UDP port ranges; "Generic" matches low delay traffic instead. */
	public const array VOIP = [
		'VoicePulse' => [['VoicePulse', 'udp', '16384-16482'], ['VoicePulse', 'udp', '4569']],
		'Asterisk' => [['Asterisk', 'udp', '5060-5069'], ['Asterisk', 'udp', '10000-20000']],
		'Panasonic' => [['Panasonic1', 'udp', '8000-8063'], ['Panasonic2', 'udp', '9300-9301'], ['Panasonic3', 'udp', '2747']],
	];

	public const array P2P = [
		'Enable/Disable specific P2P protocols' => [
			'aimster' => ['Aimster', [['Aimster', 'tcp', '7668']]],
			'bittorrent' => ['BitTorrent', [['BitTorrent', 'tcp/udp', '6881-6999']]],
			'buddyshare' => ['BuddyShare', [['BuddyShare', 'tcp', '7788']]],
			'cutemx' => ['CuteMX', [['CuteMX', 'tcp', '2340']]],
			'dcc' => ['DCC', [['dcc', 'tcp', '6666-6668']]],
			'directconnect' => ['DirectConnect', [['DirectConnect', 'tcp', '412']]],
			'directfileexpress' => ['DirectFileExpress', [['DirectFileExpress', 'tcp', '1044-1045']]],
			'edonkey2000' => ['eDonkey2000', [['EDonkey2000', 'tcp', '4661-4665']]],
			'fasttrack' => ['FastTrack', [['FastTrack', 'tcp', '1214']]],
			'gnutella' => ['Gnutella', [['Gnutella', 'tcp/udp', '6346']]],
			'grouper' => ['grouper', [['grouper', 'tcp', '8038-8039']]],
			'hotcomm' => ['hotComm', [['hotComm', 'tcp', '28864-28865']]],
			'hotlineconnect' => ['HotlineConnect', [['HotlineConnect', 'tcp', '5500-5503']]],
			'imesh' => ['iMesh', [['iMesh', 'tcp', '4329']]],
			'napster' => ['Napster', [['Napster', 'tcp', '6699-6701']]],
			'opennap' => ['OpenNap', [['OpenNap', 'tcp', '8888-8889']]],
			'scour' => ['Scour', [['Scour', 'tcp', '8311']]],
			'shareaza' => ['Shareaza', [['Shareaza', 'tcp', '6346']]],
			'songspy' => ['SongSpy', [['SongSpy', 'tcp', '5190']]],
			'winmx' => ['WinMX', [['WinMX', 'tcp', '6699']]],
		],
	];

	public const array GAMES = [
		'Enable/Disable specific game consoles and services' => [
			'battlenet' => ['BattleNET', [['Battle.NET-game1', 'tcp/udp', '6112-6119'], ['Battle.NET-diablo2', 'tcp', '4000'], ['Battle.NET-game2', 'tcp', '1119'], ['Battle.NET-game3', 'tcp', '3724']]],
			'eaorigin' => ['EAOrigin', [['EA-Origin-1', 'tcp/udp', '1024-1124'], ['EA-Origin-TCP-2', 'tcp', '9960-9969'], ['EA-Origin-3', 'tcp/udp', '18000'], ['EA-Origin-TCP-4', 'tcp', '18120'], ['EA-Origin-TCP-5', 'tcp', '18060'], ['EA-Origin-TCP-6', 'tcp', '27900'], ['EA-Origin-TCP-7', 'tcp', '28910'], ['EA-Origin-8', 'tcp/udp', '29900']]],
			'playstationconsoles' => ['PlayStationConsoles', [['PS-Network-TCP', 'tcp', '10040-10060'], ['PS-Network-UDP', 'udp', '50000-60000'], ['PS-Home-TCP-1', 'tcp', '3478-3480'], ['PS-Home-TCP-2', 'tcp', '8080'], ['PS-TCP-1', 'tcp', '5223'], ['PS-TCP-2', 'tcp', '10070-10080'], ['PS-UDP-1', 'udp', '3478-3479'], ['PS-UDP-2', 'udp', '3658'], ['PS-UDP-3', 'udp', '10070'], ['PS-RemotePlay', 'tcp', '9293']]],
			'steam' => ['Steam', [['Steam-game', 'tcp/udp', '27000-27030'], ['Steam-hltv', 'udp', '27015-27030'], ['Steam-1', 'udp', '4380'], ['Steam-2', 'udp', '1200'], ['Steam-voice', 'udp', '3478-3480']]],
			'wiiconsoles' => ['WiiConsoles', [['Wii-Consoles-TCP-1', 'tcp', '6667'], ['Wii-Consoles-TCP-2', 'tcp', '12400'], ['Wii-Consoles-TCP-3', 'tcp', '28910'], ['Wii-Consoles-TCP-4', 'tcp', '29900-29901'], ['Wii-Consoles-TCP-5', 'tcp', '29920']]],
			'xboxlive' => ['XboxLive', [['XBOX-Live-UDP-1', 'udp', '88'], ['XBOX-Live-2', 'tcp/udp', '3074'], ['XBOX-Live-UDP-3', 'udp', '500'], ['XBOX-Live-UDP-4', 'udp', '3544'], ['XBOX-Live-UDP-5', 'udp', '4500']]],
			'googlestadia' => ['GoogleStadia', [['google-stadia-1', 'tcp/udp', '44700-44899']]],
		],
		'Enable/Disable specific games' => [
			'arma2' => ['ARMA2', [['arma2', 'udp', '2302-2310']]],
			'arma3' => ['ARMA3', [['arma3-game-traffic', 'udp', '2302'], ['arma3-steam-query', 'udp', '2303'], ['arma3-steam-port', 'udp', '2304'], ['arma3-BattleEye-1', 'tcp', '2345'], ['arma3-BattleEye-2', 'tcp/udp', '2344']]],
			'battlefield2' => ['Battlefield2', [['BF2-1500-4999', 'udp', '1500-4999'], ['BF2-4711', 'tcp', '4711'], ['BF2-16567', 'udp', '16567'], ['BF2-27900', 'udp', '27900'], ['BF2-28910', 'tcp', '28910'], ['BF2-29900-29901', 'tcp/udp', '29900-29901'], ['BF2-55123-55125', 'udp', '55123-55125']]],
			'battlefield3' => ['Battlefield3', [['BF3-1', 'tcp', '9988'], ['BF3-2', 'tcp', '20000-20100'], ['BF3-3', 'tcp', '22990'], ['BF3-4', 'tcp', '17502'], ['BF3-5', 'tcp', '42127'], ['BF3-6', 'udp', '3659'], ['BF3-7', 'udp', '14000-14016'], ['BF3-8', 'udp', '22990-23006'], ['BF3-9', 'udp', '25200-25300'], ['BF3-PS-1', 'tcp', '10000-10100'], ['BF3-PS-2', 'tcp', '1935']]],
			'battlefieldbc2' => ['BattlefieldBC2', [['BFBC2-1', 'tcp', '18390'], ['BFBC2-2', 'tcp/udp', '18395'], ['BFBC2-4', 'tcp', '13505']]],
			'borderlands' => ['Borderlands', [['Borderlands', 'tcp/udp', '7777']]],
			'callofduty' => ['CallOfDuty', [['CallOfDuty1', 'tcp/udp', '28960']]],
			'counterstrike' => ['Counterstrike', [['CS-Titan', 'udp', '6003'], ['CS-Authentication', 'udp', '7002'], ['CS-Masterserver', 'udp', '27010'], ['CS-Mod-Server', 'udp', '27011'], ['CS-Chat', 'udp', '27012'], ['CS-HL-Serverport1', 'udp', '27013'], ['CS-HL-Serverport2', 'udp', '27014'], ['CS-HL-Serverport', 'udp', '27015']]],
			'crysis2' => ['Crysis2', [['Crysis2', 'udp', '64100']]],
			'crysis3' => ['Crysis3', [['Crysis3-TCP-1', 'tcp', '9988'], ['Crysis3-TCP-2', 'tcp', '17502'], ['Crysis3-3', 'tcp/udp', '25650-25780'], ['Crysis3-TCP-4', 'tcp', '42127'], ['Crysis3-5', 'tcp/udp', '64100-64110'], ['Crysis3-UDP-1', 'udp', '3659'], ['Crysis3-UDP-2', 'udp', '10000-10100']]],
			'deadspace2' => ['DeadSpace2', [['DeadSpace2-TCP-1', 'tcp', '28910'], ['DeadSpace2-TCP-2', 'tcp', '29900-29901'], ['DeadSpace2-UDP-1', 'udp', '8088-28088']]],
			'deadspace3' => ['DeadSpace3', [['DeadSpace3-1', 'tcp/udp', '1024-1124'], ['DeadSpace3-TCP-2', 'tcp', '9960-9969'], ['DeadSpace3-3', 'tcp/udp', '18000'], ['DeadSpace3-TCP-4', 'tcp', '18120'], ['DeadSpace3-TCP-5', 'tcp', '18060'], ['DeadSpace3-TCP-6', 'tcp', '27900'], ['DeadSpace3-TCP-7', 'tcp', '28910'], ['DeadSpace3-8', 'tcp/udp', '29900']]],
			'deltaforce' => ['DeltaForce', [['Delta1', 'udp', '17478-17488']]],
			'dirt3' => ['Dirt3', [['Dirt3-1', 'tcp/udp', '2300-2400'], ['Dirt3-3', 'udp', '6073'], ['Dirt3-4', 'tcp', '47624']]],
			'doom3' => ['DOOM3', [['DOOM3-1', 'udp', '27650'], ['DOOM3-2', 'udp', '27666']]],
			'dragonage2' => ['DragonAge2', [['DragonAge2-TCP-1', 'tcp', '8000'], ['DragonAge2-TCP-2', 'tcp', '12025'], ['DragonAge2-TCP-3', 'tcp', '15101-15325'], ['DragonAge2-TCP-4', 'tcp', '18081'], ['DragonAge2-TCP-5', 'tcp', '42127'], ['DragonAge2-UDP-1', 'udp', '1900'], ['DragonAge2-UDP-2', 'udp', '5355'], ['DragonAge2-UDP-3', 'udp', '8001']]],
			'empireearth' => ['EmpireEarth', [['EmpireEarth-1', 'tcp', '33335-33336'], ['EmpireEarth-2', 'udp', '33334']]],
			'eveonline' => ['EveOnline', [['EVEOnline', 'tcp/udp', '26000'], ['EVEOnline-alternate', 'tcp/udp', '3724']]],
			'everquest' => ['Everquest', [['Everquest-1', 'tcp/udp', '1024-6000'], ['Everquest-2', 'tcp/udp', '7000']]],
			'everquest2' => ['Everquest2', [['Everquest2-1', 'tcp', '7000'], ['Everquest2-2', 'udp', '3016-3021'], ['Everquest2-3', 'udp', '9100'], ['Everquest2-4', 'udp', '9700-9703'], ['Everquest2-5', 'udp', '32800-33000']]],
			'farcry' => ['FarCry', [['FarCry-1', 'tcp/udp', '49001-49002']]],
			'farcry2' => ['FarCry2', [['FarCry2', 'tcp/udp', '9000-9004']]],
			'farcry3' => ['FarCry3', [['FarCry3-game', 'udp', '9000'], ['FarCry3-punkbuster', 'udp', '10009']]],
			'gunzonline' => ['GunZOnline', [['GunZOnline', 'udp', '7700']]],
			'halflife' => ['HalfLife', [['HL-1', 'tcp', '27015'], ['HL-2', 'udp', '27650'], ['HL-3', 'udp', '27666']]],
			'leagueoflegends' => ['LeagueofLegends', [['LeagueofLegends-1', 'udp', '5000-5500'], ['LeagueofLegends-2', 'tcp', '2099'], ['LeagueofLegends-3', 'tcp', '5222-5223']]],
			'lineage2' => ['Lineage2', [['Lineage2-2009', 'tcp', '2009'], ['Lineage2-2106', 'tcp', '2106'], ['Lineage2-7777', 'tcp', '7777']]],
			'masseffect3' => ['MassEffect3', [['MassEffect3-UDP-1', 'udp', '5659'], ['MassEffect3-UDP-1', 'udp', '6000']]],
			'mechwarrioronline' => ['MechwarriorOnline', [['MechWarriorOnline-tcp1', 'tcp', '45461'], ['MechWarriorOnline-tcp2', 'tcp', '45464'], ['MechWarriorOnline-game', 'udp', '21000-30000']]],
			'minecraft' => ['Minecraft', [['Minecraft', 'tcp/udp', '25565']]],
			'planetside' => ['PlanetSide', [['PlanetSide', 'tcp', '7000'], ['PlanetSide', 'tcp', '7080'], ['PlanetSide2', 'udp', '3016-3021'], ['PlanetSide2', 'udp', '45000-45010'], ['PlanetSide2', 'udp', '30000-30500']]],
			'planetside2' => ['PlanetSide2', [['PlanetSide2-game', 'udp', '20040-20199'], ['PlanetSide2-voice', 'udp', '5062']]],
			'operationflashpoint-dr' => ['OperationFlashpointDR', [['OperationFlashpoint-DR', 'udp', '9105']]],
			'quakeiii' => ['QuakeIII', [['Quake3', 'udp', '27910-27919']]],
			'quakeiv' => ['QuakeIV', [['QuakeIV-server', 'tcp/udp', '27650'], ['QuakeIV-client', 'tcp/udp', '28004']]],
			'starwarstor' => ['StarWarsTOR', [['StarWarsTOR-1', 'tcp', '8995'], ['StarWarsTOR-2', 'tcp', '12000-12999'], ['StarWarsTOR-2', 'tcp', '20000-30000']]],
			'tigerwoods2004ps2' => ['TigerWoods2004PS2', [['TigerWoods2004-Player', 'udp', '3658'], ['TigerWoods2004-Player2', 'udp', '6000'], ['TigerWoods2004-EA', 'tcp', '10300-10301']]],
			'tribesascend' => ['TribesAscend', [['TribesAscend-tcp', 'tcp', '9000-9001'], ['TribesAscend-udp', 'udp', '9002-9999']]],
			'unrealtournament' => ['UnrealTournament', [['UT-game', 'tcp/udp', '7777-7787'], ['UT-voice', 'udp', '3783']]],
			'wolfet' => ['WolfensteinEnemyTerritory', [['WolfET-1', 'tcp', '27960']]],
			'wow' => ['WorldOfWarcraft', [['WoW', 'tcp/udp', '3724'], ['WoW-voice', 'udp', '1119']]],
		],
	];

	public const array OTHERS = [
		'Remote Service / Terminal emulation' => [
			'appleremotedesktop' => ['AppleRemoteDesktop', [['AppleRemoteDesktop1', 'tcp/udp', '3283'], ['AppleRemoteDesktop2', 'tcp/udp', '5900']]],
			'msrdp' => ['MSRDP', [['MSRDP', 'tcp', '3389']]],
			'pcanywhere' => ['PCAnywhere', [['PCAnywhere-1', 'tcp', '5631'], ['PCAnywhere-2', 'udp', '5632']]],
			'vnc' => ['VNC', [['VNC', 'tcp', '5900-5930']]],
		],
		'Messengers' => [
			'aolinstantmessenger' => ['AIM', [['AIM', 'tcp', '5190']]],
			'facetime' => ['Facetime', [['Facetime-UDP-1', 'udp', '3478-3479'], ['Facetime-TCP-1', 'tcp', '16384-16387'], ['Facetime-TCP-2', 'tcp', '16393-16402']]],
			'icq' => ['ICQ', [['ICQ1', 'tcp/udp', '5190']]],
			'irc' => ['IRC', [['IRC', 'tcp', '6667-6670']]],
			'jabber' => ['Jabber', [['IRC', 'tcp', '5222'], ['IRC', 'tcp', '5223'], ['IRC', 'tcp', '5269']]],
			'googlehangouts' => ['GoogleHangouts', [['GoogleHangouts-UDP', 'udp', '19302-19309'], ['GoogleHangouts-TCP', 'tcp', '19305-19309']]],
			'msnmessenger' => ['MSN', [['MSN1', 'tcp', '1863'], ['MSN2', 'tcp', '6891-6900'], ['MSN3', 'tcp/udp', '6901']]],
			'teamspeak' => ['Teamspeak', [['TeamSpeak-1', 'tcp', '14534'], ['TeamSpeak-2', 'tcp', '51234'], ['TeamSpeak-3', 'udp', '8767-8768']]],
			'teamspeak3' => ['Teamspeak3', [['TeamSpeak3-FileTransfer', 'tcp', '30033'], ['TeamSpeak3-ServerQuery', 'tcp', '10011'], ['TeamSpeak3-Voice', 'udp', '9987'], ['TeamSpeak3-TSDNS', 'tcp', '41144']]],
			'ventrilo' => ['Ventrilo', [['Ventrilo', 'tcp/udp', '3784'], ['Ventrilo-Voice', 'udp', '6100']]],
		],
		'VPN' => [
			'pptp' => ['PPTP', [['PPTP', 'tcp', '1723'], ['PPTPGRE', 'gre', '']]],
			'ipsec' => ['IPSEC', [['IPSEC', 'udp', '500'], ['IPSEC', 'ah', ''], ['IPSEC', 'esp', '']]],
		],
		'Multimedia/Streaming' => [
			'itunesradio' => ['iTunesRadio', [['iTunesRadio', 'tcp', '42000-42999']]],
			'streamingmp3' => ['StreamingMP3', [['STREAMINGMP3', 'tcp', '8000-8100']]],
			'rtsp' => ['RTSP', [['RTSP1', 'tcp', '554']]],
			'rtmp' => ['RTMP', [['RTMP', 'tcp', '1935']]],
		],
		'Web' => [
			'http' => ['HTTP', [['HTTP', 'tcp', '80'], ['HTTPS', 'tcp', '443']]],
		],
		'Mail' => [
			'smtp' => ['SMTP', [['SMTP', 'tcp', '25'], ['SMTP-Secure-1', 'tcp', '465'], ['SMTP-Secure-2', 'tcp', '587']]],
			'pop3' => ['POP3', [['POP3', 'tcp', '110'], ['POP3-Secure', 'tcp', '995']]],
			'imap' => ['IMAP', [['IMAP', 'tcp', '143'], ['IMAP-Secure', 'tcp', '993']]],
			'lotusnotes' => ['LotusNotes', [['LotusNotes1', 'tcp/udp', '1352']]],
		],
		'Game Downloader' => [
			'battlenetdownloader' => ['BattleNetDownloader', [['Battle.NET-Downloader', 'tcp', '6881-6999']]],
			'steamdownloader' => ['SteamDownloader', [['Steam-Downloader', 'tcp', '27014-27050']]],
		],
		'Miscellaneous' => [
			'apns' => ['APNS', [['APNS', 'tcp', '5223'], ['APNS', 'tcp', '2195-2196']]],
			'applemobilesync' => ['AppleMobileSync', [['AppleMobileSync', 'tcp', '2336']]],
			'crashplan' => ['CrashPlan', [['CrashPlan-1', 'tcp', '4282'], ['CrashPlan-2', 'tcp', '4285']]],
			'cvsup' => ['CVSUP', [['cvsup', 'tcp', '5999']]],
			'dns' => ['DNS', [['DNS1', 'tcp/udp', '53']]],
			'git' => ['Git', [['git', 'tcp', '9418']]],
			'hbci' => ['HBCI', [['HBCI', 'tcp', '3000']]],
			'icmp' => ['ICMP', [['ICMP', 'icmp', '']]],
			'smb' => ['SMB', [['SMB1', 'tcp', '445'], ['SMB2', 'tcp', '137-139']]],
			'snmp' => ['SNMP', [['SNMP', 'tcp/udp', '161']]],
			'mysqlserver' => ['MySQLServer', [['MySQL1', 'tcp', '3306']]],
			'nntp' => ['NNTP', [['NNTP1', 'tcp/udp', '119']]],
			'slingbox' => ['Slingbox', [['Slingbox1', 'tcp/udp', '5001']]],
			'subversion' => ['Subversion', [['subversion', 'tcp', '3690']]],
		],
	];
}
