#!/bin/sh
logger -t r3g-diag "safe.reset triggered: stopping capture and restoring default 2.4G R3G-Diag AP"
/usr/sbin/r3g-capd -q '{"cmd":"capture.stop"}' >/dev/null 2>&1 || true

uci -q batch <<EOU
set r3g_diag.main.topology='5g_mon'
set r3g_diag.main.mgmt_radio='radio0'
set r3g_diag.main.mon_radio='radio1'
set r3g_diag.main.default_channel='36'
set r3g_diag.main.ap_enabled='1'
commit r3g_diag

set wireless.radio0.disabled='0'
set wireless.radio0.channel='6'
set wireless.radio0.htmode='HT20'
set wireless.default_radio0.disabled='0'
set wireless.default_radio0.mode='ap'
set wireless.default_radio0.network='lan'
set wireless.default_radio0.ssid='R3G-Diag'
set wireless.default_radio0.encryption='psk2+ccmp'
set wireless.default_radio0.key='R3GDiag2026'
delete wireless.default_radio0.ifname

set wireless.radio1.disabled='0'
set wireless.radio1.channel='36'
set wireless.radio1.htmode='VHT20'
set wireless.default_radio1.disabled='0'
set wireless.default_radio1.mode='monitor'
set wireless.default_radio1.ifname='mon0'
delete wireless.default_radio1.network
delete wireless.default_radio1.ssid
delete wireless.default_radio1.encryption
delete wireless.default_radio1.key
commit wireless
EOU

wifi reload
sleep 2
/etc/init.d/r3g-irq reload
/etc/init.d/r3g-capd restart

# Visual confirmation: fast blue blink 2s then solid blue
if [ -w /sys/class/leds/blue:status/trigger ]; then
	echo none > /sys/class/leds/red:status/trigger 2>/dev/null; echo 0 > /sys/class/leds/red:status/brightness 2>/dev/null
	echo none > /sys/class/leds/yellow:status/trigger 2>/dev/null; echo 0 > /sys/class/leds/yellow:status/brightness 2>/dev/null
	echo timer > /sys/class/leds/blue:status/trigger
	echo 100 > /sys/class/leds/blue:status/delay_on
	echo 100 > /sys/class/leds/blue:status/delay_off
	sleep 2
	echo none > /sys/class/leds/blue:status/trigger
	echo 1 > /sys/class/leds/blue:status/brightness
fi
