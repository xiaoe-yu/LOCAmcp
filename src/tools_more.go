package main

import (
	"fmt"
	"regexp"
	"strings"
)

func init() {
	reg(&Tool{Name: "connectivity_wifi", Description: "查看/开关 WiFi（action: get|on|off）", InputSchema: obj(
		prop("action", "get|on|off", true),
	), Handler: toolWifi})
	reg(&Tool{Name: "connectivity_airplane", Description: "查看/开关飞行模式（action: get|on|off）", InputSchema: obj(
		prop("action", "get|on|off", true),
	), Handler: toolAirplane})
	reg(&Tool{Name: "connectivity_bluetooth", Description: "查看/开关蓝牙（action: get|on|off）", InputSchema: obj(
		prop("action", "get|on|off", true),
	), Handler: toolBluetooth})
	reg(&Tool{Name: "display_brightness", Description: "查看/设置屏幕亮度（set 时 value=0-255，0 恢复自动）", InputSchema: obj(
		prop("action", "get|set", true),
		prop("value", "亮度 0-255", false),
	), Handler: toolBrightness})
	reg(&Tool{Name: "audio_volume", Description: "查看/设置音量（stream: music|ring|alarm|notification|call，默认 music；set 时 value=0-15）", InputSchema: obj(
		prop("action", "get|set", true),
		prop("value", "音量 0-15", false),
		prop("stream", "music|ring|alarm|notification|call", false),
	), Handler: toolVolume})
	reg(&Tool{Name: "app_permission", Description: "查看/授予/撤销应用权限（list|grant|revoke）", InputSchema: obj(
		prop("action", "list|grant|revoke", true),
		prop("package", "包名", true),
		prop("permission", "权限名，如 android.permission.CAMERA", false),
	), Handler: toolAppPermission})
	reg(&Tool{Name: "screen_power", Description: "点亮/熄灭屏幕（action: get|on|off）", InputSchema: obj(
		prop("action", "get|on|off", true),
	), Handler: toolScreenPower})
	reg(&Tool{Name: "power_reboot", Description: "⚠危险 重启设备（mode: normal|recovery|bootloader）", InputSchema: obj(
		prop("mode", "normal|recovery|bootloader", true),
	), Handler: toolReboot})
}

var streamIndex = map[string]int{
	"music": 3, "ring": 2, "alarm": 4, "notification": 5, "call": 0,
}

func toolWifi(args Args) (string, bool) {
	action := argString(args, "action")
	switch action {
	case "on", "enable":
		res := runShell("cmd wifi set-wifi-enabled enabled 2>&1", 20)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "wifi": "on", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "off", "disable":
		res := runShell("cmd wifi set-wifi-enabled disabled 2>&1", 20)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "wifi": "off", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "get", "status", "":
		res := runShell("cmd wifi status 2>&1 | head -1", 20)
		state := strings.TrimSpace(res.Stdout)
		enabled := strings.Contains(state, "Wifi is enabled")
		detail := runShell("cmd wifi status 2>&1 | grep -E 'Wifi is connected' | head -1", 20)
		return jsonString(map[string]any{
			"enabled": enabled,
			"status":  state,
			"ssid":    strings.TrimPrefix(strings.TrimSpace(detail.Stdout), "Wifi is connected to "),
		}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 get|on|off"}), true
}

func toolAirplane(args Args) (string, bool) {
	action := argString(args, "action")
	switch action {
	case "on", "enable":
		res := runShell("cmd connectivity airplane-mode enable 2>&1", 20)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "airplane": "on", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "off", "disable":
		res := runShell("cmd connectivity airplane-mode disable 2>&1", 20)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "airplane": "off", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "get", "":
		res := runShell("cmd connectivity airplane-mode 2>&1", 20)
		return jsonString(map[string]any{"airplane": strings.TrimSpace(res.Stdout)}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 get|on|off"}), true
}

func toolBluetooth(args Args) (string, bool) {
	action := argString(args, "action")
	switch action {
	case "on", "enable":
		res := runShell("cmd bluetooth_manager enable 2>&1", 30)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "bluetooth": "on", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "off", "disable":
		res := runShell("cmd bluetooth_manager disable 2>&1", 30)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "bluetooth": "off", "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "get", "":
		res := runShell("dumpsys bluetooth_manager 2>/dev/null | grep -m1 'enabled: '", 20)
		on := strings.Contains(res.Stdout, "enabled: true")
		return jsonString(map[string]any{"enabled": on, "raw": strings.TrimSpace(res.Stdout)}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 get|on|off"}), true
}

func toolBrightness(args Args) (string, bool) {
	action := argString(args, "action")
	switch action {
	case "get", "":
		mode := strings.TrimSpace(runShell("settings get system screen_brightness_mode", 10).Stdout)
		val := strings.TrimSpace(runShell("settings get system screen_brightness", 10).Stdout)
		return jsonString(map[string]any{
			"brightness": val,
			"auto":       mode == "1",
			"range":      "0-255",
		}), false
	case "set":
		v := argInt(args, "value", -1)
		if v < 0 || v > 255 {
			return jsonString(map[string]any{"error": "value 需为 0-255"}), true
		}
		// 切回手动亮度再设置
		runShell("settings put system screen_brightness_mode 0", 10)
		if v == 0 {
			// 0 表示恢复自动亮度
			runShell("settings put system screen_brightness_mode 1", 10)
			return jsonString(map[string]any{"ok": true, "brightness": "auto"}), false
		}
		res := runShell("settings put system screen_brightness "+itoa(v), 10)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "brightness": v, "auto": false}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 get|set"}), true
}

var volRe = regexp.MustCompile("volume is (\\d+) in range \\[(\\d+)\\.\\.(\\d+)\\]")

func toolVolume(args Args) (string, bool) {
	action := argString(args, "action")
	streamName := argString(args, "stream")
	if streamName == "" {
		streamName = "music"
	}
	idx, ok := streamIndex[streamName]
	if !ok {
		return jsonString(map[string]any{"error": "stream 必须是 music|ring|alarm|notification|call"}), true
	}
	cmdGet := fmt.Sprintf("cmd media_session volume --stream %d --get 2>&1", idx)
	switch action {
	case "get", "":
		res := runShell(cmdGet, 15)
		out := strings.TrimSpace(res.Stdout)
		m := volRe.FindStringSubmatch(out)
		if len(m) == 4 {
			return jsonString(map[string]any{"stream": streamName, "volume": m[1], "min": m[2], "max": m[3]}), false
		}
		return jsonString(map[string]any{"stream": streamName, "raw": out}), false
	case "set":
		v := argInt(args, "value", -1)
		if v < 0 || v > 15 {
			return jsonString(map[string]any{"error": "value 需为 0-15"}), true
		}
		res := runShell(fmt.Sprintf("cmd media_session volume --stream %d --set %d 2>&1", idx, v), 15)
		get := runShell(cmdGet, 15)
		m := volRe.FindStringSubmatch(get.Stdout)
		cur := ""
		if len(m) == 4 {
			cur = m[1]
		}
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "stream": streamName, "set": v, "current": cur}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 get|set"}), true
}

func toolAppPermission(args Args) (string, bool) {
	action := argString(args, "action")
	pkg := argString(args, "package")
	if pkg == "" {
		return jsonString(map[string]any{"error": "缺少 package"}), true
	}
	switch action {
	case "list":
		res := runShell("dumpsys package "+shq(pkg)+" 2>/dev/null | grep -E 'permission|Permission' | head -100", 30)
		return jsonString(map[string]any{"package": pkg, "permissions": splitLines(res.Stdout)}), false
	case "grant":
		perm := argString(args, "permission")
		if perm == "" {
			return jsonString(map[string]any{"error": "grant 需要 permission"}), true
		}
		res := runShell("pm grant "+shq(pkg)+" "+shq(perm)+" 2>&1", 30)
		return jsonString(map[string]any{"package": pkg, "permission": perm, "ok": res.ExitCode == 0, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	case "revoke":
		perm := argString(args, "permission")
		if perm == "" {
			return jsonString(map[string]any{"error": "revoke 需要 permission"}), true
		}
		res := runShell("pm revoke "+shq(pkg)+" "+shq(perm)+" 2>&1", 30)
		return jsonString(map[string]any{"package": pkg, "permission": perm, "ok": res.ExitCode == 0, "output": strings.TrimSpace(res.Stdout + res.Stderr)}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 list|grant|revoke"}), true
}

func toolScreenPower(args Args) (string, bool) {
	action := argString(args, "action")
	switch action {
	case "on":
		res := runShell("input keyevent KEYCODE_WAKEUP 2>&1", 10)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "screen": "on"}), false
	case "off":
		res := runShell("input keyevent KEYCODE_SLEEP 2>&1", 10)
		return jsonString(map[string]any{"ok": res.ExitCode == 0, "screen": "off"}), false
	case "get", "":
		res := runShell("dumpsys power 2>/dev/null | grep -m1 'mWakefulness='", 15)
		w := strings.TrimSpace(res.Stdout)
		return jsonString(map[string]any{"raw": w, "awake": strings.Contains(w, "Awake")}), false
	}
	return jsonString(map[string]any{"error": "action 必须是 get|on|off"}), true
}

func toolReboot(args Args) (string, bool) {
	mode := argString(args, "mode")
	switch mode {
	case "normal", "":
		go runShell("reboot", 30)
		return jsonString(map[string]any{"ok": true, "mode": "normal", "note": "设备即将重启"}), false
	case "recovery":
		go runShell("reboot recovery", 30)
		return jsonString(map[string]any{"ok": true, "mode": "recovery", "note": "设备即将进入 Recovery"}), false
	case "bootloader":
		go runShell("reboot bootloader", 30)
		return jsonString(map[string]any{"ok": true, "mode": "bootloader", "note": "设备即将进入 Bootloader"}), false
	}
	return jsonString(map[string]any{"error": "mode 必须是 normal|recovery|bootloader"}), true
}
