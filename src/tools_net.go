package main

import "strings"

func toolNetworkInfo(Args) (string, bool) {
	ifaces := runShell("ip -o addr show 2>/dev/null || ifconfig 2>/dev/null", 15)
	routes := runShell("ip route 2>/dev/null", 10)
	meta := runShell("dumpsys connectivity 2>/dev/null | grep -E 'Active default network|NetworkAgentInfo' | head -5", 15)
	return jsonString(map[string]any{
		"interfaces": splitLines(ifaces.Stdout),
		"routes":     splitLines(routes.Stdout),
		"active":     splitLines(meta.Stdout),
	}), false
}

func toolPing(args Args) (string, bool) {
	host := argString(args, "host")
	count := argInt(args, "count", 3)
	if host == "" {
		return jsonString(map[string]any{"error": "缺少 host"}), true
	}
	res := runShell("ping -c "+itoa(count)+" -W 3 "+shq(host)+" 2>&1", 40)
	return jsonString(map[string]any{
		"host":  host,
		"count": count,
		"reachable": res.ExitCode == 0,
		"output": strings.TrimSpace(res.Stdout + res.Stderr),
	}), false
}
