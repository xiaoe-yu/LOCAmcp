package main

import "testing"

func realFmt(card string) string { return "【钻石卡密】" + card + "【钻石卡密】" }

func TestSplitBind(t *testing.T) {
	cases := []struct{ in, card, dev string }{
		{"ABCD1234", "ABCD1234", ""},
		{"ABCD1234@A3K9-2F7Q", "ABCD1234", "A3K9-2F7Q"},
		{"ABCD1234 @ a3k92f7q", "ABCD1234", "a3k92f7q"},
	}
	for _, c := range cases {
		card, dev := splitBind(c.in)
		if card != c.card || dev != c.dev {
			t.Errorf("splitBind(%q) = %q,%q 想要 %q,%q", c.in, card, dev, c.card, c.dev)
		}
	}
}

func TestNormalizePretty(t *testing.T) {
	if got := normalizeDevice("a3k9-2f7q"); got != "A3K92F7Q" {
		t.Errorf("normalizeDevice = %q", got)
	}
	if got := prettyDev("A3K92F7Q"); got != "A3K9-2F7Q" {
		t.Errorf("prettyDev = %q", got)
	}
}

// 按作者真实格式（每个卡密用标记包起来）验证
func TestParseLicenseDevicesRealFormat(t *testing.T) {
	text := "【脚本开关】开【脚本开关】\n" +
		"price_diamond=14.9\n" +
		realFmt("FREE1") + "\n" +
		realFmt("BOUND1@A3K9-2F7Q") + "\n" +
		"【荣耀卡密】BOUND2@zzz-9999【荣耀卡密】\n" +
		"BOUND3@ABCD1234=永久\n" +
		"FREE1=永久\n"
	d := parseLicenseConfig(text)

	if !d.keylist["FREE1"] {
		t.Error("FREE1 应该存在")
	}
	if d.devices["FREE1"] != "" {
		t.Errorf("FREE1 不该绑设备, 实际 %q", d.devices["FREE1"])
	}
	if d.devices["BOUND1"] != "A3K92F7Q" {
		t.Errorf("BOUND1 应绑 A3K92F7Q, 实际 %q", d.devices["BOUND1"])
	}
	if d.devices["BOUND2"] != "ZZZ9999" {
		t.Errorf("BOUND2 应绑 ZZZ9999, 实际 %q", d.devices["BOUND2"])
	}
	if d.devices["BOUND3"] != "ABCD1234" {
		t.Errorf("key=value 形式也应绑设备, 实际 %q", d.devices["BOUND3"])
	}
	if d.levels["BOUND1"] != "diamond" || d.levels["BOUND2"] != "glory" {
		t.Errorf("等级错: BOUND1=%q BOUND2=%q", d.levels["BOUND1"], d.levels["BOUND2"])
	}
	if d.expire["FREE1"] != "永久" {
		t.Errorf("FREE1 到期应为 永久, 实际 %q", d.expire["FREE1"])
	}
	// 回归：完全不绑设备时，devices 必须为空（不影响已卖出的卡）
	d2 := parseLicenseConfig("【钻石卡密】AAA【钻石卡密】\nAAA=永久\n")
	if len(d2.devices) != 0 {
		t.Errorf("不该产生 devices: %v", d2.devices)
	}
	// 回归：带 @ 的卡密，用户只输前半段也能匹配上
	if _, ok := matchCard(d, "BOUND1"); !ok {
		t.Error("用户输入 BOUND1 应能匹配（不该要求输设备码）")
	}
}

// 设备码校验逻辑（等价于 toolCardAuth 里的判断）
func TestDeviceGate(t *testing.T) {
	mine := deviceCode()
	cases := []struct {
		want string
		pass bool
	}{
		{"", true},                     // 不绑设备 → 放行
		{mine, true},                   // 绑的是本机 → 放行
		{prettyDev(mine), true},        // 带横线的写法 → 放行
		{"ZZZZ-9999", false},           // 绑了别的设备 → 拒绝
	}
	for _, c := range cases {
		got := true
		if c.want != "" && normalizeDevice(c.want) != mine {
			got = false
		}
		if got != c.pass {
			t.Errorf("want=%q 期望放行=%v 实际=%v", c.want, c.pass, got)
		}
	}
}

func TestDeviceCodeShape(t *testing.T) {
	c := deviceCode()
	if len(c) != 8 {
		t.Fatalf("设备码应为 8 位, 实际 %q", c)
	}
	for _, r := range c {
		if (!(r >= '2' && r <= '9') && !(r >= 'A' && r <= 'Z')) || r == 'I' || r == 'O' {
			t.Errorf("设备码含易混字符: %q", c)
		}
	}
	if c != deviceCode() {
		t.Error("设备码不稳定")
	}
}

// 回归：同一等级有多张卡时，必须全部生效（作者文本是逐卡分组的）
func TestMultiCardsPerLevel(t *testing.T) {
	text := "【脚本开关】开【脚本开关】\n"
	names := []string{"CARD01", "CARD02", "CARD03", "CARD04", "BOUND05@A3K9-2F7Q"}
	for _, n := range names {
		text += "【钻石卡密】" + n + "【钻石卡密】\n"
	}
	text += "【荣耀卡密】G1【荣耀卡密】\n【荣耀卡密】G2【荣耀卡密】\n"
	d := parseLicenseConfig(text)
	for _, n := range []string{"CARD01", "CARD02", "CARD03", "CARD04", "BOUND05"} {
		if !d.keylist[n] {
			t.Errorf("%s 应该能用（修复前只有第一张能激活）", n)
		}
		if d.levels[n] != "diamond" {
			t.Errorf("%s 等级应为 diamond, 实际 %q", n, d.levels[n])
		}
	}
	if d.devices["BOUND05"] != "A3K92F7Q" {
		t.Errorf("BOUND05 绑定解析失败: %q", d.devices["BOUND05"])
	}
	for _, n := range []string{"G1", "G2"} {
		if d.levels[n] != "glory" {
			t.Errorf("%s 应为 glory, 实际 %q", n, d.levels[n])
		}
	}
}
