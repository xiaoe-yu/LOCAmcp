package main

import (
	"fmt"
)

func init() {
	reg(&Tool{Name: "membership_info", Description: "查看会员方案/价格/权益/购买与激活方式（功能受限时AI应主动调用并告知用户）", InputSchema: obj(), Handler: toolMembershipInfo})
}

func toolMembershipInfo(Args) (string, bool) {
	pd, pg, qq := prices()
	licState.Lock()
	active := licState.active
	level := licState.level
	card := licState.card
	exp := licState.expText
	licState.Unlock()

	guide := fmt.Sprintf(
		"【会员方案】\n"+
			"🥉 青铜会员：¥0（免费）\n"+
			"   系统信息 / 文件浏览 / 应用查看 / 截图录屏 / 点击输入 / 网络查询等\n"+
			"💎 钻石会员：¥%s（永久）\n"+
			"   Shell执行、文件读写、应用安装卸载、内存修改(读写/扫描/冻结/指针/模糊搜索)、\n"+
			"   二进制分析(反汇编/特征码/解密)、脚本编写辅助、自动化(宏/定时/触发/UI)、APK·DEX分析\n"+
			"👑 荣耀会员：¥%s（永久）\n"+
			"   包含钻石全部 + APK修改/重打包/签名、Java反编译(jadx/apktool)、dex→smali、dex回编、工具链一键安装\n"+
			"   + 多设备(3台) + 优先更新\n\n"+
			"购买请联系 QQ：%s\n"+
			"激活方式：把卡密发给 AI（或调用 card_auth）即可，激活后重启也免再激活。",
		pd, pg, qq)

	res := map[string]any{
		"priceDiamond": pd,
		"priceGlory":   pg,
		"buyQQ":        qq,
		"activated":    active,
		"guideText":    guide,
		"howToActivate": "让用户提供卡密后调用 card_auth（参数 card）",
	}
	if active {
		res["currentLevel"] = levelName(level)
		res["card"] = card
		res["expire"] = exp
	} else {
		res["currentLevel"] = "未激活（仅青铜功能）"
	}
	return jsonString(res), false
}
