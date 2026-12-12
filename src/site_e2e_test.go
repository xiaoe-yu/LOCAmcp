package main

// site_e2e_test.go —— 服务器发布链路端到端测试（2026-09-30）
// 用它做真实回归：登记 → 体检 → 裸机初始化 → 发布 → 状态
// 跑法：go test -run TestSiteE2E -v
// 注意：测试完会把本地台账 sites.json 删掉 ✓（不污染正式配置）
import (
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

// ★ 混合 const 里的字符串【必须搬出来】✗
//   deob() 不是常量表达式 ✗ 留在 const 里就没法加密 ✓
var (
	testHost = "206.187.211.56"
	testKey  = "/data/adb/locamcp-mcp/ssh/id_ed25519"
	testDir  = "/opt/locamcp-test-site"
)

const (
	testPort = 8080
)

func TestSiteE2E(t *testing.T) {
	defer os.Remove(siteStorePath) // 清掉测试台账 ✓

	// ① 登记（密钥方式；测试目标用模块自己的服务器 ✓ 只碰 /opt/locamcp-test-site 与 8080 端口）
	out, isErr := toolSiteAdd(Args{
		"name": "testsrv", "host": testHost, "user": "root", "port": 22,
		"keyPath": testKey, "remoteDir": testDir, "webPort": testPort,
	})
	t.Logf("① site_add  isErr=%v\n%s", isErr, out)
	if isErr {
		t.Fatal("site_add 失败 ✗")
	}

	// ② 体检
	out, isErr = toolSiteTest(Args{"name": "testsrv"})
	t.Logf("② site_test isErr=%v\n%s", isErr, out)

	// ③ 裸机一键初始化（端口 8080 ✓ 不动 80，生产站点不受影响）
	out, isErr = toolSiteInit(Args{"name": "testsrv", "port": testPort})
	t.Logf("③ site_init isErr=%v\n%s", isErr, out)
	if isErr {
		t.Fatal("site_init 失败 ✗")
	}

	// ④ 发布（本地测试站点）
	out, isErr = toolWebDeploy(Args{"name": "testsrv", "dir": "/data/local/tmp/testsite", "keep": 3})
	t.Logf("④ web_deploy isErr=%v\n%s", isErr, out)
	if isErr {
		t.Fatal("web_deploy 失败 ✗")
	}

	// ⑤ 真访问一次（从手机侧 ✓）
	code, size, err := siteHTTPGet(fmt.Sprintf("http://%s:%d/", testHost, testPort), 15*time.Second)
	t.Logf("⑤ 真访问 HTTP=%d 字节=%d err=%v", code, size, err)
	if code != 200 || size == 0 {
		t.Fatalf("发布后访问不通 ✗ HTTP=%d", code)
	}

	// ⑥ 状态
	out, isErr = toolSiteStatus(Args{"name": "testsrv"})
	t.Logf("⑥ site_status isErr=%v\n%s", isErr, out)

	// ⑦ 本地预览（web_serve）+ 本机访问验证
	out, isErr = toolWebServe(Args{"dir": "/data/local/tmp/testsite", "port": 8791})
	t.Logf("⑦ web_serve isErr=%v\n%s", isErr, out)
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Get("http://127.0.0.1:8791/")
	if err == nil {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		resp.Body.Close()
		t.Logf("⑦ 本地预览 HTTP=%d 前 80 字节=%.80s", resp.StatusCode, string(b))
	} else {
		t.Logf("⑦ 本地预览访问失败：%v", err)
	}
	out, _ = toolWebServeStop(Args{"port": 8791})
	t.Logf("⑦ web_serve_stop\n%s", out)
	// ⑧ 清理台账
	out, _ = toolSiteDel(Args{"name": "testsrv"})
	t.Logf("⑧ site_del\n%s", out)
}
