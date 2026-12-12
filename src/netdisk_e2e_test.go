package main

// netdisk_e2e_test.go —— 网盘（web_put）端到端测试（2026-09-30）
// 跑法：go test -run TestNetdiskE2E -v
// 用的是你自己的真卡 locanb666（测试完可以留着站点，也可以删）
import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestNetdiskE2E(t *testing.T) {
	licState.Lock()
	licState.active = true
	licState.card = "locanb666"
	licState.level = "glory"
	licState.Unlock()

	// ① 上传
	out, isErr := toolWebPut(Args{"dir": "/data/local/tmp/testsite"})
	t.Logf("① web_put isErr=%v\n%s", isErr, out)
	if isErr {
		t.Fatalf("web_put 失败 ✗")
	}
	short := fpHash("locanb666")[:10] // ★ 用同一个稳定码算法（服务端已改成按卡库 fp 算 ✓）
	url := "https://your-domain.example/u/" + short + "/"

	// ② 真访问（走公网域名 ✓）
	cli := &http.Client{Timeout: 15 * time.Second}
	resp, err := cli.Get(url)
	if err != nil {
		t.Fatalf("访问失败 ✗ %v", err)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 400))
	resp.Body.Close()
	t.Logf("② 访问 %s → HTTP=%d 字节=%d\n%s", url, resp.StatusCode, len(b), string(b[:minInt(200, len(b))]))
	if resp.StatusCode != 200 || !strings.Contains(string(b), "<html") {
		t.Fatalf("网盘站点没起来 ✗ HTTP=%d", resp.StatusCode)
	}

	// ③ 用量
	out, isErr = toolWebPutInfo(Args{})
	t.Logf("③ web_put_info isErr=%v\n%s", isErr, out)
}
