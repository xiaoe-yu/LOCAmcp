package main

import (
	"context"
	"net"
	"net/http"
	"time"
)

// 有些设备（尤其开了 Clash / VPN 的）系统 DNS 会被改成 ::1（本机）或 172.19.0.2，
// 但模块是 root 进程、不在 VPN 内，本机 53 端口又没有 DNS 服务在监听，
// 于是域名解析直接失败：
//     lookup your-domain.example on [::1]:53: read udp ...: connection refused
// 结果就是卡密激活、下载、版本检查全部失败。
//
// 解决：模块自己带一组公共 DNS 去解析，不依赖系统配置；全都不通时再退回系统解析。
var publicDNS = []string{
	"223.5.5.5:53",    // 阿里 DNS（国内快）
	"119.29.29.29:53", // 腾讯 DNS
	"180.76.76.76:53", // 百度 DNS
	"114.114.114.114:53",
	"1.1.1.1:53", // Cloudflare
	"8.8.8.8:53", // Google
}

// newHTTPClient 返回一个不依赖系统 DNS 的 HTTP 客户端
func newHTTPClient(timeout time.Duration) *http.Client {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			var lastErr error
			for _, s := range publicDNS {
				d := net.Dialer{Timeout: 4 * time.Second}
				c, err := d.DialContext(ctx, "udp", s)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			// 公共 DNS 都不通 → 退回系统解析（某些网络只能用它）
			d2 := net.Dialer{Timeout: 5 * time.Second}
			c, err := d2.DialContext(ctx, network, address)
			if err == nil {
				return c, nil
			}
			lastErr = err
			return nil, lastErr
		},
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 12 * time.Second,
		DialContext: (&net.Dialer{
			Timeout:   12 * time.Second,
			KeepAlive: 20 * time.Second,
			Resolver:  resolver,
		}).DialContext,
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}
