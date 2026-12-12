package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type entryInfo struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
	Mode    string `json:"mode"`
	IsDir   bool   `json:"isDir"`
	ModTime string `json:"modTime"`
}

func statInfo(p string) (entryInfo, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return entryInfo{}, err
	}
	e := entryInfo{
		Name:    fi.Name(),
		Path:    p,
		Size:    fi.Size(),
		Mode:    fi.Mode().String(),
		IsDir:   fi.IsDir(),
		ModTime: fi.ModTime().Format("2006-01-02T15:04:05Z07:00"),
	}
	return e, nil
}

func toolFSList(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	out := make([]entryInfo, 0, len(entries))
	for _, de := range entries {
		fp := filepath.Join(p, de.Name())
		fi, err := de.Info()
		if err != nil {
			continue
		}
		out = append(out, entryInfo{
			Name:    de.Name(),
			Path:    fp,
			Size:    fi.Size(),
			Mode:    fi.Mode().String(),
			IsDir:   de.IsDir(),
			ModTime: fi.ModTime().Format("2006-01-02T15:04:05Z07:00"),
		})
	}
	return jsonString(map[string]any{"path": p, "count": len(out), "entries": out}), false
}

func toolFSStat(args Args) (string, bool) {
	p := argString(args, "path")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	e, err := statInfo(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(e), false
}

func toolFSRead(args Args) (string, bool) {
	p := argString(args, "path")
	enc := strings.ToLower(argString(args, "encoding"))
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	if enc == "" {
		enc = "text"
	}
	limit := argInt(args, "length", 0)
	offset := argInt(args, "offset", 0) // ★ 2026-09-30 新增：分段读（被截断的落盘结果也能接着读 ✓）
	f, err := os.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	if offset > 0 {
		if _, serr := f.Seek(int64(offset), io.SeekStart); serr != nil {
			return jsonString(map[string]any{"error": serr.Error()}), true
		}
	}
	var data []byte
	if limit > 0 {
		data = make([]byte, limit)
		n, rerr := io.ReadFull(f, data)
		data = data[:n]
		if rerr != nil && rerr != io.ErrUnexpectedEOF && rerr != io.EOF {
			return jsonString(map[string]any{"error": rerr.Error()}), true
		}
	} else {
		data, err = io.ReadAll(f)
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
	}
	// ★ 2026-10-24：分段读要把"没读完"说清楚
	//   （用户反馈：encoding=base64 读大图时静默截断 ✗ 看起来像读全了 ✓）
	fsize := int64(0)
	if fi, serr := f.Stat(); serr == nil {
		fsize = fi.Size()
	}
	read := int64(offset) + int64(len(data))
	// ★ 2026-10-24 P2 修复（用户实测：fs_read(offset=999999) 返回空内容且不报错 ✗
	//   越界应该明确报错，而不是静默给空 ✓）
	if fsize > 0 && int64(offset) >= fsize && len(data) == 0 {
		return jsonString(map[string]any{
			"error":    "offset 超出文件长度（文件共 " + strconv.FormatInt(fsize, 10) + " 字节，offset=" + strconv.Itoa(offset) + "）",
			"fileSize": fsize,
		}), true
	}
	truncated := fsize > 0 && read < fsize
	var res map[string]any
	if enc == "base64" {
		res = map[string]any{"path": p,
			"size":                    len(data),
			"encoding":                "base64",
			"content": base64.StdEncoding.EncodeToString(data)}
	} else {
		res = map[string]any{"path": p,
			"size":                    len(data),
			"encoding":                "utf-8",
			"content": string(data)}
	}
	res["fileSize"] = fsize
	res["truncated"] = truncated
	if truncated {
		res["nextOffset"] = read
		res["note"] = "★ 没读完：本次只返回了 " + strconv.FormatInt(int64(len(data)), 10) +
			" 字节（文件共 " + strconv.FormatInt(fsize, 10) + " 字节）。" +
			"接着读请传 offset=" + strconv.FormatInt(read, 10) + "，或调大 length"
	}
	return jsonString(res), false
}

func toolFSWrite(args Args) (string, bool) {
	p := argString(args, "path")
	content := argString(args, "content")
	enc := strings.ToLower(argString(args, "encoding"))
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	data := []byte(content)
	if enc == "base64" {
		d, err := base64.StdEncoding.DecodeString(content)
		if err != nil {
			return jsonString(map[string]any{"error": "base64 解码失败: " + err.Error()}), true
		}
		data = d
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "path": p, "bytes": len(data)}), false
}

func toolFSAppend(args Args) (string, bool) {
	p := argString(args, "path")
	content := argString(args, "content")
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	n, err := f.WriteString(content)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "path": p, "bytes": n}), false
}

func toolFSManage(args Args) (string, bool) {
	action := argString(args, "action")
	src := argString(args, "source")
	dst := argString(args, "target")
	rec := argBool(args, "recursive", false)
	modeStr := argString(args, "mode")

	switch action {
	case "mkdir":
		if dst == "" {
			return jsonString(map[string]any{"error": "mkdir 需要 target"}), true
		}
		if rec {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return jsonString(map[string]any{"error": err.Error()}), true
			}
		} else if err := os.Mkdir(dst, 0o755); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{"ok": true, "created": dst}), false
	case "copy":
		if src == "" || dst == "" {
			return jsonString(map[string]any{"error": "copy 需要 source 与 target"}), true
		}
		if err := copyPath(src, dst, rec); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{"ok": true, "from": src, "to": dst}), false
	case "move":
		if src == "" || dst == "" {
			return jsonString(map[string]any{"error": "move 需要 source 与 target"}), true
		}
		if err := os.Rename(src, dst); err != nil {
			// cross-device fallback
			if err2 := copyPath(src, dst, rec); err2 == nil {
				os.RemoveAll(src)
				return jsonString(map[string]any{"ok": true, "from": src, "to": dst, "fallback": true}), false
			}
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{"ok": true, "from": src, "to": dst}), false
	case "remove":
		// ★ 2026-10-24：remove 的路径语义上应该是 target ✗ 但实际只认 source ✓
		//   用户实测：传 target 报「remove 需要 source」✓ 现在两者都认 ✓
		if src == "" && dst != "" {
			src = dst
		}
		if src == "" {
			return jsonString(map[string]any{"error": "remove 需要 source"}), true
		}
		var err error
		if rec {
			err = os.RemoveAll(src)
		} else {
			err = os.Remove(src)
		}
		if err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{"ok": true, "removed": src}), false
	case "chmod":
		if src == "" || modeStr == "" {
			return jsonString(map[string]any{"error": "chmod 需要 source 与 mode"}), true
		}
		var mode os.FileMode
		if _, err := fmt.Sscanf(modeStr, "%o", &mode); err != nil {
			return jsonString(map[string]any{"error": "mode 格式错误: " + modeStr}), true
		}
		if err := os.Chmod(src, mode); err != nil {
			return jsonString(map[string]any{"error": err.Error()}), true
		}
		return jsonString(map[string]any{"ok": true, "chmod": src, "mode": modeStr}), false
	default:
		return jsonString(map[string]any{"error": "未知 action: " + action}), true
	}
}

func copyPath(src, dst string, recursive bool) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		if !recursive {
			return fmt.Errorf("%s", "目标是目录，需要 recursive=true")
		}
		return filepath.Walk(src, func(p string, info fs.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(src, p)
			dest := filepath.Join(dst, rel)
			if info.IsDir() {
				return os.MkdirAll(dest, info.Mode().Perm())
			}
			return copyOne(p, dest, info.Mode().Perm())
		})
	}
	return copyOne(src, dst, fi.Mode().Perm())
}

func copyOne(src, dst string, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func toolFSSearch(args Args) (string, bool) {
	root := argString(args, "root")
	pattern := argString(args, "pattern")
	text := argString(args, "text")
	limit := argInt(args, "limit", 200)
	if root == "" {
		return jsonString(map[string]any{"error": "缺少 root"}), true
	}
	found := []entryInfo{}
	fileCount := 0
	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			// skip deep system dirs for speed
			if p != root && (strings.HasPrefix(d.Name(), ".")) {
				return fs.SkipDir
			}
			return nil
		}
		fileCount++
		if len(found) >= limit {
			return fs.SkipAll
		}
		match := true
		if pattern != "" && !strings.Contains(d.Name(), pattern) {
			match = false
		}
		if match && text != "" {
			data, err := os.ReadFile(p)
			if err != nil || !strings.Contains(string(data), text) {
				match = false
			}
		}
		if match {
			fi, _ := d.Info()
			found = append(found, entryInfo{
				Name: d.Name(), Path: p, Size: fi.Size(),
				Mode: fi.Mode().String(), IsDir: false,
				ModTime: fi.ModTime().Format("2006-01-02T15:04:05Z07:00"),
			})
		}
		return nil
	})
	if walkErr != nil && walkErr != fs.SkipAll {
		return jsonString(map[string]any{"error": walkErr.Error(), "found": found}), len(found) == 0
	}
	return jsonString(map[string]any{"root": root, "found": len(found), "filesScanned": fileCount, "results": found}), false
}

func toolFSHash(args Args) (string, bool) {
	p := argString(args, "path")
	algo := strings.ToLower(argString(args, "algorithm"))
	if algo == "" {
		algo = "sha256"
	}
	if p == "" {
		return jsonString(map[string]any{"error": "缺少 path"}), true
	}
	f, err := os.Open(p)
	if err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	defer f.Close()
	var sum []byte
	switch algo {
	case "md5":
		h := md5.New()
		io.Copy(h, f)
		sum = h.Sum(nil)
	case "sha1":
		h := sha1.New()
		io.Copy(h, f)
		sum = h.Sum(nil)
	case "sha256":
		h := sha256.New()
		io.Copy(h, f)
		sum = h.Sum(nil)
	default:
		return jsonString(map[string]any{"error": "algorithm 必须为 md5|sha1|sha256"}), true
	}
	return jsonString(map[string]any{"path": p, "algorithm": algo, "hash": hex.EncodeToString(sum)}), false
}
