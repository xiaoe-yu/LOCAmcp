package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

var autoDir = "/data/adb/locamcp-mcp/auto"

func init() {
	reg(&Tool{Name: "macro_run", Description: "执行动作序列（宏）：步骤 JSON 数组，支持 tap/swipe/wait/key/text/shell", InputSchema: obj(
		prop("steps", "步骤JSON，如 [{\"action\":\"tap\",\"x\":100,\"y\":200},{\"action\":\"wait\",\"ms\":500}]", false),
		prop("name", "或已保存的宏名", false),
		prop("repeat", "重复次数，默认1", false),
		prop("intervalMs", "每轮间隔毫秒", false),
	), Handler: toolMacroRun})
	reg(&Tool{Name: "macro_save", Description: "保存宏到本地", InputSchema: obj(
		prop("name", "宏名", true),
		prop("steps", "步骤JSON数组", true),
	), Handler: toolMacroSave})
	reg(&Tool{Name: "macro_list", Description: "列出已保存的宏", InputSchema: obj(), Handler: toolMacroList})
	reg(&Tool{Name: "tap_repeat", Description: "连点器：在坐标处重复点击", InputSchema: obj(
		prop("x", "X", true), prop("y", "Y", true),
		prop("intervalMs", "间隔毫秒，默认100", false),
		prop("count", "次数，默认10，上限2000", false),
	), Handler: toolTapRepeat})
	reg(&Tool{Name: "schedule_add", Description: "定时任务：定时/周期执行某个工具", InputSchema: obj(
		prop("tool", "要执行的工具名，如 shell_exec", true),
		prop("argsJson", "工具参数JSON", false),
		prop("everySeconds", "周期秒数（与 at 二选一）", false),
		prop("at", "每天定时 HH:MM（与 everySeconds 二选一）", false),
	), Handler: toolScheduleAdd})
	reg(&Tool{Name: "schedule_list", Description: "列出定时任务", InputSchema: obj(), Handler: toolScheduleList})
	reg(&Tool{Name: "schedule_remove", Description: "删除定时任务", InputSchema: obj(prop("id", "任务ID", true)), Handler: toolScheduleRemove})
	reg(&Tool{Name: "trigger_add", Description: "条件触发：内存值满足条件时自动执行工具", InputSchema: obj(
		prop("pid", "进程 PID", true),
		prop("address", "地址(十六进制)", true),
		prop("type", "i32|i64|float", true),
		prop("op", "eq|ne|gt|ge|lt|le", true),
		prop("value", "比较值", true),
		prop("tool", "触发的工具名", true),
		prop("argsJson", "工具参数JSON", false),
		prop("once", "只触发一次", false),
	), Handler: toolTriggerAdd})
	reg(&Tool{Name: "trigger_list", Description: "列出条件触发", InputSchema: obj(), Handler: toolTriggerList})
	reg(&Tool{Name: "trigger_remove", Description: "删除条件触发", InputSchema: obj(prop("id", "ID", true)), Handler: toolTriggerRemove})
}

type macroStep struct {
	Action     string `json:"action"`
	X          int    `json:"x"`
	Y          int    `json:"y"`
	X1         int    `json:"x1"`
	Y1         int    `json:"y1"`
	X2         int    `json:"x2"`
	Y2         int    `json:"y2"`
	DurationMs int    `json:"durationMs"`
	Ms         int    `json:"ms"`
	Key        string `json:"key"`
	Text       string `json:"text"`
	Command    string `json:"command"`
}

func runMacroSteps(steps []macroStep) (int, []string) {
	logs := []string{}
	n := 0
	for i, s := range steps {
		var cmd string
		switch s.Action {
		case "tap":
			cmd = fmt.Sprintf("input tap %d %d", s.X, s.Y)
		case "swipe":
			d := s.DurationMs
			if d <= 0 {
				d = 300
			}
			cmd = fmt.Sprintf("input swipe %d %d %d %d %d", s.X1, s.Y1, s.X2, s.Y2, d)
		case "key":
			cmd = "input keyevent " + shellEscapeArg(s.Key)
		case "text":
			cmd = "input text " + shellEscapeArg(s.Text)
		case "shell":
			cmd = s.Command
		case "wait":
			ms := s.Ms
			if ms <= 0 {
				ms = 500
			}
			time.Sleep(time.Duration(ms) * time.Millisecond)
			logs = append(logs, fmt.Sprintf("#%d wait %dms", i, ms))
			n++
			continue
		default:
			logs = append(logs, fmt.Sprintf("#%d 未知动作: %s", i, s.Action))
			continue
		}
		r := runShell(cmd, 20)
		logs = append(logs, fmt.Sprintf("#%d %s -> exit=%d", i, s.Action, r.ExitCode))
		n++
	}
	return n, logs
}

func toolMacroRun(args Args) (string, bool) {
	var steps []macroStep
	if s := argString(args, "steps"); s != "" {
		if err := json.Unmarshal([]byte(s), &steps); err != nil {
			return jsonString(map[string]any{"error": "steps 解析失败: " + err.Error()}), true
		}
	} else if name := argString(args, "name"); name != "" {
		data, err := os.ReadFile(filepath.Join(autoDir, "macros", name+".json"))
		if err != nil {
			return jsonString(map[string]any{"error": "宏不存在: " + name}), true
		}
		if err := json.Unmarshal(data, &steps); err != nil {
			return jsonString(map[string]any{"error": "宏内容损坏"}), true
		}
	} else {
		return jsonString(map[string]any{"error": "需要 steps 或 name"}), true
	}
	repeat := argInt(args, "repeat", 1)
	if repeat <= 0 || repeat > 100 {
		repeat = 1
	}
	interval := argInt(args, "intervalMs", 0)
	total := 0
	var logs []string
	for i := 0; i < repeat; i++ {
		n, l := runMacroSteps(steps)
		total += n
		if i == 0 {
			logs = l
		}
		if interval > 0 && i < repeat-1 {
			time.Sleep(time.Duration(interval) * time.Millisecond)
		}
	}
	return jsonString(map[string]any{"ok": true, "steps": len(steps), "executed": total, "repeat": repeat, "logs": logs}), false
}

func toolMacroSave(args Args) (string, bool) {
	name := argString(args, "name")
	steps := argString(args, "steps")
	if name == "" || steps == "" {
		return jsonString(map[string]any{"error": "需要 name 与 steps"}), true
	}
	var tmp []macroStep
	if err := json.Unmarshal([]byte(steps), &tmp); err != nil {
		return jsonString(map[string]any{"error": "steps 解析失败: " + err.Error()}), true
	}
	dir := filepath.Join(autoDir, "macros")
	os.MkdirAll(dir, 0o700)
	if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(steps), 0o600); err != nil {
		return jsonString(map[string]any{"error": err.Error()}), true
	}
	return jsonString(map[string]any{"ok": true, "name": name, "steps": len(tmp)}), false
}

func toolMacroList(Args) (string, bool) {
	dir := filepath.Join(autoDir, "macros")
	ents, _ := os.ReadDir(dir)
	names := []string{}
	for _, e := range ents {
		names = append(names, strings.TrimSuffix(e.Name(), ".json"))
	}
	return jsonString(map[string]any{"macros": names}), false
}

func toolTapRepeat(args Args) (string, bool) {
	x := argInt(args, "x", -1)
	y := argInt(args, "y", -1)
	interval := argInt(args, "intervalMs", 100)
	count := argInt(args, "count", 10)
	if x < 0 || y < 0 {
		return jsonString(map[string]any{"error": "需要 x,y"}), true
	}
	if interval < 10 {
		interval = 10
	}
	if count <= 0 || count > 2000 {
		count = 10
	}
	if count*interval > 120000 {
		count = 120000 / interval
	}
	done := 0
	for i := 0; i < count; i++ {
		runShell(fmt.Sprintf("input tap %d %d", x, y), 10)
		done++
		if i < count-1 {
			time.Sleep(time.Duration(interval) * time.Millisecond)
		}
	}
	return jsonString(map[string]any{"ok": true, "taps": done, "x": x, "y": y, "intervalMs": interval}), false
}

// ---------- 定时任务 ----------
type schedTask struct {
	ID       string         `json:"id"`
	Tool     string         `json:"tool"`
	Args     map[string]any `json:"args"`
	EverySec int            `json:"everySeconds"`
	At       string         `json:"at"`
	stop     chan struct{}
}

var (
	schedMu sync.Mutex
	scheds  = map[string]*schedTask{}
)

func schedPath() string { return filepath.Join(autoDir, "schedules.json") }

func saveScheds() {
	schedMu.Lock()
	defer schedMu.Unlock()
	arr := []*schedTask{}
	for _, t := range scheds {
		arr = append(arr, t)
	}
	os.MkdirAll(autoDir, 0o700)
	b, _ := json.Marshal(arr)
	os.WriteFile(schedPath(), b, 0o600)
}

func startSchedLoop(t *schedTask) {
	t.stop = make(chan struct{})
	go func() {
		for {
			var wait time.Duration
			if t.EverySec > 0 {
				wait = time.Duration(t.EverySec) * time.Second
			} else if t.At != "" {
				// 计算到下一个 HH:MM
				parts := strings.Split(t.At, ":")
				if len(parts) != 2 {
					return
				}
				hh, _ := strconv.Atoi(parts[0])
				mm, _ := strconv.Atoi(parts[1])
				now := time.Now()
				next := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, now.Location())
				if !next.After(now) {
					next = next.Add(24 * time.Hour)
				}
				wait = time.Until(next)
			} else {
				return
			}
			select {
			case <-t.stop:
				return
			case <-time.After(wait):
				ExecuteTool(t.Tool, Args(t.Args))
				if t.EverySec <= 0 {
					// 一次性
					schedMu.Lock()
					delete(scheds, t.ID)
					schedMu.Unlock()
					saveScheds()
					return
				}
			}
		}
	}()
}

func toolScheduleAdd(args Args) (string, bool) {
	tool := argString(args, "tool")
	if tool == "" {
		return jsonString(map[string]any{"error": "缺少 tool"}), true
	}
	every := argInt(args, "everySeconds", 0)
	at := argString(args, "at")
	if every <= 0 && at == "" {
		return jsonString(map[string]any{"error": "需要 everySeconds 或 at(HH:MM)"}), true
	}
	var a map[string]any
	if s := argString(args, "argsJson"); s != "" {
		if err := json.Unmarshal([]byte(s), &a); err != nil {
			return jsonString(map[string]any{"error": "argsJson 解析失败: " + err.Error()}), true
		}
	}
	id := fmt.Sprintf("s%d", time.Now().UnixNano())
	t := &schedTask{ID: id, Tool: tool, Args: a, EverySec: every, At: at}
	schedMu.Lock()
	scheds[id] = t
	schedMu.Unlock()
	startSchedLoop(t)
	saveScheds()
	return jsonString(map[string]any{"ok": true, "id": id, "tool": tool, "everySeconds": every, "at": at}), false
}

func toolScheduleList(Args) (string, bool) {
	schedMu.Lock()
	defer schedMu.Unlock()
	out := []map[string]any{}
	for _, t := range scheds {
		out = append(out, map[string]any{"id": t.ID, "tool": t.Tool, "args": t.Args, "everySeconds": t.EverySec, "at": t.At})
	}
	return jsonString(map[string]any{"count": len(out), "tasks": out}), false
}

func toolScheduleRemove(args Args) (string, bool) {
	id := argString(args, "id")
	schedMu.Lock()
	if t, ok := scheds[id]; ok {
		close(t.stop)
		delete(scheds, id)
	}
	schedMu.Unlock()
	saveScheds()
	return jsonString(map[string]any{"ok": true, "removed": id}), false
}

// ---------- 条件触发 ----------
type trigTask struct {
	ID    string         `json:"id"`
	Pid   int            `json:"pid"`
	Addr  uint64         `json:"addr"`
	Type  string         `json:"type"`
	Op    string         `json:"op"`
	Value int64          `json:"value"`
	Tool  string         `json:"tool"`
	Args  map[string]any `json:"args"`
	Once  bool           `json:"once"`
	stop  chan struct{}
}

var (
	trigMu sync.Mutex
	trigs  = map[string]*trigTask{}
)

func cmpVal(op string, cur, target int64) bool {
	switch op {
	case "eq":
		return cur == target
	case "ne":
		return cur != target
	case "gt":
		return cur > target
	case "ge":
		return cur >= target
	case "lt":
		return cur < target
	case "le":
		return cur <= target
	}
	return false
}

func toolTriggerAdd(args Args) (string, bool) {
	pid := argInt(args, "pid", -1)
	addr, ok := parseAddr(argString(args, "address"))
	typ := argString(args, "type")
	op := argString(args, "op")
	valS := argString(args, "value")
	tool := argString(args, "tool")
	if pid <= 0 || !ok || typ == "" || tool == "" {
		return jsonString(map[string]any{"error": "需要 pid、address、type、op、value、tool"}), true
	}
	val, err := strconv.ParseInt(strings.TrimSpace(valS), 10, 64)
	if err != nil {
		val, _ = strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(valS), "0x"), 16, 64)
	}
	var a map[string]any
	if s := argString(args, "argsJson"); s != "" {
		json.Unmarshal([]byte(s), &a)
	}
	id := fmt.Sprintf("t%d", time.Now().UnixNano())
	t := &trigTask{ID: id, Pid: pid, Addr: addr, Type: typ, Op: op, Value: val, Tool: tool, Args: a, Once: argBool(args, "once", false), stop: make(chan struct{})}
	trigMu.Lock()
	trigs[id] = t
	trigMu.Unlock()

	go func() {
		tk := time.NewTicker(300 * time.Millisecond)
		defer tk.Stop()
		var lastFire time.Time
		for {
			select {
			case <-t.stop:
				return
			case <-tk.C:
				f, err := openMem(pid)
				if err != nil {
					continue
				}
				_, cur, ok := readTyped(f, addr, typ)
				f.Close()
				if !ok {
					continue
				}
				if cmpVal(t.Op, cur, t.Value) && time.Since(lastFire) > time.Second {
					lastFire = time.Now()
					ExecuteTool(t.Tool, Args(t.Args))
					if t.Once {
						trigMu.Lock()
						delete(trigs, id)
						trigMu.Unlock()
						return
					}
				}
			}
		}
	}()
	return jsonString(map[string]any{"ok": true, "id": id, "condition": fmt.Sprintf("0x%x %s %s %d", addr, typ, op, val)}), false
}

func toolTriggerList(Args) (string, bool) {
	trigMu.Lock()
	defer trigMu.Unlock()
	out := []map[string]any{}
	for _, t := range trigs {
		out = append(out, map[string]any{"id": t.ID, "pid": t.Pid, "addr": fmt.Sprintf("0x%x", t.Addr), "type": t.Type, "op": t.Op, "value": t.Value, "tool": t.Tool, "once": t.Once})
	}
	return jsonString(map[string]any{"count": len(out), "triggers": out}), false
}

func toolTriggerRemove(args Args) (string, bool) {
	id := argString(args, "id")
	trigMu.Lock()
	if t, ok := trigs[id]; ok {
		close(t.stop)
		delete(trigs, id)
	}
	trigMu.Unlock()
	return jsonString(map[string]any{"ok": true, "removed": id}), false
}

// 启动时恢复定时任务（持久化）
func loadSchedules() {
	b, err := os.ReadFile(schedPath())
	if err != nil {
		return
	}
	var arr []*schedTask
	if json.Unmarshal(b, &arr) != nil {
		return
	}
	n := 0
	for _, t := range arr {
		if t == nil || t.ID == "" || t.Tool == "" {
			continue
		}
		schedMu.Lock()
		scheds[t.ID] = t
		schedMu.Unlock()
		startSchedLoop(t)
		n++
	}
	if n > 0 {
		fmt.Printf("已恢复 %d 个定时任务\n", n)
	}
}

func init() {
	go func() {
		time.Sleep(2 * time.Second)
		loadSchedules()
	}()
}
