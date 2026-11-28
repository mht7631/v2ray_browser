// language: Go, file: main.go, target: Windows amd64 native messaging host
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const hostName = "com.v2ray.browser"
const socksPort = 10809
const maxMessage = 1 << 20

type Request struct {
	Action   string `json:"action"`
	URI      string `json:"uri"`
	BypassIR bool   `json:"bypassIr"`
}
type Response struct {
	OK            bool   `json:"ok"`
	Error         string `json:"error,omitempty"`
	Running       bool   `json:"running,omitempty"`
	SocksPort     int    `json:"socks_port,omitempty"`
	PID           int    `json:"pid,omitempty"`
	Remark        string `json:"remark,omitempty"`
	LatencyMS     int64  `json:"latency_ms,omitempty"`
	Engine        string `json:"engine,omitempty"`
	Warning       string `json:"warning,omitempty"`
	PortOwnerName string `json:"port_owner_name,omitempty"`
	PortOwnerPID  int    `json:"port_owner_pid,omitempty"`
	PortOwnerPath string `json:"port_owner_path,omitempty"`
}
type Stream struct {
	Network             string                 `json:"network,omitempty"`
	Security            string                 `json:"security,omitempty"`
	TLSSettings         map[string]interface{} `json:"tlsSettings,omitempty"`
	RealitySettings     map[string]interface{} `json:"realitySettings,omitempty"`
	WSSettings          map[string]interface{} `json:"wsSettings,omitempty"`
	GRPCSettings        map[string]interface{} `json:"grpcSettings,omitempty"`
	HTTPUpgradeSettings map[string]interface{} `json:"httpupgradeSettings,omitempty"`
	XHTTPSettings       map[string]interface{} `json:"xhttpSettings,omitempty"`
}
type Outbound struct {
	Tag            string                 `json:"tag"`
	Protocol       string                 `json:"protocol"`
	Settings       map[string]interface{} `json:"settings"`
	StreamSettings *Stream                `json:"streamSettings,omitempty"`
}
type Config struct {
	Log       map[string]interface{}   `json:"log"`
	Inbounds  []map[string]interface{} `json:"inbounds"`
	Outbounds []Outbound               `json:"outbounds"`
	Routing   map[string]interface{}   `json:"routing,omitempty"`
}

func appDir() string { exe, _ := os.Executable(); return filepath.Dir(exe) }
func dataDir() string {
	p := os.Getenv("LOCALAPPDATA")
	if p == "" {
		p = os.TempDir()
	}
	d := filepath.Join(p, "V2RayBrowser")
	_ = os.MkdirAll(d, 0700)
	return d
}
func writeMessage(w io.Writer, v interface{}) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	if len(b) > maxMessage {
		return errors.New("response too large")
	}
	var h [4]byte
	binary.LittleEndian.PutUint32(h[:], uint32(len(b)))
	if _, e = w.Write(h[:]); e != nil {
		return e
	}
	_, e = w.Write(b)
	return e
}
func readMessage(r *bufio.Reader) ([]byte, error) {
	var h [4]byte
	if _, e := io.ReadFull(r, h[:]); e != nil {
		return nil, e
	}
	n := binary.LittleEndian.Uint32(h[:])
	if n == 0 || n > maxMessage {
		return nil, errors.New("invalid native message size")
	}
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}
func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	s = strings.NewReplacer("-", "+", "_", "/").Replace(s)
	for len(s)%4 != 0 {
		s += "="
	}
	return base64.StdEncoding.DecodeString(s)
}
func q(v url.Values, k, def string) string {
	if x := v.Get(k); x != "" {
		return x
	}
	return def
}
func intVal(s string, def int) (int, error) {
	if s == "" {
		return def, nil
	}
	return strconv.Atoi(s)
}
func streamFrom(v url.Values, network string) (*Stream, error) {
	n := strings.ToLower(q(v, "type", q(v, "net", network)))
	if n == "raw" {
		n = "tcp"
	}
	if n == "splithttp" {
		n = "xhttp"
	}
	allowed := map[string]bool{"tcp": true, "ws": true, "grpc": true, "httpupgrade": true, "xhttp": true}
	if !allowed[n] {
		return nil, fmt.Errorf("انتقال شبکه %q در این نسخه پشتیبانی نمی‌شود", n)
	}
	sec := strings.ToLower(q(v, "security", q(v, "tls", "none")))
	if sec == "1" || sec == "true" {
		sec = "tls"
	}
	if sec != "none" && sec != "tls" && sec != "reality" {
		return nil, fmt.Errorf("نوع امنیت پشتیبانی‌نشده: %s", sec)
	}
	s := &Stream{Network: n, Security: sec}
	sni := q(v, "sni", "")
	fp := q(v, "fp", "chrome")
	if sec == "tls" {
		t := map[string]interface{}{"allowInsecure": strings.EqualFold(q(v, "allowInsecure", "false"), "true") || q(v, "allowInsecure", "0") == "1", "fingerprint": fp}
		if sni != "" {
			t["serverName"] = sni
		}
		if alpn := q(v, "alpn", ""); alpn != "" {
			a := []string{}
			for _, x := range strings.Split(alpn, ",") {
				if strings.TrimSpace(x) != "" {
					a = append(a, strings.TrimSpace(x))
				}
			}
			t["alpn"] = a
		}
		s.TLSSettings = t
	}
	if sec == "reality" {
		pbk := q(v, "pbk", "")
		if sni == "" || pbk == "" {
			return nil, errors.New("Reality نیازمند پارامترهای sni و pbk است")
		}
		s.RealitySettings = map[string]interface{}{"show": false, "fingerprint": fp, "serverName": sni, "publicKey": pbk, "shortId": q(v, "sid", ""), "spiderX": q(v, "spx", "/")}
	}
	path := q(v, "path", "/")
	host := q(v, "host", "")
	switch n {
	case "ws":
		w := map[string]interface{}{"path": path}
		if host != "" {
			w["headers"] = map[string]string{"Host": host}
		}
		s.WSSettings = w
	case "grpc":
		s.GRPCSettings = map[string]interface{}{"serviceName": q(v, "serviceName", strings.TrimPrefix(path, "/")), "multiMode": q(v, "mode", "gun") == "multi"}
	case "httpupgrade":
		h := map[string]interface{}{"path": path}
		if host != "" {
			h["host"] = host
		}
		s.HTTPUpgradeSettings = h
	case "xhttp":
		h := map[string]interface{}{"path": path}
		if host != "" {
			h["host"] = host
		}
		if v.Get("mode") != "" {
			h["mode"] = v.Get("mode")
		}
		s.XHTTPSettings = h
	}
	return s, nil
}
func parseURI(raw string) (Outbound, string, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > 65536 {
		return Outbound{}, "", errors.New("لینک بیش از حد طولانی است")
	}
	if strings.HasPrefix(raw, "vmess://") {
		b, e := decodeB64(strings.TrimPrefix(raw, "vmess://"))
		if e != nil {
			return Outbound{}, "", fmt.Errorf("VMess base64: %w", e)
		}
		var d map[string]interface{}
		if e = json.Unmarshal(b, &d); e != nil {
			return Outbound{}, "", e
		}
		get := func(k, def string) string {
			if x, ok := d[k]; ok {
				return fmt.Sprint(x)
			}
			return def
		}
		host := get("add", "")
		uuid := get("id", "")
		port, e := intVal(get("port", "443"), 443)
		if e != nil || host == "" || uuid == "" || port < 1 || port > 65535 {
			return Outbound{}, "", errors.New("پارامترهای VMess نامعتبر است")
		}
		aid, _ := intVal(get("aid", "0"), 0)
		v := url.Values{}
		for k, x := range map[string]string{"type": get("net", "tcp"), "security": get("tls", "none"), "sni": get("sni", ""), "host": get("host", ""), "path": get("path", "/"), "fp": get("fp", "chrome"), "alpn": get("alpn", ""), "headerType": get("type", "none")} {
			v.Set(k, x)
		}
		st, e := streamFrom(v, "tcp")
		if e != nil {
			return Outbound{}, "", e
		}
		o := Outbound{Tag: "proxy", Protocol: "vmess", Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": host, "port": port, "users": []interface{}{map[string]interface{}{"id": uuid, "alterId": aid, "security": get("scy", "auto")}}}}}, StreamSettings: st}
		return o, get("ps", "VMess"), nil
	}
	u, e := url.Parse(raw)
	if e != nil {
		return Outbound{}, "", e
	}
	host := u.Hostname()
	port := 443
	if u.Port() != "" {
		port, e = strconv.Atoi(u.Port())
		if e != nil {
			return Outbound{}, "", e
		}
	}
	if host == "" || port < 1 || port > 65535 {
		return Outbound{}, "", errors.New("آدرس یا پورت سرور نامعتبر است")
	}
	v := u.Query()
	remark, _ := url.QueryUnescape(u.Fragment)
	if remark == "" {
		remark = strings.ToUpper(u.Scheme) + " " + host
	}
	switch strings.ToLower(u.Scheme) {
	case "vless":
		id := u.User.Username()
		if id == "" {
			return Outbound{}, "", errors.New("UUID در لینک VLESS وجود ندارد")
		}
		user := map[string]interface{}{"id": id, "encryption": q(v, "encryption", "none")}
		if flow := v.Get("flow"); flow != "" {
			user["flow"] = flow
		}
		st, e := streamFrom(v, "tcp")
		if e != nil {
			return Outbound{}, "", e
		}
		return Outbound{Tag: "proxy", Protocol: "vless", Settings: map[string]interface{}{"vnext": []interface{}{map[string]interface{}{"address": host, "port": port, "users": []interface{}{user}}}}, StreamSettings: st}, remark, nil
	case "trojan":
		pass := u.User.Username()
		if pass == "" {
			return Outbound{}, "", errors.New("رمز Trojan خالی است")
		}
		if v.Get("security") == "" {
			v.Set("security", "tls")
		}
		st, e := streamFrom(v, "tcp")
		if e != nil {
			return Outbound{}, "", e
		}
		return Outbound{Tag: "proxy", Protocol: "trojan", Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": host, "port": port, "password": pass}}}, StreamSettings: st}, remark, nil
	case "ss":
		body := strings.TrimPrefix(raw, "ss://")
		body = strings.SplitN(body, "#", 2)[0]
		body = strings.SplitN(body, "?", 2)[0]
		var auth, server string
		if strings.Contains(body, "@") {
			p := strings.LastIndex(body, "@")
			auth, server = body[:p], body[p+1:]
			if !strings.Contains(auth, ":") {
				b, e := decodeB64(auth)
				if e != nil {
					return Outbound{}, "", e
				}
				auth = string(b)
			}
		} else {
			b, e := decodeB64(body)
			if e != nil {
				return Outbound{}, "", e
			}
			p := strings.LastIndex(string(b), "@")
			if p < 0 {
				return Outbound{}, "", errors.New("فرمت Shadowsocks نامعتبر است")
			}
			auth, server = string(b[:p]), string(b[p+1:])
		}
		if strings.Contains(raw, "plugin=") {
			return Outbound{}, "", errors.New("Shadowsocks plugin در این نسخه پشتیبانی نمی‌شود")
		}
		a := strings.SplitN(auth, ":", 2)
		if len(a) != 2 {
			return Outbound{}, "", errors.New("روش رمزنگاری یا رمز Shadowsocks نامعتبر است")
		}
		su, e := url.Parse("//" + server)
		if e != nil {
			return Outbound{}, "", e
		}
		sp := 8388
		if su.Port() != "" {
			sp, e = strconv.Atoi(su.Port())
			if e != nil {
				return Outbound{}, "", e
			}
		}
		sh := su.Hostname()
		if sh == "" || sp < 1 || sp > 65535 {
			return Outbound{}, "", errors.New("آدرس Shadowsocks نامعتبر است")
		}
		return Outbound{Tag: "proxy", Protocol: "shadowsocks", Settings: map[string]interface{}{"servers": []interface{}{map[string]interface{}{"address": sh, "port": sp, "method": a[0], "password": a[1]}}}}, remark, nil
	default:
		return Outbound{}, "", errors.New("پروتکل پشتیبانی‌نشده؛ VLESS، VMess، Trojan و Shadowsocks پشتیبانی می‌شوند")
	}
}
func configFor(o Outbound, port int) Config {
	return Config{Log: map[string]interface{}{"loglevel": "warning"}, Inbounds: []map[string]interface{}{{"tag": "socks-in", "listen": "127.0.0.1", "port": port, "protocol": "socks", "settings": map[string]interface{}{"auth": "noauth", "udp": true}, "sniffing": map[string]interface{}{"enabled": true, "destOverride": []string{"http", "tls", "quic"}}}}, Outbounds: []Outbound{o, {Tag: "direct", Protocol: "freedom", Settings: map[string]interface{}{}}, {Tag: "block", Protocol: "blackhole", Settings: map[string]interface{}{}}}, Routing: map[string]interface{}{"domainStrategy": "AsIs", "rules": []interface{}{map[string]interface{}{"type": "field", "ip": []string{"geoip:private"}, "outboundTag": "direct"}}}}
}

// requiresSingBox selects sing-box only for the two plaintext modes that recent
// Xray releases intentionally reject. All other profiles remain on Xray.
func requiresSingBox(o Outbound) bool {
	if o.StreamSettings == nil || o.StreamSettings.Security != "none" {
		return false
	}
	return o.Protocol == "vless" || o.Protocol == "trojan"
}

func mapAt(v interface{}, index int) map[string]interface{} {
	a, ok := v.([]interface{})
	if !ok || index < 0 || index >= len(a) {
		return nil
	}
	m, _ := a[index].(map[string]interface{})
	return m
}

func singBoxConfigFor(o Outbound, port int) (map[string]interface{}, error) {
	out := map[string]interface{}{"tag": "proxy"}
	switch o.Protocol {
	case "vless":
		server := mapAt(o.Settings["vnext"], 0)
		if server == nil {
			return nil, errors.New("ساختار VLESS برای sing-box معتبر نیست")
		}
		user := mapAt(server["users"], 0)
		if user == nil {
			return nil, errors.New("ساختار VLESS برای sing-box معتبر نیست")
		}
		out["type"] = "vless"
		out["server"] = server["address"]
		out["server_port"] = server["port"]
		out["uuid"] = user["id"]
		if flow, ok := user["flow"].(string); ok && flow != "" {
			out["flow"] = flow
		}
	case "trojan":
		server := mapAt(o.Settings["servers"], 0)
		if server == nil {
			return nil, errors.New("ساختار Trojan برای sing-box معتبر نیست")
		}
		out["type"] = "trojan"
		out["server"] = server["address"]
		out["server_port"] = server["port"]
		out["password"] = server["password"]
	default:
		return nil, errors.New("این پروتکل برای موتور جایگزین تعریف نشده است")
	}
	if st := o.StreamSettings; st != nil {
		if st.Security == "tls" || st.Security == "reality" {
			tls := map[string]interface{}{"enabled": true}
			if st.TLSSettings != nil {
				if v := st.TLSSettings["serverName"]; v != nil {
					tls["server_name"] = v
				}
				if v := st.TLSSettings["allowInsecure"]; v != nil {
					tls["insecure"] = v
				}
				if v := st.TLSSettings["alpn"]; v != nil {
					tls["alpn"] = v
				}
				if fp, ok := st.TLSSettings["fingerprint"].(string); ok && fp != "" {
					tls["utls"] = map[string]interface{}{"enabled": true, "fingerprint": fp}
				}
			}
			if st.Security == "reality" {
				r := map[string]interface{}{"enabled": true}
				if st.RealitySettings != nil {
					if v := st.RealitySettings["publicKey"]; v != nil {
						r["public_key"] = v
					}
					if v := st.RealitySettings["shortId"]; v != nil {
						r["short_id"] = v
					}
				}
				tls["reality"] = r
			}
			out["tls"] = tls
		}
		switch st.Network {
		case "ws":
			w := st.WSSettings
			tr := map[string]interface{}{"type": "ws"}
			if v := w["path"]; v != nil {
				tr["path"] = v
			}
			if headers, ok := w["headers"].(map[string]string); ok {
				tr["headers"] = headers
			}
			out["transport"] = tr
		case "grpc":
			g := st.GRPCSettings
			tr := map[string]interface{}{"type": "grpc"}
			if v := g["serviceName"]; v != nil {
				tr["service_name"] = v
			}
			out["transport"] = tr
		case "httpupgrade":
			h := st.HTTPUpgradeSettings
			tr := map[string]interface{}{"type": "httpupgrade"}
			if v := h["path"]; v != nil {
				tr["path"] = v
			}
			if v := h["host"]; v != nil {
				tr["host"] = v
			}
			out["transport"] = tr
		case "xhttp":
			return nil, errors.New("موتور جایگزین فعلاً انتقال XHTTP را پشتیبانی نمی‌کند؛ برای این لینک باید از Xray و تنظیم امنیتی سازگار استفاده شود")
		}
	}
	return map[string]interface{}{
		"log":       map[string]interface{}{"level": "warn"},
		"inbounds":  []interface{}{map[string]interface{}{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []interface{}{out, map[string]interface{}{"type": "direct", "tag": "direct"}, map[string]interface{}{"type": "block", "tag": "block"}},
		"route":     map[string]interface{}{"final": "proxy"},
	}, nil
}

func engineFor(o Outbound) (string, string, error) {
	if requiresSingBox(o) {
		p := filepath.Join(appDir(), "sing-box.exe")
		if _, err := os.Stat(p); err != nil {
			return "", "", errors.New("این کانفیگ بدون TLS/REALITY توسط نسخه‌های جدید Xray رد می‌شود. برای پشتیبانی سازگار، فایل رسمی sing-box.exe را کنار v2ray-native-host.exe قرار دهید؛ لینک و پارامترهای آن تغییر داده نمی‌شوند.")
		}
		return "sing-box", p, nil
	}
	p := filepath.Join(appDir(), "xray.exe")
	if _, err := os.Stat(p); err != nil {
		return "", "", errors.New("xray.exe کنار v2ray-native-host.exe پیدا نشد")
	}
	return "xray", p, nil
}

func configForEngine(o Outbound, port int, engine string) ([]byte, error) {
	var cfg interface{}
	var err error
	if engine == "sing-box" {
		cfg, err = singBoxConfigFor(o, port)
	} else {
		cfg = configFor(o, port)
	}
	if err != nil {
		return nil, err
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func validateEngine(binary, engine, config string) ([]byte, error) {
	if engine == "sing-box" {
		return exec.Command(binary, "check", "-c", config).CombinedOutput()
	}
	return exec.Command(binary, "run", "-test", "-c", config).CombinedOutput()
}

func engineLabel(binary, engine string) string {
	out, err := exec.Command(binary, "version").CombinedOutput()
	if err != nil {
		return engine + " (version unknown)"
	}
	line := strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
	if line == "" {
		return engine + " (version unknown)"
	}
	return engine + " — " + line
}

func startEngine(binary, engine, config, logPath string) (*exec.Cmd, *os.File, error) {
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, nil, err
	}
	cmd := exec.Command(binary, "run", "-c", config)
	cmd.Stdout, cmd.Stderr = lf, lf
	if err = cmd.Start(); err != nil {
		_ = lf.Close()
		return nil, nil, err
	}
	return cmd, lf, nil
}

func securityWarning(o Outbound) string {
	if o.StreamSettings == nil || o.StreamSettings.Security != "none" {
		return ""
	}
	if o.Protocol == "vless" {
		return "هشدار امنیتی: این VLESS بدون TLS یا REALITY است؛ ترافیک رمزنگاری لایه انتقال ندارد."
	}
	if o.Protocol == "trojan" {
		return "هشدار امنیتی: این Trojan بدون TLS است؛ محرمانگی لایه انتقال فراهم نیست."
	}
	return ""
}

// findPortOwner identifies the process listening on the SOCKS port without terminating it.
func findPortOwner() (string, int, string) {
	out, err := exec.Command("netstat", "-ano", "-p", "tcp").Output()
	if err != nil {
		return "unknown process", 0, ""
	}
	pid := 0
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.EqualFold(fields[0], "TCP") || !strings.EqualFold(fields[3], "LISTENING") {
			continue
		}
		local := fields[1]
		if !strings.HasSuffix(local, ":"+strconv.Itoa(socksPort)) {
			continue
		}
		pid, _ = strconv.Atoi(fields[4])
		if pid > 0 {
			break
		}
	}
	if pid <= 0 {
		return "unknown process", 0, ""
	}
	name := "unknown process"
	if task, e := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH").Output(); e == nil {
		line := strings.TrimSpace(string(task))
		if strings.HasPrefix(line, `"`) {
			if end := strings.Index(line[1:], `"`); end >= 0 {
				name = line[1 : end+1]
			}
		}
	}
	// PowerShell CIM lookup is read-only and provides the executable path when Windows permits it.
	ps := fmt.Sprintf("$p=Get-CimInstance Win32_Process -Filter 'ProcessId = %d' -ErrorAction SilentlyContinue; if($p){$p.ExecutablePath}", pid)
	pathBytes, _ := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps).Output()
	return name, pid, strings.TrimSpace(string(pathBytes))
}

func tcpReady() bool {
	c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), 250*time.Millisecond)
	if e != nil {
		return false
	}
	_ = c.Close()
	return true
}
func stop() error {
	dir := dataDir()
	b, e := os.ReadFile(filepath.Join(dir, "xray.pid"))
	if e != nil {
		return nil
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid > 0 {
		if out, e := exec.Command("tasklist", "/FI", fmt.Sprintf("PID eq %d", pid), "/FO", "CSV", "/NH").Output(); e == nil {
			name := strings.ToLower(string(out))
			if strings.Contains(name, "xray.exe") || strings.Contains(name, "sing-box.exe") {
				if p, e := os.FindProcess(pid); e == nil {
					_ = p.Kill()
				}
			}
		}
	}
	_ = os.Remove(filepath.Join(dir, "xray.pid"))
	_ = os.Remove(filepath.Join(dir, "running.json"))
	_ = os.Remove(filepath.Join(dir, "engine.txt"))
	return nil
}

func status() Response {
	if tcpReady() {
		engineBytes, _ := os.ReadFile(filepath.Join(dataDir(), "engine.txt"))
		return Response{OK: true, Running: true, SocksPort: socksPort, Engine: strings.TrimSpace(string(engineBytes))}
	}
	return Response{OK: true, Running: false, SocksPort: socksPort}
}

func friendlyXrayConfigError(out []byte) string {
	s := strings.TrimSpace(string(out))
	if strings.Contains(s, "vless without TLS or other encryption is prohibited") {
		return "این لینک VLESS برای IP/دامنه عمومی فاقد TLS یا REALITY است. برای امنیت، TLS یا Reality را در لینک اصلی فعال کنید؛ برنامه عمداً امنیت را به‌صورت خودکار دور نمی‌زند."
	}
	if strings.Contains(s, "trojan without TLS is prohibited") {
		return "این لینک Trojan فاقد TLS است. لینک صحیح سرور را با TLS دریافت کنید."
	}
	return s
}

func connect(uri string) Response {
	o, remark, err := parseURI(uri)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	engine, binary, err := engineFor(o)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	cfgBytes, err := configForEngine(o, socksPort, engine)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	dir := dataDir()
	candidate := filepath.Join(dir, "candidate.json")
	if err = os.WriteFile(candidate, cfgBytes, 0600); err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	defer os.Remove(candidate)
	out, err := validateEngine(binary, engine, candidate)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if engine == "xray" {
			msg = friendlyXrayConfigError(out)
		}
		return Response{OK: false, Error: "اعتبارسنجی کانفیگ ناموفق: " + msg}
	}
	// Candidate validation completes before the previous working tunnel is stopped.
	_ = stop()
	if tcpReady() {
		ownerName, ownerPID, ownerPath := findPortOwner()
		message := fmt.Sprintf("پورت SOCKS %d در حال استفاده است. برنامه: %s | PID: %d", socksPort, ownerName, ownerPID)
		if ownerPath != "" {
			message += " | مسیر: " + ownerPath
		}
		message += ". برنامه را در صورت اطمینان خودتان ببندید و دوباره تلاش کنید؛ این برنامه آن را خودکار نمی‌بندد."
		return Response{OK: false, Error: message, PortOwnerName: ownerName, PortOwnerPID: ownerPID, PortOwnerPath: ownerPath}
	}
	cfgPath := filepath.Join(dir, "running.json")
	if err = os.Rename(candidate, cfgPath); err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	logPath := filepath.Join(dir, "engine.log")
	cmd, lf, err := startEngine(binary, engine, cfgPath, logPath)
	if err != nil {
		return Response{OK: false, Error: "اجرای موتور ناموفق: " + err.Error()}
	}
	_ = os.WriteFile(filepath.Join(dir, "xray.pid"), []byte(strconv.Itoa(cmd.Process.Pid)), 0600)
	_ = os.WriteFile(filepath.Join(dir, "engine.txt"), []byte(engine), 0600)
	go func() {
		_ = cmd.Wait()
		_ = lf.Close()
		_ = os.Remove(filepath.Join(dir, "xray.pid"))
		_ = os.Remove(filepath.Join(dir, "engine.txt"))
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if tcpReady() {
			return Response{OK: true, Running: true, SocksPort: socksPort, PID: cmd.Process.Pid, Remark: remark, Engine: engineLabel(binary, engine), Warning: securityWarning(o)}
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	return Response{OK: false, Error: "موتور اجرا شد اما پورت SOCKS در ۱۰ ثانیه آماده نشد. گزارش: " + logPath}
}

// reservePort asks Windows for a free loopback port; the listener is closed before Xray binds it.
func reservePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// proxyHTTPSProbe measures a real HTTPS request through the temporary SOCKS5 tunnel.
// The destination hostname is sent to SOCKS, so DNS resolution happens through the proxy.
func proxyHTTPSProbe(port int) (int64, error) {
	start := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err = c.Write([]byte{5, 1, 0}); err != nil {
		return 0, err
	}
	var method [2]byte
	if _, err = io.ReadFull(c, method[:]); err != nil {
		return 0, err
	}
	if method[0] != 5 || method[1] != 0 {
		return 0, errors.New("SOCKS5 authentication negotiation failed")
	}
	host := "www.gstatic.com"
	req := []byte{5, 1, 0, 3, byte(len(host))}
	req = append(req, []byte(host)...)
	req = append(req, 1, 187) // port 443
	if _, err = c.Write(req); err != nil {
		return 0, err
	}
	var head [4]byte
	if _, err = io.ReadFull(c, head[:]); err != nil {
		return 0, err
	}
	if head[1] != 0 {
		return 0, fmt.Errorf("SOCKS5 CONNECT failed (code %d)", head[1])
	}
	var tailLen int
	switch head[3] {
	case 1:
		tailLen = 4
	case 4:
		tailLen = 16
	case 3:
		var n [1]byte
		if _, err = io.ReadFull(c, n[:]); err != nil {
			return 0, err
		}
		tailLen = int(n[0])
	default:
		return 0, errors.New("invalid SOCKS5 address type")
	}
	tail := make([]byte, tailLen+2)
	if _, err = io.ReadFull(c, tail); err != nil {
		return 0, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err = tc.Handshake(); err != nil {
		return 0, fmt.Errorf("TLS handshake: %w", err)
	}
	if _, err = fmt.Fprintf(tc, "GET /generate_204 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: V2RayBrowser-Ping/2\r\n\r\n", host); err != nil {
		return 0, err
	}
	br := bufio.NewReader(tc)
	line, err := br.ReadString('\n')
	if err != nil {
		return 0, err
	}
	if !strings.Contains(line, " 200 ") && !strings.Contains(line, " 204 ") {
		return 0, fmt.Errorf("HTTPS probe returned %s", strings.TrimSpace(line))
	}
	return time.Since(start).Milliseconds(), nil
}

func pingProfile(uri string) Response {
	o, remark, err := parseURI(uri)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	engine, binary, err := engineFor(o)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	port, err := reservePort()
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	cfgBytes, err := configForEngine(o, port, engine)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	dir := dataDir()
	cfgPath := filepath.Join(dir, fmt.Sprintf("ping-%d.json", port))
	if err = os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	defer os.Remove(cfgPath)
	out, err := validateEngine(binary, engine, cfgPath)
	if err != nil {
		msg := strings.TrimSpace(string(out))
		return Response{OK: false, Error: "اعتبارسنجی کانفیگ ناموفق: " + msg}
	}
	logPath := filepath.Join(dir, "ping.log")
	cmd, lf, err := startEngine(binary, engine, cfgPath, logPath)
	if err != nil {
		return Response{OK: false, Error: err.Error()}
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); _ = lf.Close() }()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if tcpReadyAt(port) {
			ms, e := proxyHTTPSProbe(port)
			if e != nil {
				return Response{OK: false, Error: "تست HTTPS از تونل ناموفق: " + e.Error()}
			}
			return Response{OK: true, Running: true, Remark: remark, LatencyMS: ms, Engine: engineLabel(binary, engine), Warning: securityWarning(o)}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return Response{OK: false, Error: "موتور در تست پینگ روی SOCKS آماده نشد؛ گزارش: " + logPath}
}

func tcpReadyAt(port int) bool {
	c, e := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
	if e != nil {
		return false
	}
	_ = c.Close()
	return true
}

func handle(req Request) Response {
	switch req.Action {
	case "CONNECT":
		return connect(req.URI)
	case "DISCONNECT":
		_ = stop()
		return Response{OK: true, Running: false}
	case "GET_STATUS":
		return status()
	case "PING":
		return pingProfile(req.URI)
	default:
		return Response{OK: false, Error: "عملیات ناشناخته"}
	}
}
func main() {
	r := bufio.NewReader(os.Stdin)
	w := bufio.NewWriter(os.Stdout)
	for {
		b, e := readMessage(r)
		if e != nil {
			return
		}
		var req Request
		if e = json.Unmarshal(b, &req); e != nil {
			_ = writeMessage(w, Response{OK: false, Error: "درخواست JSON نامعتبر است"})
			_ = w.Flush()
			continue
		}
		res := handle(req)
		if e = writeMessage(w, res); e != nil {
			return
		}
		if e = w.Flush(); e != nil {
			return
		}
	}
}
