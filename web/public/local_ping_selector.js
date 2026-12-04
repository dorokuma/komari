// Komari 本机正向出站探测 —— /admin 延迟监测任务弹窗「探测方式」选择器。
//
// 仅在检测到 Ping 任务新建/编辑表单出现时挂载（MutationObserver，幂等）。
// 提供四选一分段控件：
//   - 节点反向 Ping（原版）：保持手动输入外部目标地址；
//   - 本机直连 IPv4：一键填入 local4（tcp 联动 local4:80，http 联动 http://local4/）；
//   - 本机直连 IPv6：一键填入 local6（tcp 联动 [local6]:80，http 联动 http://[local6]/），
//     v6-only / WARP 节点推荐；
//   - 本机自定义目标（local:// · 中转/DDNS）：挂载二级协议族（auto/v4/v6）与 TCP +rtt 子栏。
// 前端结构不匹配时静默降级，不抛错。
(function () {
	"use strict";
	if (window.__komariLocalPingMounted) {
		return;
	}
	window.__komariLocalPingMounted = true;

	var BAR_ATTR = "data-komari-localping-bar";
	var CUSTOM_BAR_ATTR = "data-komari-localping-custom-bar";
	var INPUT_ATTR = "data-komari-localping-input";
	// 目标输入框未找到时仅打印一次告警（上游前端改版导致 DOM 锚点漂移时便于定位）。
	var targetWarned = false;

	function warnTargetMissing() {
		if (targetWarned || !window.console || !window.console.warn) {
			return;
		}
		targetWarned = true;
		window.console.warn(
			"[komari-localping] ping task target input not found; selector skipped");
	}

	var MODES = {
		agent: { label: "节点反向 Ping（原版）" },
		v4: { label: "本机直连 IPv4（local4）" },
		v6: { label: "本机直连 IPv6（local6 · v6-only/WARP 推荐）" },
		custom: { label: "本机自定义目标（local:// · 中转/DDNS）" }
	};

	var CUSTOM_FAMILIES = [
		{ key: "auto", label: "自动（优先 IPv4 · local://）" },
		{ key: "v4", label: "仅 IPv4（local4://）" },
		{ key: "v6", label: "仅 IPv6（local6://）" }
	];

	var RESERVED_CUSTOM_HOSTS = {
		"local": true,
		"local4": true,
		"local6": true,
		"local+rtt": true,
		"local4+rtt": true,
		"local6+rtt": true,
		"@ipv4": true,
		"@ipv6": true,
		"localhost": true
	};

	function setInputValue(input, value) {
		if (!input || input.value === value) {
			return;
		}
		var proto = Object.getPrototypeOf(input);
		var desc = Object.getOwnPropertyDescriptor(proto, "value") ||
			Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
		if (desc && desc.set) {
			desc.set.call(input, value);
		} else {
			input.value = value;
		}
		input.dispatchEvent(new Event("input", { bubbles: true }));
		input.dispatchEvent(new Event("change", { bubbles: true }));
	}

	// 读取当前表单 Type 下拉（Radix Select trigger：button[role="combobox"]）。
	function currentType(form) {
		try {
			var trigger = form.querySelector('button[role="combobox"]');
			var text = (trigger && trigger.textContent || "").trim().toLowerCase();
			if (text === "tcp" || text === "http") {
				return text;
			}
			return "icmp";
		} catch (e) {
			return "icmp";
		}
	}

	function valueFor(type, mode) {
		if (mode === "v4") {
			if (type === "tcp") {
				return "local4:80";
			}
			if (type === "http") {
				return "http://local4/";
			}
			return "local4";
		}
		if (mode === "v6") {
			if (type === "tcp") {
				return "[local6]:80";
			}
			if (type === "http") {
				return "http://[local6]/";
			}
			return "local6";
		}
		return "";
	}

	function buildCustomScheme(family, rtt) {
		var base = family === "v4" ? "local4" : (family === "v6" ? "local6" : "local");
		return rtt ? base + "+rtt" : base;
	}

	function isValidPort(port) {
		if (!port || !/^[0-9]+$/.test(port)) {
			return false;
		}
		var n = Number(port);
		return isFinite(n) && n >= 1 && n <= 65535;
	}

	function parseIPv4Bytes(s) {
		var parts = s.split(".");
		if (parts.length !== 4) {
			return null;
		}
		var out = [];
		for (var i = 0; i < 4; i++) {
			var p = parts[i];
			if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) {
				return null;
			}
			var n = Number(p);
			if (n < 0 || n > 255) {
				return null;
			}
			out.push(n);
		}
		return out;
	}

	// 与后端 ValidatePublicProbeIP(raw, false) 100% 对齐的 IPv4 公网单播判定。
	function isPublicProbeIPv4(b) {
		var b0 = b[0], b1 = b[1], b2 = b[2];
		if (b0 === 0 || b0 === 10 || b0 === 127) {
			return false;
		}
		if (b0 === 100 && (b1 & 0xc0) === 64) {
			return false; // 100.64.0.0/10 CGNAT
		}
		if (b0 === 169 && b1 === 254) {
			return false; // 169.254.0.0/16 Link-Local
		}
		if (b0 === 172 && (b1 & 0xf0) === 16) {
			return false; // 172.16.0.0/12 Private
		}
		if (b0 === 192) {
			if (b1 === 0 && (b2 === 0 || b2 === 2)) {
				return false; // 192.0.0.0/24 IETF, 192.0.2.0/24 TEST-NET-1
			}
			if (b1 === 88 && b2 === 99) {
				return false; // 192.88.99.0/24 6to4 Relay
			}
			if (b1 === 168) {
				return false; // 192.168.0.0/16 Private
			}
		}
		if (b0 === 198) {
			if ((b1 & 0xfe) === 18) {
				return false; // 198.18.0.0/15 Benchmarking
			}
			if (b1 === 51 && b2 === 100) {
				return false; // 198.51.100.0/24 TEST-NET-2
			}
		}
		if (b0 === 203 && b1 === 0 && b2 === 113) {
			return false; // 203.0.113.0/24 TEST-NET-3
		}
		if ((b0 & 0xe0) === 224) {
			return false; // 224.0.0.0/4 Multicast + 240.0.0.0/4 Reserved/Broadcast
		}
		return true;
	}

	function expandIPv6Side(part, allowEmbeddedV4) {
		if (part === "") {
			return [];
		}
		var segs = part.split(":");
		var groups = [];
		for (var i = 0; i < segs.length; i++) {
			var seg = segs[i];
			if (allowEmbeddedV4 && i === segs.length - 1 && seg.indexOf(".") >= 0) {
				var v4 = parseIPv4Bytes(seg);
				if (!v4) {
					return null;
				}
				groups.push(((v4[0] << 8) | v4[1]) >>> 0);
				groups.push(((v4[2] << 8) | v4[3]) >>> 0);
			} else {
				if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) {
					return null;
				}
				groups.push(parseInt(seg, 16));
			}
		}
		return groups;
	}

	function parseIPv6Groups(s) {
		if (!s || s.indexOf("%") >= 0 || s.indexOf(":::") >= 0) {
			return null;
		}
		var dbl = s.split("::");
		if (dbl.length > 2) {
			return null;
		}
		if (dbl.length === 1) {
			var full = expandIPv6Side(dbl[0], true);
			return full && full.length === 8 ? full : null;
		}
		var left = expandIPv6Side(dbl[0], false);
		var right = expandIPv6Side(dbl[1], true);
		if (!left || !right || left.length + right.length > 7) {
			return null;
		}
		var out = left.slice();
		var zeros = 8 - (left.length + right.length);
		for (var i = 0; i < zeros; i++) {
			out.push(0);
		}
		for (var j = 0; j < right.length; j++) {
			out.push(right[j]);
		}
		return out;
	}

	function isIPv4MappedV6(g) {
		return g[0] === 0 && g[1] === 0 && g[2] === 0 &&
			g[3] === 0 && g[4] === 0 && g[5] === 0xffff;
	}

	// 与后端 ValidatePublicProbeIP(raw, true) 100% 对齐的 IPv6 公网单播判定：
	// 仅放行 2000::/3 全球单播段，并拦截 2001::/23（含 Teredo 2001::/32）、
	// 2001:db8::/32、2002::/16、3fff::/20 等特殊与转换前缀（64:ff9b::/96、
	// ::ffff:0:0/96、100::/64、fc00::/7、fe80::/10、5f00::/16 等已由 2000::/3 阻断）。
	function isPublicProbeIPv6(g) {
		if ((g[0] & 0xe000) !== 0x2000) {
			return false;
		}
		if (g[0] === 0x2001) {
			if ((g[1] & 0xfe00) === 0x0000) {
				return false; // 2001::/23 IETF Protocol Assignments & Teredo
			}
			if (g[1] === 0x0db8) {
				return false; // 2001:db8::/32 Documentation
			}
		}
		if (g[0] === 0x2002) {
			return false; // 2002::/16 6to4
		}
		if (g[0] === 0x3fff && (g[1] & 0xf000) === 0x0000) {
			return false; // 3fff::/20 RFC 9637 Documentation
		}
		return true;
	}

	function isValidCustomHostname(host) {
		if (!host || host.length > 253) {
			return false;
		}
		var lowerHost = host.toLowerCase();
		if (Object.prototype.hasOwnProperty.call(RESERVED_CUSTOM_HOSTS, lowerHost)) {
			return false;
		}
		var labels = host.split(".");
		for (var i = 0; i < labels.length; i++) {
			var lbl = labels[i];
			if (!lbl || lbl.length > 63 ||
				lbl.charAt(0) === "-" || lbl.charAt(lbl.length - 1) === "-" ||
				!/^[a-zA-Z0-9\-]+$/.test(lbl)) {
				return false;
			}
		}
		if (/^[0-9]+$/.test(labels[labels.length - 1])) {
			return false;
		}
		return true;
	}

	function parseCustomScheme(scheme) {
		switch (scheme) {
			case "local":
				return { family: "auto", rtt: false };
			case "local4":
				return { family: "v4", rtt: false };
			case "local6":
				return { family: "v6", rtt: false };
			case "local+rtt":
				return { family: "auto", rtt: true };
			case "local4+rtt":
				return { family: "v4", rtt: true };
			case "local6+rtt":
				return { family: "v6", rtt: true };
			default:
				return null;
		}
	}

	function parseBareCustomPrefix(value) {
		var v = String(value || "").trim();
		var m = v.match(/^([a-zA-Z][a-zA-Z0-9+.\-]*):\/\/$/);
		if (!m) {
			return null;
		}
		return parseCustomScheme(m[1].toLowerCase());
	}

	// 与后端 parseHTTPTail 100% 对齐：空串合法；非空先拦截控制字符与裸空格，
	// 再按 Go url.Parse 顺序拆出 # 之后的 fragment 段与 ? 之前的 path 段，
	// 仅对 path 与 fragment 校验百分号转义（? 与 # 之间的 RawQuery 不做 % 解码校验）。
	function isValidTail(tail) {
		if (!tail) {
			return true;
		}
		if (/[\x00-\x20\x7f]/.test(tail)) {
			return false;
		}
		var withoutFrag = tail;
		var frag = "";
		var hashIdx = tail.indexOf("#");
		if (hashIdx >= 0) {
			withoutFrag = tail.slice(0, hashIdx);
			frag = tail.slice(hashIdx + 1);
		}
		var qIdx = withoutFrag.indexOf("?");
		var pathPart = qIdx >= 0 ? withoutFrag.slice(0, qIdx) : withoutFrag;
		return !/%(?![0-9a-fA-F]{2})/.test(pathPart) &&
			!/%(?![0-9a-fA-F]{2})/.test(frag);
	}

	// 解析并严格校验 local*:// 自定义目标，与后端 parseCustomLocalTarget 100% 对等。
	function parseCustomTarget(value) {
		var v = String(value || "").trim();
		var m = v.match(/^([a-zA-Z][a-zA-Z0-9+.\-]*):\/\/([\s\S]*)$/);
		if (!m) {
			return null;
		}
		var sc = parseCustomScheme(m[1].toLowerCase());
		if (!sc) {
			return null;
		}
		var rest = m[2];
		var authority = rest;
		var tail = "";
		var cut = rest.search(/[\/?#]/);
		if (cut >= 0) {
			authority = rest.slice(0, cut);
			tail = rest.slice(cut);
		}
		if (sc.rtt && tail !== "") {
			return null;
		}
		if (!isValidTail(tail)) {
			return null;
		}
		if (!authority || authority.indexOf("@") >= 0) {
			return null;
		}
		if (authority.charAt(0) === "[") {
			var end = authority.indexOf("]");
			if (end < 0) {
				return null;
			}
			var inner = authority.slice(1, end);
			var after = authority.slice(end + 1);
			var v6 = parseIPv6Groups(inner);
			if (!v6 || isIPv4MappedV6(v6)) {
				return null;
			}
			var bPort = "";
			if (after !== "") {
				if (after.charAt(0) !== ":" || !isValidPort(after.slice(1))) {
					return null;
				}
				bPort = after.slice(1);
			}
			if (sc.family === "v4" || !isPublicProbeIPv6(v6)) {
				return null;
			}
			return {
				family: sc.family,
				rtt: sc.rtt,
				host: inner,
				bracketed: true,
				isIP: true,
				ipVer: 6,
				port: bPort,
				tail: tail
			};
		}
		if (authority.indexOf("[") >= 0 || authority.indexOf("]") >= 0) {
			return null;
		}
		var firstColon = authority.indexOf(":");
		var host = authority;
		var port = "";
		if (firstColon >= 0) {
			if (authority.indexOf(":", firstColon + 1) >= 0) {
				return null; // 无方括号 IPv6（含带端口形态）一律拒绝
			}
			host = authority.slice(0, firstColon);
			port = authority.slice(firstColon + 1);
			if (!host || !isValidPort(port)) {
				return null;
			}
		}
		if (/\s/.test(host)) {
			return null;
		}
		var v4 = parseIPv4Bytes(host);
		if (v4) {
			if (sc.family === "v6" || !isPublicProbeIPv4(v4)) {
				return null;
			}
			return {
				family: sc.family,
				rtt: sc.rtt,
				host: host,
				bracketed: false,
				isIP: true,
				ipVer: 4,
				port: port,
				tail: tail
			};
		}
		if (parseIPv6Groups(host)) {
			return null;
		}
		if (!isValidCustomHostname(host)) {
			return null;
		}
		return {
			family: sc.family,
			rtt: sc.rtt,
			host: host,
			bracketed: false,
			isIP: false,
			ipVer: 0,
			port: port,
			tail: tail
		};
	}

	function isSelectorAtPrefix(s, i) {
		if (s.charAt(i) !== "@") {
			return false;
		}
		if (i !== 0 && s.charAt(i - 1) !== "[" && s.charAt(i - 1) !== "@") {
			return false;
		}
		var tail = s.slice(i);
		if (tail.indexOf("@ipv4") !== 0 && tail.indexOf("@ipv6") !== 0) {
			return false;
		}
		return i + 5 === s.length || ":]@/?#".indexOf(s.charAt(i + 5)) >= 0;
	}

	function splitAuthorityByUserinfoAt(s) {
		var segs = [];
		var start = 0;
		for (var i = 0; i < s.length; i++) {
			if (s.charAt(i) !== "@" || isSelectorAtPrefix(s, i)) {
				continue;
			}
			segs.push(s.slice(start, i));
			start = i + 1;
		}
		segs.push(s.slice(start));
		return segs;
	}

	// 检测本机直连选择器（local4/@ipv4/local6/@ipv6），与后端 splitLocalHostPort 对等。
	function detectNodeSelector(v) {
		var rest = v;
		var schemeMatch = rest.match(/^([a-zA-Z][a-zA-Z0-9+.\-]*):\/\//);
		if (schemeMatch) {
			if (schemeMatch[1].toLowerCase() !== "http") {
				return "agent";
			}
			rest = rest.slice(schemeMatch[0].length);
		}
		var authority = rest;
		var tail = "";
		var cut = authority.search(/[\/?#]/);
		if (cut >= 0) {
			tail = authority.slice(cut);
			authority = authority.slice(0, cut);
		}
		if (!isValidTail(tail)) {
			return "agent";
		}
		var atSegments = splitAuthorityByUserinfoAt(authority);
		if (atSegments.length !== 1) {
			return "agent";
		}
		var hostSeg = atSegments[0];
		if (!hostSeg) {
			return "agent";
		}
		if (hostSeg.charAt(0) === "[") {
			var end = hostSeg.indexOf("]");
			if (end < 0) {
				return "agent";
			}
			var inner = hostSeg.slice(1, end);
			var after = hostSeg.slice(end + 1);
			if (inner !== "local6" && inner !== "@ipv6") {
				return "agent";
			}
			if (after !== "") {
				if (after.charAt(0) !== ":" || !isValidPort(after.slice(1))) {
					return "agent";
				}
			}
			return "v6";
		}
		var offset = hostSeg.charAt(0) === "@" ? 1 : 0;
		var colonIdx = hostSeg.slice(offset).indexOf(":");
		var host = hostSeg;
		if (colonIdx >= 0) {
			var portCut = offset + colonIdx;
			host = hostSeg.slice(0, portCut);
			var port = hostSeg.slice(portCut + 1);
			if (!isValidPort(port)) {
				return "agent";
			}
		}
		if (host === "local4" || host === "@ipv4") {
			return "v4";
		}
		if (host === "local6" || host === "@ipv6") {
			return "v6";
		}
		return "agent";
	}

	function detectMode(value) {
		var v = String(value || "").trim();
		if (!v) {
			return "agent";
		}
		var schemeMatch = v.match(/^([a-zA-Z][a-zA-Z0-9+.\-]*):\/\//);
		if (schemeMatch && parseCustomScheme(schemeMatch[1].toLowerCase())) {
			return parseCustomTarget(v) ? "custom" : "agent";
		}
		return detectNodeSelector(v);
	}

	function formatCustomTarget(parsed, type, state, keepBarePort) {
		if (parsed.port) {
			state.lastPort = parsed.port;
		}
		if (parsed.tail) {
			state.lastTail = parsed.tail;
		}
		var rtt = type === "tcp" ? parsed.rtt : false;
		state.family = parsed.family;
		state.rtt = rtt;
		var prefix = buildCustomScheme(parsed.family, rtt) + "://";
		var hostPart = parsed.bracketed ? ("[" + parsed.host + "]") : parsed.host;
		if (type === "icmp") {
			return prefix + hostPart;
		}
		if (type === "tcp") {
			var tcpPort = parsed.port || (keepBarePort ? "" : (state.lastPort || "80"));
			return prefix + hostPart + (tcpPort ? ":" + tcpPort : "");
		}
		var httpPort = parsed.port || state.lastPort;
		var httpTail = parsed.tail || state.lastTail || "/";
		if (httpTail.charAt(0) !== "/" && httpTail.charAt(0) !== "?" && httpTail.charAt(0) !== "#") {
			httpTail = "/" + httpTail;
		}
		return prefix + hostPart + (httpPort ? ":" + httpPort : "") + httpTail;
	}

	function tryWrapExternalTarget(raw, type, state) {
		var s = String(raw || "").trim();
		if (!s || detectNodeSelector(s) !== "agent") {
			return null;
		}
		var schemeMatch = s.match(/^([a-zA-Z][a-zA-Z0-9+.\-]*):\/\//);
		if (schemeMatch) {
			if (schemeMatch[1].toLowerCase() !== "http") {
				return null;
			}
			s = s.slice(schemeMatch[0].length);
		}
		var v6 = parseIPv6Groups(s);
		if (v6 && !isIPv4MappedV6(v6) && isPublicProbeIPv6(v6)) {
			s = "[" + s + "]";
		}
		var parsed = parseCustomTarget("local://" + s);
		if (!parsed) {
			return null;
		}
		return formatCustomTarget(parsed, type, state, true);
	}

	// 定位表单中的 Target 输入框：
	//   - 新建表单：input[name="ping_target"]
	//   - 编辑表单：无 name，取 Type 下拉之后的第一个文本输入框
	function findTargetInput(form) {
		var named = form.querySelector('input[name="ping_target"]');
		if (named) {
			return named;
		}
		var inputs = Array.prototype.slice.call(
			form.querySelectorAll('input:not([type="hidden"])'));
		var textInputs = inputs.filter(function (el) {
			return !el.type || el.type === "text";
		});
		return textInputs.length >= 2 ? textInputs[1] : null;
	}

	function styleToggleButton(btn, active, disabled) {
		btn.setAttribute("data-active", active ? "1" : "0");
		btn.setAttribute("data-disabled", disabled ? "1" : "0");
		btn.disabled = !!disabled;
		btn.style.fontWeight = active ? "600" : "400";
		btn.style.opacity = disabled ? "0.45" : "1";
		btn.style.cursor = disabled ? "not-allowed" : "pointer";
		btn.style.background = active
			? "var(--accent-a4, rgba(0,0,0,.08))"
			: "transparent";
	}

	function syncActive(bar, customBar, mode, type, state) {
		bar.setAttribute("data-active-mode", mode);
		Array.prototype.forEach.call(bar.querySelectorAll("button"), function (btn) {
			var active = btn.getAttribute("data-mode") === mode;
			styleToggleButton(btn, active, false);
		});
		if (!customBar) {
			return;
		}
		var showCustom = mode === "custom";
		customBar.setAttribute("data-visible", showCustom ? "1" : "0");
		customBar.setAttribute("data-active-family", state.family);
		customBar.setAttribute("data-active-rtt", state.rtt ? "1" : "0");
		customBar.style.display = showCustom ? "flex" : "none";
		var tcpOnly = type !== "tcp";
		Array.prototype.forEach.call(customBar.querySelectorAll("button"), function (btn) {
			var fam = btn.getAttribute("data-custom-family");
			if (fam) {
				styleToggleButton(btn, state.family === fam, false);
				return;
			}
			if (btn.getAttribute("data-custom-rtt") === "1") {
				styleToggleButton(btn, !tcpOnly && state.rtt, tcpOnly);
			}
		});
	}

	function mountBar(form) {
		if (!form || form.querySelector("[" + BAR_ATTR + "]")) {
			return;
		}
		var input = findTargetInput(form);
		if (!input) {
			warnTargetMissing();
			return;
		}
		input.setAttribute(INPUT_ATTR, "1");

		var state = {
			family: "auto",
			rtt: false,
			lastPort: "",
			lastTail: ""
		};

		var bar = document.createElement("div");
		bar.setAttribute(BAR_ATTR, "1");
		bar.setAttribute("role", "group");
		bar.setAttribute("aria-label", "探测方式");
		bar.style.cssText =
			"display:flex;gap:4px;flex-wrap:wrap;font-weight:400;margin:2px 0;";

		var customBar = document.createElement("div");
		customBar.setAttribute(CUSTOM_BAR_ATTR, "1");
		customBar.setAttribute("role", "group");
		customBar.setAttribute("aria-label", "自定义目标选项");
		customBar.style.cssText =
			"display:none;gap:4px;flex-wrap:wrap;font-weight:400;margin:2px 0 4px 0;";

		var btnCss =
			"flex:1 1 auto;min-width:110px;padding:4px 8px;font-size:12px;" +
			"border:1px solid var(--gray-a6,#8884);border-radius:6px;cursor:pointer;" +
			"background:transparent;color:inherit;line-height:1.4;";

		var subBtnCss =
			"flex:1 1 auto;min-width:90px;padding:3px 8px;font-size:12px;" +
			"border:1px dashed var(--gray-a6,#8884);border-radius:6px;cursor:pointer;" +
			"background:transparent;color:inherit;line-height:1.35;";

		Object.keys(MODES).forEach(function (mode) {
			var btn = document.createElement("button");
			btn.type = "button";
			btn.setAttribute("data-mode", mode);
			btn.textContent = MODES[mode].label;
			if (mode === "agent") {
				btn.title = "由节点探测手动填写的目标地址（原版语义）";
			} else if (mode === "custom") {
				btn.title = "服务端本机直接探测指定的公网域名/IP（支持 DDNS 与 TCP +rtt 穿透中转）";
			} else {
				btn.title = "服务端直接探测节点自报的公网 " +
					(mode === "v4" ? "IPv4" : "IPv6") + " 地址";
			}
			btn.style.cssText = btnCss;
			btn.addEventListener("click", function (ev) {
				ev.preventDefault();
				var type = currentType(form);
				var prevMode = bar.getAttribute("data-active-mode");
				if (mode === "v4" || mode === "v6") {
					syncActive(bar, customBar, mode, type, state);
					setInputValue(input, valueFor(type, mode));
					syncActive(bar, customBar, mode, type, state);
					return;
				}
				if (mode === "custom") {
					var existing = parseCustomTarget(input.value);
					if (existing) {
						var normalized = formatCustomTarget(existing, type, state, true);
						syncActive(bar, customBar, "custom", type, state);
						setInputValue(input, normalized);
						syncActive(bar, customBar, "custom", type, state);
						return;
					}
					var bare = parseBareCustomPrefix(input.value);
					if (bare && prevMode === "custom") {
						state.family = bare.family;
						state.rtt = type === "tcp" ? bare.rtt : false;
						var nextPrefix = buildCustomScheme(state.family, state.rtt) + "://";
						syncActive(bar, customBar, "custom", type, state);
						setInputValue(input, nextPrefix);
						input.focus();
						syncActive(bar, customBar, "custom", type, state);
						return;
					}
					var wrapped = tryWrapExternalTarget(input.value, type, state);
					if (wrapped) {
						syncActive(bar, customBar, "custom", type, state);
						setInputValue(input, wrapped);
						syncActive(bar, customBar, "custom", type, state);
						return;
					}
					state.family = "auto";
					state.rtt = false;
					syncActive(bar, customBar, "custom", type, state);
					setInputValue(input, "local://");
					input.focus();
					syncActive(bar, customBar, "custom", type, state);
					return;
				}
				// mode === "agent"
				var shouldClear = detectMode(input.value) !== "agent" ||
					(prevMode === "custom" && parseBareCustomPrefix(input.value) !== null);
				syncActive(bar, customBar, "agent", type, state);
				if (shouldClear) {
					setInputValue(input, "");
					input.focus();
				}
				syncActive(bar, customBar, "agent", type, state);
			});
			bar.appendChild(btn);
		});

		CUSTOM_FAMILIES.forEach(function (item) {
			var fBtn = document.createElement("button");
			fBtn.type = "button";
			fBtn.setAttribute("data-custom-family", item.key);
			fBtn.textContent = item.label;
			fBtn.style.cssText = subBtnCss;
			fBtn.addEventListener("click", function (ev) {
				ev.preventDefault();
				var type = currentType(form);
				state.family = item.key;
				if (type !== "tcp") {
					state.rtt = false;
				}
				var parsed = parseCustomTarget(input.value);
				if (parsed) {
					if (parsed.isIP &&
						((item.key === "v4" && parsed.ipVer === 6) ||
							(item.key === "v6" && parsed.ipVer === 4))) {
						var resetPrefix = buildCustomScheme(item.key, state.rtt) + "://";
						syncActive(bar, customBar, "custom", type, state);
						setInputValue(input, resetPrefix);
						input.focus();
						syncActive(bar, customBar, "custom", type, state);
						return;
					}
					parsed.family = item.key;
					var updated = formatCustomTarget(parsed, type, state, true);
					syncActive(bar, customBar, "custom", type, state);
					setInputValue(input, updated);
					syncActive(bar, customBar, "custom", type, state);
					return;
				}
				var prefixOnly = buildCustomScheme(item.key, state.rtt) + "://";
				syncActive(bar, customBar, "custom", type, state);
				setInputValue(input, prefixOnly);
				input.focus();
				syncActive(bar, customBar, "custom", type, state);
			});
			customBar.appendChild(fBtn);
		});

		var rttBtn = document.createElement("button");
		rttBtn.type = "button";
		rttBtn.setAttribute("data-custom-rtt", "1");
		rttBtn.textContent = "穿透中转（+rtt · 仅 TCP）";
		rttBtn.title = "TCP 建连后发送轻量探测载荷并等待后端响应首字节/EOF，测量中转入口到后端的真实 RTT";
		rttBtn.style.cssText = subBtnCss;
		rttBtn.addEventListener("click", function (ev) {
			ev.preventDefault();
			var type = currentType(form);
			if (type !== "tcp") {
				return;
			}
			var nextRTT = !state.rtt;
			state.rtt = nextRTT;
			var parsed = parseCustomTarget(input.value);
			if (parsed) {
				parsed.rtt = nextRTT;
				var updated = formatCustomTarget(parsed, "tcp", state, true);
				syncActive(bar, customBar, "custom", "tcp", state);
				setInputValue(input, updated);
				syncActive(bar, customBar, "custom", "tcp", state);
				return;
			}
			var bare = parseBareCustomPrefix(input.value);
			var fam = bare ? bare.family : state.family;
			state.family = fam;
			var nextPrefix = buildCustomScheme(fam, nextRTT) + "://";
			syncActive(bar, customBar, "custom", "tcp", state);
			setInputValue(input, nextPrefix);
			input.focus();
			syncActive(bar, customBar, "custom", "tcp", state);
		});
		customBar.appendChild(rttBtn);

		var anchor = input.parentElement || input;
		anchor.parentElement.insertBefore(bar, anchor);
		anchor.parentElement.insertBefore(customBar, anchor);

		// Type 变化联动改写 Target，并在非 TCP 时自动剥离和禁用 +rtt。
		var trigger = form.querySelector('button[role="combobox"]');
		if (trigger && window.MutationObserver) {
			var typeObserver = new MutationObserver(function () {
				var type = currentType(form);
				var mode = bar.getAttribute("data-active-mode");
				if (mode === "v4" || mode === "v6") {
					setInputValue(input, valueFor(type, mode));
					syncActive(bar, customBar, mode, type, state);
					return;
				}
				if (mode === "custom") {
					var parsed = parseCustomTarget(input.value);
					if (parsed) {
						var rewritten = formatCustomTarget(parsed, type, state, false);
						setInputValue(input, rewritten);
						syncActive(bar, customBar, "custom", type, state);
						return;
					}
					var bare = parseBareCustomPrefix(input.value);
					if (bare) {
						state.family = bare.family;
						state.rtt = type === "tcp" ? bare.rtt : false;
						setInputValue(input, buildCustomScheme(state.family, state.rtt) + "://");
						syncActive(bar, customBar, "custom", type, state);
						return;
					}
				}
				syncActive(bar, customBar, mode || "agent", type, state);
			});
			typeObserver.observe(trigger, {
				childList: true,
				subtree: true,
				characterData: true
			});
		}

		// 用户手动编辑输入框时实时重算探测方式；在 custom 激活态下退格到裸 local*:// 前缀时保持子栏展开。
		input.addEventListener("input", function () {
			var type = currentType(form);
			var prevMode = bar.getAttribute("data-active-mode");
			var parsed = parseCustomTarget(input.value);
			if (parsed) {
				state.family = parsed.family;
				state.rtt = parsed.rtt;
				if (parsed.port) {
					state.lastPort = parsed.port;
				}
				if (parsed.tail) {
					state.lastTail = parsed.tail;
				}
				syncActive(bar, customBar, "custom", type, state);
				return;
			}
			var bare = parseBareCustomPrefix(input.value);
			if (prevMode === "custom" && bare) {
				state.family = bare.family;
				state.rtt = bare.rtt;
				syncActive(bar, customBar, "custom", type, state);
				return;
			}
			var m = detectMode(input.value);
			syncActive(bar, customBar, m, type, state);
		});

		// 首次挂载同步初始模式与缓存（打开已有任务的编辑弹窗可直接切换 Type）。
		var initType = currentType(form);
		var initParsed = parseCustomTarget(input.value);
		var initialMode = initParsed ? "custom" : detectMode(input.value);
		if (initParsed) {
			state.family = initParsed.family;
			state.rtt = initParsed.rtt;
			if (initParsed.port) {
				state.lastPort = initParsed.port;
			}
			if (initParsed.tail) {
				state.lastTail = initParsed.tail;
			}
		}
		syncActive(bar, customBar, initialMode, initType, state);
	}

	function scan(root) {
		try {
			var forms = (root || document).querySelectorAll(
				'.km-pingtask-task-form form, form:has(input[name="ping_target"])');
			Array.prototype.forEach.call(forms, mountBar);
		} catch (e) {
			// :has 不支持或结构不符时静默降级。
			try {
				Array.prototype.forEach.call(
					document.querySelectorAll(".km-pingtask-task-form form"),
					mountBar);
			} catch (e2) { /* silent */ }
		}
	}

	if (document.readyState === "loading") {
		document.addEventListener("DOMContentLoaded", function () { scan(); });
	} else {
		scan();
	}
	if (window.MutationObserver) {
		new MutationObserver(function () { scan(); })
			.observe(document.body, { childList: true, subtree: true });
	}
})();
