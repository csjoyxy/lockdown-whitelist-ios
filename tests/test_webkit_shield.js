const assert = require("assert");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const checker = require("../scripts/webkit_shield_check.js");

const ROOT = path.resolve(__dirname, "..");
const REPO_SLUG = "csjoyxy/lockdown-whitelist-ios";

function sha256(str) {
  return crypto.createHash("sha256").update(str, "utf8").digest("hex");
}

function parseLpxSections(content) {
  const meta = {};
  const sections = {};
  let curSection = null;
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("#!")) {
      const idx = line.indexOf("=");
      if (idx > 0) {
        const k = line.slice(2, idx).trim();
        const v = line.slice(idx + 1).trim();
        meta[k] = v;
      }
      continue;
    }
    if (line.startsWith("#")) continue;
    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      curSection = secMatch[1];
      if (!sections[curSection]) sections[curSection] = [];
      continue;
    }
    if (curSection) {
      sections[curSection].push(line);
    }
  }
  return { meta, sections };
}

function compileRuleMatchers(ruleLines) {
  const domainSuffixSet = new Set();
  const exactDomainSet = new Set();
  const urlRegexes = [];
  const ipCidrs = new Set();
  const userAgents = new Set();

  for (const line of ruleLines) {
    const parts = line.split(",");
    const type = parts[0].trim();
    if (type === "DOMAIN-SUFFIX") {
      assert.strictEqual(parts[2].trim(), "REJECT", `Expected REJECT in: ${line}`);
      domainSuffixSet.add(parts[1].trim().toLowerCase());
    } else if (type === "DOMAIN") {
      assert.strictEqual(parts[2].trim(), "REJECT", `Expected REJECT in: ${line}`);
      exactDomainSet.add(parts[1].trim().toLowerCase());
    } else if (type === "URL-REGEX") {
      const action = parts[parts.length - 1].trim();
      assert.strictEqual(action, "REJECT", `Expected REJECT in: ${line}`);
      const pattern = parts.slice(1, -1).join(",");
      urlRegexes.push(new RegExp(pattern));
    } else if (type === "IP-CIDR") {
      assert.strictEqual(parts[2].trim(), "REJECT", `Expected REJECT in: ${line}`);
      ipCidrs.add(parts[1].trim());
    } else if (type === "USER-AGENT") {
      assert.strictEqual(parts[2].trim(), "REJECT", `Expected REJECT in: ${line}`);
      userAgents.add(parts[1].trim());
    } else {
      assert.fail(`Unexpected rule type in WebKit shield: ${line}`);
    }
  }

  function matchesUrl(testUrl) {
    const u = new URL(testUrl);
    const host = u.hostname.toLowerCase();
    if (exactDomainSet.has(host)) return true;
    const labels = host.split(".");
    for (let i = 0; i < labels.length - 1; i++) {
      const suf = labels.slice(i).join(".");
      if (domainSuffixSet.has(suf)) return true;
    }
    if (urlRegexes.some((re) => re.test(testUrl))) return true;
    return false;
  }

  return { domainSuffixSet, exactDomainSet, urlRegexes, ipCidrs, userAgents, matchesUrl };
}

async function runTests() {
  // 1. 校验两个 .lpx 的 #!homepage 与 #!source SHA-256 与专用仓库 GitHub raw 地址完全一致
  for (const fileName of ["ios_webkit_shield.lpx", "ios_security_doh.lpx"]) {
    const content = fs.readFileSync(path.join(ROOT, fileName), "utf8");
    const { meta } = parseLpxSections(content);
    assert(meta.name, `${fileName} missing #!name`);
    assert.strictEqual(meta.homepage, `https://github.com/${REPO_SLUG}`, `${fileName} unexpected #!homepage`);
    assert(meta.source, `${fileName} missing #!source`);
    const sources = meta.source.split(",").map((s) => s.trim());
    const expectedMain = sha256(`https://raw.githubusercontent.com/${REPO_SLUG}/main/${fileName}`);
    const expectedRefs = sha256(`https://raw.githubusercontent.com/${REPO_SLUG}/refs/heads/main/${fileName}`);
    assert(sources.includes(expectedMain), `${fileName} #!source missing main raw hash`);
    assert(sources.includes(expectedRefs), `${fileName} #!source missing refs/heads/main raw hash`);
  }
  console.log("✓ Loon #!source SHA-256 & #!homepage verification passed");

  // 2. 校验核心插件不改全局 DNS、不开启 MitM，且脚本指向本仓库
  const lpxPath = path.join(ROOT, "ios_webkit_shield.lpx");
  const lpxBytes = fs.statSync(lpxPath).size;
  assert(lpxBytes <= 1024 * 1024, `ios_webkit_shield.lpx too large: ${lpxBytes} bytes (> 1 MB)`);

  const shieldContent = fs.readFileSync(lpxPath, "utf8");
  const shield = parseLpxSections(shieldContent);
  assert(!shield.sections.General, "ios_webkit_shield.lpx must NOT override [General] DNS");
  assert(!shield.sections.Mitm, "ios_webkit_shield.lpx must NOT enable [Mitm]");
  assert(
    shield.sections.Script &&
      shield.sections.Script[0].includes(
        `https://raw.githubusercontent.com/${REPO_SLUG}/main/scripts/webkit_shield_check.js`
      ),
    "ios_webkit_shield.lpx [Script] must point to lockdown-whitelist-ios raw script URL"
  );

  const dohContent = fs.readFileSync(path.join(ROOT, "ios_security_doh.lpx"), "utf8");
  const doh = parseLpxSections(dohContent);
  assert(doh.sections.General && doh.sections.General[0].includes("security.cloudflare-dns.com/dns-query"));
  assert(doh.sections.General[0].includes("dns.quad9.net/dns-query"));
  assert(doh.sections.Host && doh.sections.Host.length === 2);
  console.log("✓ Plugin separation (core IOC zero-DNS vs optional Security DoH) passed");

  // 3. 验证 RFC 8484 Wireformat apple.com A 记录报文合法性
  const wireBuf = Buffer.from(checker.DNS_WIRE_APPLE_A, "base64url");
  assert.strictEqual(wireBuf.readUInt16BE(0), 0x0000, "RFC 8484 DNS ID should be 0");
  assert(wireBuf.includes(Buffer.from("\x05apple\x03com\x00")), "DNS wire query must encode apple.com");

  // 4. 规则一致性、体积上限、去重与 sync_manifest.json 门禁校验
  const listLines = fs
    .readFileSync(path.join(ROOT, "rules/ios_webkit_ioc.list"), "utf8")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));

  const pluginRulesWithoutCanary = shield.sections.Rule.filter(
    (l) => l !== "DOMAIN,canary.webkit-shield.invalid,REJECT"
  );
  assert.deepStrictEqual(
    pluginRulesWithoutCanary,
    listLines,
    "Rule mismatch between ios_webkit_shield.lpx and rules/ios_webkit_ioc.list"
  );
  assert.strictEqual(
    new Set(shield.sections.Rule).size,
    shield.sections.Rule.length,
    "Duplicate rules found in ios_webkit_shield.lpx"
  );
  assert.strictEqual(new Set(listLines).size, listLines.length, "Duplicate rules found in rules/ios_webkit_ioc.list");
  assert(
    listLines.length >= 1000 && listLines.length <= 15000,
    `Rule count ${listLines.length} out of expected [1000, 15000] bounds`
  );

  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "rules/sync_manifest.json"), "utf8"));
  assert(manifest && manifest.sources && manifest.sources.mvt, "sync_manifest.json missing sources.mvt");
  assert(
    manifest.sources.mvt.domains >= 500,
    `Expected >= 500 MVT synced domains, got ${manifest.sources.mvt.domains}`
  );
  console.log(
    `✓ Rule parity (${listLines.length} rules), ${(lpxBytes / 1024).toFixed(1)} KB size, dedup & sync_manifest.json verified`
  );

  // 5. 确保禁止拦截的任何保护根域或共享托管平台后缀都未出现在规则目标中
  const matcher = compileRuleMatchers(shield.sections.Rule);
  const listMatcher = compileRuleMatchers(listLines);
  const forbiddenTargets = [
    "pages.dev",
    "workers.dev",
    "github.io",
    "vercel.app",
    "netlify.app",
    "appspot.com",
    "firebaseio.com",
    "amazonaws.com",
    "trycloudflare.com",
    "duckdns.org",
    "google.com",
    "apple.com",
    "icloud.com",
    "taobao.com",
    "qq.com",
    "baidu.com",
    "bilibili.com",
    "alipay.com",
    "github.com",
    "cloudflare.com",
    "quad9.net",
  ];
  for (const target of forbiddenTargets) {
    assert(!matcher.domainSuffixSet.has(target), `Forbidden DOMAIN-SUFFIX target in plugin: ${target}`);
    assert(!matcher.exactDomainSet.has(target), `Forbidden DOMAIN target in plugin: ${target}`);
    assert(!listMatcher.domainSuffixSet.has(target), `Forbidden DOMAIN-SUFFIX target in list: ${target}`);
    assert(!listMatcher.exactDomainSet.has(target), `Forbidden DOMAIN target in list: ${target}`);
  }

  // 6. 验证恶意水坑 URL（含 MVT 自动同步指标）100% 命中拦截 & 正常国内外高频网站 0 误杀
  const maliciousSamples = [
    "https://mxbc-v2.tjbjdod.cn/static/analytics.html",
    "https://cdn.uacounter.com/stat.html",
    "http://aidm8it5hf1jmtj.xyz/details/show.html",
    "https://uawwydy3qas6ykv.xyz/ping",
    "http://198.51.100.42/details/new.js",
    "http://malicious-host.example/details/a1lib.js",
    "http://malicious-host.example/details/t20lib.js?v=1",
    "http://malicious-host.example/details/helion.js",
    "https://compromised-shop.example/assets/890fff603542c4b4de6508dcee41f73d8875a40f.js",
    "https://compromised-shop.example/js/73b26374b1c8df29c163775c2cd1f735ff6acd56.min.js",
    "http://k8m2p9x4q1w7z3r.xyz/check",
    "https://static.cdncounter.net/widgets.js?uhfiu27fajf2948fjfefaa42",
    "https://chainmate.top/",
    "https://compromised-news.example/stage/sbox0_main_18.4.js",
    "https://backuprabbit.com/stage2",
    "https://tagclick-cdn.com/loader.js",
    // Nov 2026 OPTIMJACK (Optimizely / Kissmetrics supply-chain Coruna & DarkSword cluster)
    "https://1688360.cc/track.js",
    "https://1688360.cc/card.php",
    "https://webshell.lol/payload.js",
    "https://linkforge.cc/gate",
    "https://eil786npto9u5bq.icu/JIUJIU888/weifile.html",
    "https://l7bcsnwc7nzr3uo.icu/api/iptj",
    "https://ios-hack.icu/A8/a.html",
    "https://any-mirror.example/JIUJIU888/index.js?t=1",
    // Third-party A/B experimentation & hijacked script CDNs
    "https://cdn.optimizely.com/js/123456789.js",
    "https://logx.optimizely.com/v1/events",
    "https://scripts.kissmetrics.com/abcdef.2.js",
    "https://cdn.storifyme.com/widgets/loader.js",
    "https://apv-launcher.minute.ly/api/launcher.js",
    "https://cdn.polyfill.io/v2/polyfill.min.js",
    // Auto-synced from MVT official indicators
    "https://0qx9g8ary2fzc5a.xyz/",
    "https://sahibndn.io/",
  ];
  for (const badUrl of maliciousSamples) {
    assert(matcher.matchesUrl(badUrl), `Plugin failed to block malicious URL: ${badUrl}`);
    assert(listMatcher.matchesUrl(badUrl), `Rule list failed to block malicious URL: ${badUrl}`);
  }

  const benignSamples = [
    "https://h5.m.taobao.com/mlapp/olist.html",
    "https://h5api.m.taobao.com/h5/mtop.cnwireless.cnlogistices.wap.query/1.0/",
    "https://www.taobao.com/",
    "https://www.alipay.com/",
    "https://www.jd.com/",
    "https://www.baidu.com/",
    "https://www.zhihu.com/",
    "https://www.douyin.com/",
    "https://www.weibo.com/",
    "https://www.qq.com/",
    "https://mp.weixin.qq.com/s/abcdefg123456",
    "https://www.bilibili.com/video/BV1xx411c7mD",
    "https://www.apple.com/cn/",
    "https://apps.apple.com/cn/app/id1373567447",
    "https://www.icloud.com/",
    "https://www.icloud.com.cn/",
    "https://www.google.com/",
    "https://sites.google.com/view/hello",
    "https://docs.google.com/forms/d/123",
    "https://www.youtube.com/",
    "https://x.com/",
    "https://t.me/LoonNews",
    "https://github.com/csjoyxy/lockdown-whitelist-ios",
    "https://my-site.github.io/",
    "https://docs.pages.dev/",
    "https://my-app.vercel.app/",
    "https://www.cloudflare.com/",
    "https://dns.quad9.net/dns-query",
    "https://www.binance.com/",
    "https://www.okx.com/",
    "https://metamask.io/",
    "https://www.ledger.com/",
    "https://www.paypal.com/",
    "https://stripe.com/",
    "https://www.amazon.com/",
    "https://www.microsoft.com/",
    "https://www.optimizely.com/insights/",
    "https://gitlab.com/explore",
    "https://zoom.us/download",
    "https://www.bbc.com/news",
    "https://www.cnn.com/",
    "https://chatgpt.com/",
    "https://claude.ai/new",
    "https://example.xyz/index.html",
    "https://abcd1234efgh567.xyz/app",
    "https://cdn.example.com/details/product.html",
  ];
  for (const goodUrl of benignSamples) {
    assert(!matcher.matchesUrl(goodUrl), `False positive on benign URL: ${goodUrl}`);
    assert(!listMatcher.matchesUrl(goodUrl), `False positive in list on benign URL: ${goodUrl}`);
  }
  console.log(
    `✓ Malicious exploit kit & auto-synced IOCs blocked (${maliciousSamples.length}/${maliciousSamples.length}) & benign sites untouched (${benignSamples.length}/${benignSamples.length}, 0 false positives)`
  );

  // 7. 自检脚本模拟运行测试（毫秒超时、HTTP/2 ALPN、DIRECT 直连、IP 回落与失败原因透出）
  const posted = [];
  const capturedOpts = [];
  global.$notification = {
    post: (title, subtitle, body) => posted.push({ title, subtitle, body }),
  };
  global.$httpClient = {
    get: (opts, cb) => {
      capturedOpts.push(opts);
      if (opts.url.includes("canary.webkit-shield.invalid")) {
        cb(new Error("Connection refused by Loon REJECT rule"), null, "");
      } else {
        cb(null, { status: 200 }, "dns-ok");
      }
    },
  };
  const res = await checker.runSelfCheck([true]);
  assert.strictEqual(res.canaryBlocked, true);
  assert.strictEqual(posted.length, 1);
  assert(posted[0].title.includes("自检通过"));
  assert(posted[0].body.includes("Cloudflare Security"));

  const canaryCalls = capturedOpts.filter((o) => o.url.includes("canary.webkit-shield.invalid"));
  assert.strictEqual(canaryCalls.length, 1);
  assert(canaryCalls[0].timeout >= 1000, `Canary timeout must be in ms (>=1000), got ${canaryCalls[0].timeout}`);
  assert(!canaryCalls[0].node, "Canary probe must NOT bypass Loon rule engine with node=DIRECT");

  const dohCalls = capturedOpts.filter((o) => !o.url.includes("canary.webkit-shield.invalid"));
  assert.strictEqual(dohCalls.length, 2);
  for (const call of dohCalls) {
    assert(call.timeout >= 1000, `DoH timeout must be in ms (>=1000), got ${call.timeout}`);
    assert.strictEqual(call.alpn, "h2", "DoH probe must request HTTP/2 (alpn=h2) for Quad9 compatibility");
    assert.strictEqual(call.node, "DIRECT", "DoH probe must bypass proxy nodes with node=DIRECT");
    assert.strictEqual(call["binary-mode"], true, "DoH probe must set binary-mode=true");
  }

  // Case B: Hostname DNS blocked on Cloudflare -> IP fallback succeeds; Quad9 both host & IP fail
  const postedFallback = [];
  global.$notification = {
    post: (title, subtitle, body) => postedFallback.push({ title, subtitle, body }),
  };
  global.$httpClient = {
    get: (opts, cb) => {
      if (opts.url.includes("canary.webkit-shield.invalid")) {
        cb("Rejected", null, "");
      } else if (opts.url.includes("security.cloudflare-dns.com")) {
        cb("DNS lookup failed", null, "");
      } else if (opts.url.includes("1.1.1.2")) {
        cb(null, { status: 200 }, new Uint8Array([0, 0]));
      } else if (opts.url.includes("dns.quad9.net") || opts.url.includes("9.9.9.9")) {
        cb("TLS handshake timeout", null, "");
      } else {
        cb("unexpected", null, "");
      }
    },
  };
  const resFallback = await checker.runSelfCheck([true]);
  assert.strictEqual(resFallback.canaryBlocked, true);
  assert.strictEqual(postedFallback.length, 1);
  assert(
    postedFallback[0].body.includes("IP 直连可用"),
    `Expected IP fallback notice in body: ${postedFallback[0].body}`
  );
  assert(
    postedFallback[0].body.includes("TLS handshake timeout"),
    `Expected concise error reason in body: ${postedFallback[0].body}`
  );
  console.log("✓ Self-check script simulation passed (ms timeout, H2 ALPN, DIRECT, IP fallback)");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
