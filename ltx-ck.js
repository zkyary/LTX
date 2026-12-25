// LTX Cookie 自动同步（Surge）：捕获原站请求头 Cookie，POST 到自己的 Worker。
// 模块参数填 worker（地址）与 token（ACCESS_TOKEN）；通知不带 cookie 值。
const KEY = "ltx_cookie_capture";
function parseArgument() {
  const out = {};
  const raw = typeof $argument !== "undefined" ? String($argument || "") : "";
  for (const part of raw.split("&")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
if (typeof $request !== "undefined" && $request.headers) {
  const h = $request.headers;
  const ck = h.Cookie || h.cookie || "";
  const args = parseArgument();
  if (ck && ck.length > 10 && args.worker && args.token) {
    const old = $persistentStore.read(KEY);
    if (old !== ck) {
      $httpClient.post({
        url: args.worker.replace(/\/+$/, "") + "/cookie-sync",
        headers: { "Authorization": "Bearer " + args.token, "Content-Type": "application/json" },
        body: JSON.stringify({ cookie: ck })
      }, function (err, resp) {
        if (!err && resp && resp.status === 200) {
          $persistentStore.write(ck, KEY);
          $notification.post("LTX Cookie 已同步", "已自动同步到 Worker，Rex 无需粘贴", "");
        } else {
          $notification.post("LTX Cookie 同步失败", "检查模块参数 worker 地址与 token", "");
        }
        $done({});
      });
    } else $done({});
  } else $done({});
} else {
  const has = !!$persistentStore.read(KEY);
  $done({ title: "LTX Cookie", content: has ? "已捕获并同步到 Worker" : "尚未捕获：开启模块后 Safari 打开原站过验证刷新一次", icon: "key.fill", "icon-color": "#7C5CFF" });
}
