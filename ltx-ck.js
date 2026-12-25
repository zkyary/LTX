// LTX Cookie 捕获（Surge）
// http-request 触发时保存原站请求头 Cookie；面板触发时展示已保存值。
const KEY = "ltx_cookie_capture";
if (typeof $request !== "undefined" && $request.headers) {
  const h = $request.headers;
  const ck = h.Cookie || h.cookie || "";
  if (ck && ck.length > 10) {
    const old = $persistentStore.read(KEY);
    if (old !== ck) {
      $persistentStore.write(ck, KEY);
      $notification.post("LTX Cookie 已更新", "长按通知复制，或打开 Surge 面板查看", ck);
    }
  }
  $done({});
} else {
  const ck = $persistentStore.read(KEY) || "尚未捕获：先开启模块，Safari 打开原站过验证刷新一次";
  $done({ title: "LTX Cookie", content: ck, icon: "key.fill", "icon-color": "#7C5CFF" });
}
