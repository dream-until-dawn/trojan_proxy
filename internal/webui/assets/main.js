import { login, logout, request } from "./auth.js";

const form = document.querySelector("#login-form");
const message = document.querySelector("#message");
const submit = document.querySelector("#submit");
const method = document.querySelector("#method");
const verification = document.querySelector("#verification");
const root = document.querySelector("#workspace");
let closing = false;
let ready;

// 每个受保护模块在顶层完成绑定后注册自己的启动函数。没有全局会话或动态求值。
export function register(start) {
  ready(start);
}

function mountModule(source) {
  return new Promise((resolve, reject) => {
    const script = document.createElement("script");
    script.type = "module";
    script.textContent = source;
    const fail = () => reject(new Error("页面资源不完整，请刷新重试。"));
    const timer = setTimeout(fail, 6000);
    ready = start => { clearTimeout(timer); resolve(start); };
    script.onerror = fail;
    root.append(script);
  });
}

// 整页释放模块、轮询、表单草稿和内存令牌，避免切换会话后沿用上次状态。
async function closeWorkspace(revoke) {
  if (closing) return;
  closing = true;
  root.replaceChildren();
  document.querySelector("#login-panel").hidden = false;
  submit.disabled = true;
  message.textContent = revoke ? "正在退出…" : "会话已过期，请重新登录。";
  try { if (revoke) await logout(); }
  finally { location.reload(); }
}
document.addEventListener("authentication-expired", () => closeWorkspace(false));
window.addEventListener("pagehide", () => { root.replaceChildren(); form.reset(); });
window.addEventListener("pageshow", event => { if (event.persisted) location.reload(); });

function updateMethod() {
  const otp = method.value === "otp";
  verification.value = "";
  verification.inputMode = otp ? "numeric" : "text";
  verification.placeholder = otp ? "6 位动态验证码" : "输入未使用的恢复码";
  document.querySelector("#verify-label").textContent = otp ? "动态验证码" : "一次性恢复码";
}
method.addEventListener("change", updateMethod);
updateMethod();

form.addEventListener("submit", async event => {
  event.preventDefault();
  if (submit.disabled) return;
  submit.disabled = true;
  message.textContent = "正在验证…";
  let signedIn = false;
  try {
    await login(document.querySelector("#password").value, method.value, verification.value.trim());
    signedIn = true;
    form.reset();
    updateMethod();
    const data = await request("/api/workspace");
    // 仅插入由镜像内置的固定模板，所有运行数据由模块用 textContent 填写。
    const template = document.createElement("template");
    template.innerHTML = data.html;
    const style = document.createElement("style");
    style.textContent = data.css;
    root.replaceChildren(style, template.content);
    const starts = [];
    for (const source of data.modules) starts.push(await mountModule(source));
    const status = await request("/api/status");
    document.querySelector("#status").textContent = status.scope;
    document.querySelector("#logout").addEventListener("click", () => closeWorkspace(true));
    document.querySelector("#dashboard").hidden = false;
    document.querySelector("#login-panel").hidden = true;
    for (const start of starts) {
      if (closing) return;
      await start();
    }
    message.textContent = "";
  } catch (error) {
    if (signedIn) { await closeWorkspace(true); return; }
    message.textContent = error.message;
    verification.value = "";
    verification.focus();
  } finally { if (!closing) submit.disabled = false; }
});
