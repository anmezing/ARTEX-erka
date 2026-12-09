"use client";

import * as React from "react";

import { useRouter } from "next/navigation";
import { Loader2Icon, RocketIcon } from "lucide-react";
import { toast } from "sonner";

import { api } from "@/lib/api";

/**
 * 一键 VAPT 发起页。
 *
 * 目标：让不熟悉工具与提示词的人，填几个格子就能发起一次完整的 VAPT
 *（白盒 / 移动端 / 黑盒），不用记 repo_audit、mobile_scan、nuclei_scan 这些名字。
 *
 * 提交时把它翻译成两段文本：
 *   goal        —— 资产入口（缺省 "完成安全测试"）
 *   description —— 结构化素材 + 约束 + 执行要求（agent 侧由 full-vapt skill 解析）
 */
export default function QuickstartPage() {
  const router = useRouter();
  const [targets, setTargets] = React.useState("");
  const [repo, setRepo] = React.useState("");
  const [mobile, setMobile] = React.useState("");
  const [accounts, setAccounts] = React.useState("");
  const [extra, setExtra] = React.useState("");
  const [name, setName] = React.useState("");
  const [readOnly, setReadOnly] = React.useState(true);
  const [rateLimit, setRateLimit] = React.useState(true);
  const [includeSub, setIncludeSub] = React.useState(false);
  const [noBlackBox, setNoBlackBox] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);

  const buildDescription = React.useCallback(() => {
    const lines: string[] = [];
    const t = targets.trim();
    if (t) lines.push(`目标: ${t}${includeSub ? "（含子域）" : ""}`);
    if (repo.trim()) lines.push(`仓库: ${repo.trim()}`);
    if (mobile.trim()) lines.push(`移动端: ${mobile.trim()}`);
    if (accounts.trim()) lines.push(`账号: ${accounts.trim()}`);
    if (extra.trim()) lines.push(`附加说明: ${extra.trim()}`);

    const constraints: string[] = [];
    if (readOnly) constraints.push("只读优先，禁止修改/删除数据");
    if (rateLimit) constraints.push("请求速率 ≤5 req/s");
    if (t) constraints.push("仅限上述资产，不横向到范围外");
    if (noBlackBox) constraints.push("不做黑盒扫描（nuclei/dir_brute/nmap），只做源码与移动端");
    if (constraints.length) lines.push(`约束: ${constraints.join("；")}`);

    lines.push("");
    lines.push("要求：按 full-vapt 流程执行，汇总时每条发现给「资产/接口 + 证据(含数字) + 影响 + 修复」。");
    return lines.join("\n");
  }, [targets, repo, mobile, accounts, extra, readOnly, rateLimit, includeSub, noBlackBox]);

  const description = buildDescription();

  async function submit() {
    const hasAnything = targets.trim() || repo.trim() || mobile.trim();
    if (!hasAnything) {
      toast.error("至少填一项：目标 / 仓库 / 移动端包");
      return;
    }
    setSubmitting(true);
    try {
      const goal = targets.trim() || repo.trim() || mobile.trim();
      const task = await api.createTask({
        name: name.trim() || undefined,
        goal,
        description,
      });
      toast.success("任务已创建");
      router.push(`/function/tasks/detail?id=${encodeURIComponent(task.id)}`);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "创建失败");
    } finally {
      setSubmitting(false);
    }
  }

  const field = "w-full rounded-md border border-border bg-background px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-ring";
  const label = "mb-1.5 block text-sm font-medium";
  const hint = "ml-1 text-xs font-normal text-muted-foreground";

  return (
    <div className="mx-auto max-w-3xl space-y-4 p-4">
      <div>
        <h1 className="flex items-center gap-2 text-lg font-semibold">
          <RocketIcon className="size-5" />
          一键 VAPT
        </h1>
        <p className="mt-1 text-sm text-muted-foreground">
          填素材 → 发起任务。仓库走静态审计，IPA/APK 走移动端静态分析，域名走黑盒探测，账号用于越权与业务面验证。
        </p>
      </div>

      <div className="space-y-4 rounded-lg border border-border bg-card p-4">
        <div>
          <label className={label}>
            目标<span className={hint}>域名 / URL / IP:端口，多个用逗号分隔</span>
          </label>
          <input
            className={field}
            value={targets}
            onChange={(e) => setTargets(e.target.value)}
            placeholder="https://app.example.com, 192.168.1.10:8080"
          />
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className={label}>
              仓库<span className={hint}>git 地址或 /w/ 路径</span>
            </label>
            <input
              className={field}
              value={repo}
              onChange={(e) => setRepo(e.target.value)}
              placeholder="https://github.com/example/backend"
            />
          </div>
          <div>
            <label className={label}>
              移动端包<span className={hint}>先传到工作空间</span>
            </label>
            <input
              className={field}
              value={mobile}
              onChange={(e) => setMobile(e.target.value)}
              placeholder="/w/app-release.ipa"
            />
          </div>
        </div>

        <div>
          <label className={label}>
            账号<span className={hint}>用户名:密码，多个用逗号；没有就留空</span>
          </label>
          <input
            className={field}
            value={accounts}
            onChange={(e) => setAccounts(e.target.value)}
            placeholder="user1:Passw0rd, user2:Passw0rd"
          />
        </div>

        <div>
          <label className={label}>
            附加说明<span className={hint}>可选：业务背景、已知信息、重点关注</span>
          </label>
          <textarea
            className={`${field} min-h-16`}
            value={extra}
            onChange={(e) => setExtra(e.target.value)}
            placeholder="例：后台管理端需要登录后测；已知有 32 个角色，重点看越权。"
          />
        </div>
      </div>

      <div className="rounded-lg border border-border bg-card p-4">
        <div className="mb-2 text-sm font-medium">约束</div>
        <div className="flex flex-wrap gap-4 text-sm">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={readOnly} onChange={(e) => setReadOnly(e.target.checked)} />
            只读优先，禁止改/删数据
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={rateLimit} onChange={(e) => setRateLimit(e.target.checked)} />
            速率 5 req/s
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={includeSub} onChange={(e) => setIncludeSub(e.target.checked)} />
            目标含子域
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={noBlackBox} onChange={(e) => setNoBlackBox(e.target.checked)} />
            只做白盒/移动端
          </label>
        </div>
      </div>

      <div className="rounded-lg border border-border bg-card p-4">
        <div className="mb-2 flex items-center justify-between">
          <div className="text-sm font-medium">将发送给 Agent 的描述</div>
          <button
            type="button"
            className="text-xs text-muted-foreground hover:text-foreground"
            onClick={() => {
              navigator.clipboard?.writeText(description);
              toast.success("已复制");
            }}
          >
            复制
          </button>
        </div>
        <pre className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md bg-muted/40 p-3 text-xs leading-relaxed">
          {description || "（填了素材后这里会显示）"}
        </pre>
      </div>

      <div className="flex items-center gap-3">
        <input
          className={`${field} flex-1`}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="任务名称（可留空，自动生成）"
        />
        <button
          type="button"
          disabled={submitting}
          onClick={submit}
          className="inline-flex items-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground disabled:opacity-60"
        >
          {submitting ? <Loader2Icon className="size-4 animate-spin" /> : <RocketIcon className="size-4" />}
          {submitting ? "创建中…" : "创建任务"}
        </button>
      </div>

      <p className="text-xs text-muted-foreground">
        提示：私有仓库把代码传到「工作空间」后填 <code>/w/路径</code>；APK/IPA 同样先上传。
        跑完在「发现」页看结果，报告用 <code>scripts/vapt_docx.py</code> 生成。
      </p>
    </div>
  );
}

