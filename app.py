#!/usr/bin/env python3
"""AegisAgent v2 · 合规防火墙 — deterministic contract/tender/merchant checker.

Zero dependencies, offline. Engine: ClauseCheck (29 tests).
Rule packs fused from: CUAD clause taxonomy, CLAUDETTE unfair-terms classes,
Common Paper benchmarks, Chinese statute hard caps (民法典/招投标法实施条例),
TenderGuard tender rules, Gemini 3-round co-creation (weak-rule pruning).

Web:  python3 app.py [port]              -> http://127.0.0.1:8765
CLI:  python3 app.py check --pack contract samples/contract_bad.txt
      python3 app.py check --pack tender --json samples/tender_good.txt
"""
import argparse, json, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from clausecheck import (Evidence, Report, RuleResult, check_document,
                         expand_inputs, format_html, format_html_batch,
                         reports_to_sarif, rules_fingerprint)

def R(rid, rtype, weight, advice, source, severity="error", **kw):
    d = {"id": rid, "type": rtype, "weight": weight, "advice": advice,
         "source": source, "severity": severity}
    d.update(kw); return d

CONTRACT = [
 R("合同主体","required_regex",3,"写明双方名称、住所/统一社会信用代码","民法典470条",pattern=r"(甲方|委托方).{0,60}(统一社会信用代码|住所)"),
 R("服务标的","required_regex",3,"写明服务内容/标的、数量与质量标准","民法典470条",pattern=r"服务内容|工作内容|标的"),
 R("合同金额","required_regex",4,"写明合同总价数字金额","民法典470条",pattern=r"(合同总价|总金额|服务费).{0,15}[0-9,]+(\.\d+)?\s*元"),
 R("金额大写","required_regex",2,"金额同时写中文大写，防篡改","行业惯例",severity="warning",pattern=r"人民币[零壹贰叁肆伍陆柒捌玖拾佰仟万亿圆整]+"),
 R("付款期限","required_regex",4,"写明付款触发条件与天数（如验收后15日）","Common Paper基准30天",pattern=r"付款.{0,20}\d+\s*(日|天)|\d+\s*(日|天)内付款"),
 R("验收期限","required_regex",3,"写明验收期限与验收标准","CUAD验收条款",pattern=r"验收.{0,25}\d+\s*(日|天)"),
 R("逾期视为验收","forbidden_regex",3,"删除逾期未验收视为合格，或拉长验收期","CLAUDETTE霸王条款",severity="warning",pattern=r"逾期.{0,12}视为验收合格"),
 R("违约责任","required_phrase",4,"必须有违约责任条款","民法典577条",phrase="违约责任"),
 R("违约金畸高","forbidden_regex",3,"每日违约金比例建议≤0.5%，畸高可被调减且显失公平","民法典585条",severity="warning",pattern=r"每日[^%\d]{0,8}违约金[^%\d]{0,12}(?<![\d.])(?:0\.(?:[6-9]\d*|5\d*[1-9]\d*)|[1-9](?:\.\d+)?|\d{2,}(?:\.\d+)?)\s*%"),
 R("责任上限","required_regex",5,"加责任/赔偿上限（如不超过合同总价）","Common Paper:96%为1倍费用",pattern=r"责任上限|赔偿上限|不超过合同总价"),
 R("无限责任","forbidden_regex",5,"删除全部/一切损失表述，改上限封顶","CUAD责任条款",pattern=r"无限责任|全部损失|一切损失"),
 R("自动续费","forbidden_regex",4,"删除自动续费，或加提前30日通知+可退出","Common Paper续约通知30天",pattern=r"(?<!不)(?<!不会)(?<!禁止)(?<!不得)(?<!严禁)(?<!无)自动续费"),
 R("单方变更","forbidden_regex",4,"变更须双方书面同意","CLAUDETTE单方变更",pattern=r"甲方有权单方(变更|修改|调整)"),
 R("单方解除","forbidden_regex",3,"解除权应对等并设通知期","CLAUDETTE单方解除",severity="warning",pattern=r"甲方有权(随时|单方)解除"),
 R("最终解释权","forbidden_regex",3,"格式条款最终解释权条款无效，删除","民法典496-498条",pattern=r"最终解释权归|本合同最终解释权"),
 R("默示同意","forbidden_regex",3,"删除逾期未回复视为同意","CLAUDETTE默示同意",severity="warning",pattern=r"逾期未.{0,12}视为同意"),
 R("知识产权","required_regex",3,"写明成果知识产权/著作权归属与许可范围","CUAD IP条款",severity="warning",pattern=r"知识产权|著作权"),
 R("保密条款","required_phrase",2,"建议加保密义务与期限","ContractNLI NDA",severity="warning",phrase="保密"),
 R("争议解决","required_regex",4,"写明仲裁委员会或管辖人民法院，二选一","民法典470条",pattern=r"仲裁委员会|人民法院"),
 R("仲裁诉讼并存","forbidden_regex",3,"仲裁与诉讼并存约定无效，只留一种","仲裁法16条",severity="warning",pattern=r"仲裁.{0,30}向人民法院起诉|人民法院起诉.{0,30}仲裁"),
 R("生效期限","required_regex",2,"写明生效条件与有效期/履行期限","CUAD期限条款",pattern=r"生效|有效期"),
 R("解除终止","required_regex",2,"写明解除/终止条件与善后","CUAD终止条款",severity="warning",pattern=r"解除|终止"),
 R("不可抗力","required_phrase",2,"建议加不可抗力与通知义务","CUAD",severity="warning",phrase="不可抗力"),
 R("送达条款","required_regex",2,"写明通知送达地址与方式","实务必备",severity="warning",pattern=r"送达|通知地址"),
 R("税费转嫁","forbidden_regex",2,"税费应各自依法承担","Gemini共创",severity="warning",pattern=r"全部税费由乙方承担"),
 R("个人连带担保","forbidden_regex",4,"个人连带担保风险极高，删除或设上限","CUAD担保条款",severity="warning",pattern=r"个人连带|连带保证责任"),
 R("定金超限","forbidden_regex",4,"定金不得超过合同总价20%","民法典586条",pattern=r"定金[^%\d]{0,15}(?<![\d.])(?:2[1-9]|[3-9]\d|\d{3,})(?:\.\d+)?\s*%|定金[^%\d]{0,15}(?<![\d.])20\.\d*[1-9]\d*\s*%"),
 R("占位符","forbidden_regex",4,"清除TODO/TBD/XXX/待定占位符","通用",pattern=r"TODO|TBD|XXX|待定"),
 R("个人数据泄露","forbidden_pii",3,"删除身份证/银行卡/手机号/邮箱等个人数据，或脱敏后共享","个人信息保护法/Presidio识别机制",severity="warning"),
]

TENDER = [
 R("投标保证金","required_phrase",4,"响应招标文件保证金要求","招投标法实施条例26条",phrase="投标保证金"),
 R("保证金超限","forbidden_regex",4,"投标保证金不得超过估算价2%","招投标法实施条例26条",pattern=r"投标保证金[^%\d]{0,15}(?<![\d.])(?:[3-9](?:\.\d+)?|\d{2,}(?:\.\d+)?|2\.\d*[1-9]\d*)\s*%"),
 R("工期响应","required_regex",4,"写明工期天数并响应招标要求","TenderGuard",pattern=r"工期.{0,10}\d+\s*(日历天|天|日)"),
 R("质量标准","required_regex",3,"写明质量标准/合格承诺","TenderGuard",pattern=r"质量.{0,12}(合格|标准)"),
 R("投标有效期","required_regex",4,"写明投标有效期天数","Gemini共创P0",pattern=r"投标有效期.{0,12}\d+\s*(天|日)"),
 R("资质材料","required_regex",4,"附资质证书/营业执照","TenderGuard",pattern=r"资质证书|营业执照"),
 R("法人授权","required_regex",4,"附法定代表人证明/授权委托书","TenderGuard",pattern=r"法定代表人|授权委托书"),
 R("报价数字","required_regex",5,"写明投标报价数字金额","TenderGuard",pattern=r"投标报价.{0,12}[0-9,]+(\.\d+)?\s*元"),
 R("报价大写","required_regex",2,"报价同时写中文大写","实务",severity="warning",pattern=r"人民币[零壹贰叁肆伍陆柒捌玖拾佰仟万亿圆整]+"),
 R("暗标标识","forbidden_regex",4,"暗标部分不得出现投标人名称/盖章等身份标识","暗标规则",severity="warning",pattern=r"投标人名称[:：]|公司盖章"),
 R("失信承诺","required_regex",2,"附失信被执行人承诺","Gemini共创",severity="warning",pattern=r"失信被执行人"),
 R("正副本份数","required_regex",2,"写明正本/副本份数响应","Gemini共创",severity="warning",pattern=r"正本.{0,8}\d+\s*份"),
 R("签章","required_regex",3,"投标文件须签字盖章","实务",severity="warning",pattern=r"盖章|签字"),
 R("履约保证金","required_regex",2,"响应履约保证金（≤中标价10%）","招投标法实施条例58条",severity="warning",pattern=r"履约保证金"),
 R("质保维保","required_regex",2,"写明质保/维保期限","实务",severity="warning",pattern=r"质保|维保"),
 R("付款方式","required_regex",2,"响应付款方式与节点","实务",severity="warning",pattern=r"付款方式|付款节点"),
 R("占位符","forbidden_regex",4,"清除占位符","通用",pattern=r"TODO|TBD|XXX"),
 R("个人数据泄露","forbidden_pii",3,"删除身份证/银行卡/手机号/邮箱等个人数据，或脱敏后共享","个人信息保护法/Presidio识别机制",severity="warning"),
]

MERCHANT = [
 R("服务内容","required_regex",3,"写明交付物与服务范围","民法典470条",pattern=r"服务内容|交付物|工作内容"),
 R("交付标准","required_regex",3,"写明交付标准/验收清单","Gemini共创",severity="warning",pattern=r"交付标准|验收清单"),
 R("修改次数","required_regex",3,"写明免费修改次数上限","Gemini共创",pattern=r"修改次数.{0,12}(不超过|\d+\s*次)"),
 R("合同金额","required_regex",4,"写明总价","民法典470条",pattern=r"(合同总价|总金额|服务费).{0,15}[0-9,]+(\.\d+)?\s*元"),
 R("付款期限","required_regex",4,"写明付款天数","Common Paper",pattern=r"付款.{0,20}\d+\s*(日|天)|\d+\s*(日|天)内付款"),
 R("验收期限","required_regex",3,"写明验收天数","CUAD",pattern=r"验收.{0,25}\d+\s*(日|天)"),
 R("知识产权","required_regex",3,"写明成果归属","CUAD IP",severity="warning",pattern=r"知识产权|著作权"),
 R("开源声明","required_regex",2,"使用开源组件须声明许可证","Gemini共创",severity="warning",pattern=r"开源.{0,15}(声明|许可证|GPL|MIT)"),
 R("SLA可用性","required_regex",2,"SaaS/运维写明可用性SLA","Common Paper",severity="warning",pattern=r"SLA|可用性"),
 R("反商业贿赂","required_regex",2,"加廉洁/反商业贿赂条款","Gemini共创",severity="warning",pattern=r"商业贿赂|廉洁"),
 R("责任上限","required_regex",5,"加赔偿上限","Common Paper",pattern=r"责任上限|赔偿上限|不超过合同总价"),
 R("无限责任","forbidden_regex",5,"删除全部损失表述","CUAD",pattern=r"无限责任|全部损失|一切损失"),
 R("自动续费","forbidden_regex",4,"删除自动续费或加通知退出","Common Paper",pattern=r"(?<!不)(?<!不会)(?<!禁止)(?<!不得)(?<!严禁)(?<!无)自动续费"),
 R("单方变更","forbidden_regex",4,"变更须书面同意","CLAUDETTE",pattern=r"甲方有权单方(变更|修改|调整)"),
 R("争议解决","required_regex",4,"写明仲裁或法院","民法典470条",pattern=r"仲裁委员会|人民法院"),
 R("占位符","forbidden_regex",4,"清除占位符","通用",pattern=r"TODO|TBD|XXX|待定"),
 R("个人数据泄露","forbidden_pii",3,"删除身份证/银行卡/手机号/邮箱等个人数据，或脱敏后共享","个人信息保护法/Presidio识别机制",severity="warning"),
]

PACK_VERSION = "2.1.0"  # rule-pack version, separate from engine; see CHANGELOG.md
PACKS = {
 "contract": {"name": "合同防雷包", "version": PACK_VERSION, "rules": CONTRACT},
 "tender":   {"name": "标书防废标包", "version": PACK_VERSION, "rules": TENDER},
 "merchant": {"name": "商家服务包", "version": PACK_VERSION, "rules": MERCHANT},
}
# engine rules must not carry extra keys it doesn't know? validate only checks known fields; extra keys pass through.
def engine_rules(pack_key):
    keys = {"id","type","severity","phrase","pattern","value","min_count","max_count","min","max","case_sensitive","entities"}
    return [{k: v for k, v in r.items() if k in keys} for r in PACKS[pack_key]["rules"]]

def run_check(pack_key, text):
    if pack_key not in PACKS:
        raise ValueError(f"unknown pack {pack_key!r} (want {sorted(PACKS)})")
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    pack = PACKS[pack_key]
    t0 = time.perf_counter()
    rep = check_document(text, engine_rules(pack_key))
    ms = round((time.perf_counter() - t0) * 1000, 3)
    meta = {r["id"]: r for r in pack["rules"]}
    total_w = sum(r["weight"] for r in pack["rules"])
    lost = 0
    results = []
    for res in rep.results:
        m = meta[res.id]
        if res.status != "pass":
            lost += m["weight"] if res.severity == "error" else m["weight"] * 0.4
        d = {"id": res.id, "status": res.status, "severity": res.severity,
             "weight": m["weight"], "advice": m["advice"], "source": m["source"],
             "message": res.message,
             "evidence": [{"start": e.start, "end": e.end, "excerpt": e.excerpt} for e in res.evidence]}
        results.append(d)
    score = max(0, round(100 * (1 - lost / total_w))) if total_w else 100
    grade = "低风险" if score >= 90 else "中风险" if score >= 70 else "高风险" if score >= 50 else "极高风险"
    return {"pack": pack["name"], "pack_key": pack_key,
            "pack_version": pack["version"],
            "rules_fingerprint": rules_fingerprint(engine_rules(pack_key)),
            "passed": rep.passed,
            "total": rep.total, "passed_count": rep.passed_count,
            "failed_count": rep.failed_count, "warning_count": rep.warning_count,
            "score": score, "grade": grade, "elapsed_ms": ms, "results": results}

def to_report(out):
    """Adapt a run_check dict to an engine Report for SARIF/HTML export,
    with the fix advice folded into the finding message (iTerms lesson:
    risk point + 修改建议 must travel together)."""
    results = []
    for r in out["results"]:
        msg = r["message"] + (f"；修复建议：{r['advice']}（{r['source']}）"
                              if r["status"] != "pass" else "")
        results.append(RuleResult(
            r["id"], "aegis_rule", r["status"], r["severity"], msg,
            [Evidence(e["start"], e["end"], e["excerpt"]) for e in r["evidence"]]))
    return Report(passed=out["passed"], total=out["total"],
                  passed_count=out["passed_count"], failed_count=out["failed_count"],
                  error_count=0, warning_count=out["warning_count"], conflicts=[],
                  results=results, pack_name=out["pack"],
                  pack_version=out["pack_version"],
                  rules_fingerprint=out["rules_fingerprint"])

def coverage_report():
    """Fixture coverage: every one of the 64 rules must pass on the good
    sample AND fail on its failing fixture (empty text for required_*,
    trigger snippet for forbidden_*). Catches dead/always-pass rules."""
    fx = json.loads((Path(__file__).parent / "rule_fixtures.json")
                    .read_text(encoding="utf-8"))["forbidden_triggers"]
    rows, stale = [], set(fx)
    for pack_key, pack in PACKS.items():
        good = {r["id"]: r["status"]
                for r in run_check(pack_key, sample_text(pack_key, "good"))["results"]}
        empty = {r["id"]: r["status"] for r in run_check(pack_key, "")["results"]}
        for rule in pack["rules"]:
            key = f"{pack_key}:{rule['id']}"
            if rule["type"].startswith("forbidden"):
                stale.discard(key)
                trig = fx.get(key)
                fail_ok = trig is not None and {
                    r["id"]: r["status"] for r in run_check(pack_key, trig)["results"]
                }[rule["id"]] != "pass"
            else:
                fail_ok = empty[rule["id"]] != "pass"
            rows.append({"pack": pack_key, "id": rule["id"], "type": rule["type"],
                         "pass_fixture": good[rule["id"]] == "pass",
                         "fail_fixture": bool(fail_ok)})
    covered = sum(1 for r in rows if r["pass_fixture"] and r["fail_fixture"])
    return {"total": len(rows), "covered": covered, "rows": rows,
            "uncovered": [r for r in rows if not (r["pass_fixture"] and r["fail_fixture"])],
            "stale_triggers": sorted(stale)}


SAMPLE_DIR = Path(__file__).parent / "samples"
def sample_text(pack_key, kind):
    # Whitelist only: pack/kind arrive from the HTTP query string, and an
    # unchecked f-string path once allowed reading any *_good.txt on disk
    # via an absolute pack value (path traversal).
    if pack_key not in PACKS or kind not in ("good", "bad"):
        return ""
    p = SAMPLE_DIR / f"{pack_key}_{kind}.txt"
    return p.read_text(encoding="utf-8") if p.exists() else ""

PAGE = """<!doctype html><meta charset=utf-8><title>AegisAgent 合规防火墙</title>
<style>body{font-family:sans-serif;max-width:920px;margin:28px auto;padding:0 16px;background:#0f1420;color:#e8ecf4}
h1{margin-bottom:4px}.sub{color:#9fb0c9}textarea{width:100%;height:190px;background:#161e30;color:#e8ecf4;border:1px solid #33415e;border-radius:8px;padding:10px}
mark{background:#7a1f1f;color:#ffd7d7;padding:0 3px;border-radius:3px}.fail{color:#ff8a8a}.warn{color:#ffd27a}.pass{color:#7be495}
button,select{padding:8px 16px;font-size:15px;border-radius:8px;border:1px solid #33415e;background:#1d2942;color:#e8ecf4;cursor:pointer}
.card{background:#161e30;border:1px solid #33415e;border-radius:10px;padding:12px 16px;margin:10px 0}
#score{font-size:42px;font-weight:800}.small{color:#9fb0c9;font-size:13px}</style>
<h1>🛡 AegisAgent · 合规防火墙</h1>
<p class=sub>大模型负责陪聊，代码负责判死刑。确定性规则引擎，零幻觉、离线、每条结论带原文证据与修复建议。</p>
<select id=pack><option value=contract>合同防雷包</option><option value=tender>标书防废标包</option><option value=merchant>商家服务包</option></select>
<button onclick="sample('bad')">载入带陷阱样例</button>
<button onclick="sample('good')">载入合规样例</button><br><br>
<textarea id=doc placeholder="粘贴合同/标书/服务协议文本"></textarea><br><br>
<button onclick=run()>一键核查</button> <button onclick=dl()>导出JSON</button>
<button onclick="exp('html')">导出HTML报告</button> <button onclick="exp('sarif')">导出SARIF</button> <span id=meta></span>
<div id=out></div>
<script>
let last=null;
async function sample(k){let p=document.getElementById('pack').value;let r=await fetch('/sample?pack='+p+'&kind='+k);document.getElementById('doc').value=await r.text()}
async function run(){let p=document.getElementById('pack').value,t=document.getElementById('doc').value;
let r=await fetch('/check',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pack:p,text:t})});
let d=await r.json();last=d;
document.getElementById('meta').textContent=d.pack+' · 耗时 '+d.elapsed_ms+' ms · '+d.passed_count+'/'+d.total+' 通过';
let head='<div class=card><span id=score>'+d.score+'</span> 分 · '+d.grade+' · '+(d.passed?'✅ 无致命项':'❌ 有致命项')+'</div>';
document.getElementById('out').innerHTML=head+d.results.map(x=>{
let cls=x.status=='pass'?'pass':(x.severity=='warning'?'warn':'fail');
let icon=x.status=='pass'?'✅':(x.severity=='warning'?'⚠️':'❌');
return '<div class=card><span class='+cls+'>'+icon+' <b>'+x.id+'</b></span> <span class=small>权重'+x.weight+' · '+x.source+'</span>'
+(x.evidence.length?'<br>证据: <mark>'+x.evidence.map(e=>e.excerpt).join(' / ')+'</mark>':'')
+(x.status!='pass'?'<br>修复: '+x.advice:'')+'</div>'}).join('')}
function dl(){if(!last)return;let b=new Blob([JSON.stringify(last,null,2)],{type:'application/json'});
let a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='aegis-report.json';a.click()}
async function exp(f){let p=document.getElementById('pack').value,t=document.getElementById('doc').value;
let r=await fetch('/export?format='+f,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pack:p,text:t})});
let b=await r.blob();let a=document.createElement('a');a.href=URL.createObjectURL(b);
a.download='aegis-report.'+(f=='sarif'?'sarif.json':'html');a.click()}
</script>"""

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body, ctype):
        self.send_response(code); self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body))); self.end_headers()
        self.wfile.write(body)
    def _error(self, code, message):
        self._send(code, json.dumps({"error": message}, ensure_ascii=False).encode(),
                   'application/json;charset=utf-8')
    def do_GET(self):
        if self.path.startswith('/sample'):
            q = dict(kv.split('=', 1) for kv in self.path.split('?', 1)[-1].split('&') if '=' in kv)
            pack, kind = q.get('pack', 'contract'), q.get('kind', 'bad')
            if pack not in PACKS or kind not in ('good', 'bad'):
                self._error(404, 'unknown sample'); return
            self._send(200, sample_text(pack, kind).encode(),
                       'text/plain;charset=utf-8'); return
        if self.path.startswith('/packs'):
            body = json.dumps({k: {"name": v["name"], "rules": len(v["rules"])} for k, v in PACKS.items()}, ensure_ascii=False).encode()
            self._send(200, body, 'application/json;charset=utf-8'); return
        self._send(200, PAGE.encode(), 'text/html;charset=utf-8')
    def do_POST(self):
        try:
            n = int(self.headers.get('Content-Length', 0))
        except ValueError:
            self._error(400, 'bad Content-Length'); return
        if n < 0 or n > 1_000_000:
            self._error(413, 'request body too large (max 1MB)'); return
        try:
            data = json.loads(self.rfile.read(n) or b'{}')
        except (ValueError, UnicodeDecodeError):
            self._error(400, 'body must be JSON'); return
        if not isinstance(data, dict):
            self._error(400, 'body must be a JSON object'); return
        pack_key = data.get('pack', 'contract')
        if pack_key not in PACKS:
            self._error(400, f'unknown pack {pack_key!r}'); return
        text = data.get('text', '')
        if not isinstance(text, str):
            self._error(400, 'text must be a string'); return
        out = run_check(pack_key, text)
        if self.path.startswith('/export'):
            fmt = self.path.split('format=', 1)[-1] if 'format=' in self.path else 'html'
            if fmt not in ('html', 'sarif'):
                self._error(400, f'unknown export format {fmt!r}'); return
            rep = to_report(out)
            if fmt == 'sarif':
                body = json.dumps(reports_to_sarif([(rep, 'document.txt')], tool_name='AegisAgent'), ensure_ascii=False, indent=2).encode()
                ctype = 'application/json;charset=utf-8'
            else:
                body = format_html(rep, title=f"AegisAgent {out['pack']} 审查报告（{out['score']}分·{out['grade']}）").encode()
                ctype = 'text/html;charset=utf-8'
            self._send(200, body, ctype); return
        self._send(200, json.dumps(out, ensure_ascii=False).encode(),
                   'application/json;charset=utf-8')

def cli(argv):
    p = argparse.ArgumentParser(prog="aegis")
    sub = p.add_subparsers(dest="cmd", required=True)
    pc = sub.add_parser("check", help="check one file, many files, or a directory (batch)")
    pc.add_argument("--pack", default="contract", choices=list(PACKS))
    pc.add_argument("--json", action="store_true", help="alias for --format json")
    pc.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    pc.add_argument("file", nargs="*", help="files/directories; empty = stdin")
    sub.add_parser("packs")
    sub.add_parser("coverage", help="64-rule pass/fail fixture coverage gate")
    a = p.parse_args(argv)
    if a.cmd == "packs":
        for k, v in PACKS.items():
            print(k, v["name"], "v" + v["version"], len(v["rules"]), "条规则",
                  "fingerprint", rules_fingerprint(engine_rules(k))[:16] + "…")
        print("合计", sum(len(v["rules"]) for v in PACKS.values()), "条（去重后",
              len({r['id'] for v in PACKS.values() for r in v['rules']}), "类）")
        return 0
    if a.cmd == "coverage":
        cov = coverage_report()
        for r in cov["uncovered"]:
            print("UNCOVERED", r["pack"], r["id"],
                  "pass_fixture" if not r["pass_fixture"] else "fail_fixture")
        for k in cov["stale_triggers"]:
            print("STALE trigger (no such forbidden rule):", k)
        print(f"fixture coverage {cov['covered']}/{cov['total']} rules "
              f"(pass+fail fixture each)")
        return 0 if cov["covered"] == cov["total"] and not cov["stale_triggers"] else 1
    fmt = "json" if a.json else a.format
    if not a.file:
        outs = [("<stdin>", run_check(a.pack, sys.stdin.read()))]
        errors = []
    else:
        outs, errors = [], []
        for path in expand_inputs(a.file):
            try:
                outs.append((str(path), run_check(a.pack, path.read_text(encoding="utf-8"))))
            except (OSError, UnicodeDecodeError) as exc:
                errors.append((str(path), str(exc)))
    if not outs and not errors:
        print("aegis: no input files found (empty directory?)", file=sys.stderr)
        return 2
    batch = len(outs) + len(errors) > 1
    if fmt == "json":
        payload = [{"path": path, **out} for path, out in outs] + \
                  [{"path": path, "error": err} for path, err in errors]
        print(json.dumps(payload if batch else payload[0], ensure_ascii=False, indent=2))
    elif fmt == "sarif":
        print(json.dumps(reports_to_sarif(
            [(to_report(out), path) for path, out in outs], tool_name="AegisAgent"),
            ensure_ascii=False, indent=2))
    elif fmt == "html":
        pairs = [(to_report(out), path) for path, out in outs]
        for path, err in errors:
            print(f"aegis: cannot read {path}: {err}", file=sys.stderr)
        if pairs:
            print(format_html_batch(pairs, title="AegisAgent 审查报告") if batch
                  else format_html(pairs[0][0],
                                   title=f"AegisAgent {outs[0][1]['pack']} 审查报告"
                                         f"（{outs[0][1]['score']}分·{outs[0][1]['grade']}）"))
    else:
        for path, out in outs:
            print(f"🛡 AegisAgent {out['pack']} v{out['pack_version']} {path} "
                  f"评分 {out['score']}（{out['grade']}） "
                  f"{out['passed_count']}/{out['total']} 通过 耗时 {out['elapsed_ms']}ms")
            if not batch:
                for r in out["results"]:
                    icon = "✅" if r["status"] == "pass" else ("⚠️" if r["severity"] == "warning" else "❌")
                    ev = " 证据:" + "/".join(e["excerpt"] for e in r["evidence"]) if r["evidence"] else ""
                    fix = " 修复:" + r["advice"] if r["status"] != "pass" else ""
                    print(f"{icon} {r['id']}{ev}{fix}")
        for path, err in errors:
            print(f"[ERROR] {path}: {err}")
        if batch:
            ok = sum(1 for _, o in outs if o["passed"])
            print(f"== batch: {ok}/{len(outs) + len(errors)} files passed")
    if any(not o["passed"] for _, o in outs):
        return 1
    return 2 if errors else 0

if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] in ("check", "packs", "coverage"):
        raise SystemExit(cli(sys.argv[1:]))
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    print(f'AegisAgent demo http://127.0.0.1:{port}')
    HTTPServer(('127.0.0.1', port), H).serve_forever()
